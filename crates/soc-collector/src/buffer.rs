//! Durable local buffer: append-only NDJSON of normalized ECS events.
//! This is the stand-in storage until an Elasticsearch endpoint is
//! provisioned (user decision, Phase Zero). Data is flushed with
//! `sync_data` every `sync_every_events` writes; the journal checkpoint
//! cursor is only advanced after that sync, via temp-file + rename.
//!
//! Crash-window semantics: an event may be synced to the buffer before
//! its cursor reaches the checkpoint (crash between the two). On resume
//! such events are re-read from the journal and appended again — at
//! least buffered, at worst a duplicate line. The detector's
//! suppression/dedup is by alert, not per-event, so a duplicate event
//! line can at most re-enter a detection window; it cannot re-fire an
//! alert inside its suppression window.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use soc_common::EcsEvent;

#[derive(Debug, thiserror::Error)]
pub enum BufferError {
    #[error("cannot open buffer {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("buffer write failed: {0}")]
    Write(#[from] std::io::Error),
    #[error("cannot serialize event: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("buffer rotation failed for {path}: {source}")]
    Rotate {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

pub struct DurableBuffer {
    writer: BufWriter<File>,
    buffer_path: PathBuf,
    checkpoint_path: PathBuf,
    sync_every: usize,
    since_sync: usize,
    /// Cursor to persist on the next checkpoint write.
    pending_cursor: Option<String>,
    max_bytes: u64,
    current_bytes: u64,
    pub written: u64,
    pub rotations: u64,
}

fn open_append(path: &Path) -> Result<File, BufferError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|source| BufferError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    soc_common::fsutil::ensure_private(path);
    Ok(file)
}

/// `<buffer>.1` next to the live file (one previous generation retained).
fn rotated_path(buffer_path: &Path) -> PathBuf {
    let mut name = buffer_path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

impl DurableBuffer {
    pub fn open(
        buffer_path: &Path,
        checkpoint_path: &Path,
        sync_every: usize,
        max_bytes: u64,
    ) -> Result<Self, BufferError> {
        if let Some(parent) = buffer_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| BufferError::Open {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let file = open_append(buffer_path)?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            writer: BufWriter::new(file),
            buffer_path: buffer_path.to_path_buf(),
            checkpoint_path: checkpoint_path.to_path_buf(),
            sync_every: sync_every.max(1),
            since_sync: 0,
            pending_cursor: None,
            max_bytes,
            current_bytes,
            written: 0,
            rotations: 0,
        })
    }

    fn rotate(&mut self) -> Result<(), BufferError> {
        self.writer.flush()?;
        self.writer.get_ref().sync_data()?;
        let rotated = rotated_path(&self.buffer_path);
        std::fs::rename(&self.buffer_path, &rotated).map_err(|source| BufferError::Rotate {
            path: self.buffer_path.clone(),
            source,
        })?;
        soc_common::fsutil::ensure_private(&rotated);
        let file = open_append(&self.buffer_path)?;
        self.writer = BufWriter::new(file);
        self.current_bytes = 0;
        self.rotations += 1;
        Ok(())
    }

    /// Append one event. `update_checkpoint` marks its cursor for the next
    /// checkpoint write (replay runs pass `false` unless asked).
    pub fn append(
        &mut self,
        event: &EcsEvent,
        cursor: Option<&str>,
        update_checkpoint: bool,
    ) -> Result<(), BufferError> {
        let line = serde_json::to_string(event)?;
        let needed = line.len() as u64 + 1;
        if self.max_bytes > 0
            && self.current_bytes > 0
            && self.current_bytes + needed > self.max_bytes
        {
            self.rotate()?;
        }
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.current_bytes += needed;
        self.written += 1;
        self.since_sync += 1;
        if update_checkpoint {
            if let Some(c) = cursor {
                self.pending_cursor = Some(c.to_string());
            }
        }
        if self.since_sync >= self.sync_every {
            self.sync_and_checkpoint()?;
        }
        Ok(())
    }

    pub fn sync_and_checkpoint(&mut self) -> Result<(), BufferError> {
        self.writer.flush()?;
        self.writer.get_ref().sync_data()?;
        self.since_sync = 0;
        if let Some(cursor) = self.pending_cursor.take() {
            write_checkpoint(&self.checkpoint_path, &cursor)?;
        }
        Ok(())
    }
}

/// Atomically replace the checkpoint file (temp file in same dir + rename).
pub fn write_checkpoint(path: &Path, cursor: &str) -> Result<(), BufferError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("cursor.tmp");
    std::fs::write(&tmp, format!("{cursor}\n"))?;
    soc_common::fsutil::ensure_private(&tmp);
    std::fs::rename(&tmp, path)?;
    soc_common::fsutil::ensure_private(path);
    Ok(())
}

/// Journal cursor shape: `s=<seqnum-id>;i=<hex>;b=<boot-id>;m=...;t=...;x=...`
pub fn valid_cursor(s: &str) -> bool {
    s.starts_with("s=") && s.contains(";i=") && s.contains(";b=")
}

/// Read the checkpoint cursor.
/// Ok(None) = no file yet. Err(msg) = file exists but is corrupt/empty —
/// callers must surface this, not silently fall back.
pub fn read_checkpoint(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read checkpoint {}: {e}", path.display())),
        Ok(text) => {
            let first = text.lines().next().map(str::trim).unwrap_or("");
            if valid_cursor(first) {
                Ok(Some(first.to_string()))
            } else {
                Err(format!(
                    "corrupt checkpoint {}: first line is not a journal cursor",
                    path.display()
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_validation() {
        assert!(valid_cursor(
            "s=e1726d8d;i=14d4c;b=e7b74e65;m=520692e;t=6631ef93c5a2e;x=86759a60"
        ));
        assert!(!valid_cursor("garbage"));
        assert!(!valid_cursor(""));
        assert!(!valid_cursor("s=onlyonefield"));
    }

    #[test]
    fn read_checkpoint_missing_is_none_corrupt_is_err() {
        let dir = std::env::temp_dir().join(format!("soc-buf-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("nope.cursor");
        assert_eq!(read_checkpoint(&missing).ok().flatten(), None);
        let bad = dir.join("bad.cursor");
        std::fs::write(&bad, "not-a-cursor\n").unwrap();
        assert!(read_checkpoint(&bad).is_err());
        let good = dir.join("good.cursor");
        std::fs::write(&good, "s=x;i=1;b=y\n").unwrap();
        assert_eq!(
            read_checkpoint(&good).unwrap().as_deref(),
            Some("s=x;i=1;b=y")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_keeps_one_generation() {
        use soc_common::event::{DataStream, Event, Host, Observer};
        let dir = std::env::temp_dir().join(format!("soc-buf-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let buf_path = dir.join("events.ndjson");
        let ckpt = dir.join("checkpoint.cursor");
        let mk = || {
            let mut e = serde_json::json!({
                "@timestamp": "2026-01-01T00:00:00.000000Z",
                "event": {"kind":"event","category":["authentication"],"type":["info"],"action":"x","outcome":"success"},
                "host": {"name": "h"},
                "observer": {"name":"soc-collector","type":"sensor"},
                "data_stream": {"dataset":"linux.auth.journald"}
            });
            let _ = &mut e;
            EcsEvent {
                timestamp: "2026-01-01T00:00:00.000000Z".into(),
                event: Event {
                    id: None,
                    kind: "event".into(),
                    category: vec!["authentication".into()],
                    type_: vec!["info".into()],
                    action: "x".into(),
                    outcome: "success".into(),
                    original: None,
                },
                host: Host {
                    name: "h".into(),
                    id: None,
                },
                user: None,
                source: None,
                process: None,
                observer: Observer {
                    name: "soc-collector".into(),
                    type_: "sensor".into(),
                },
                data_stream: DataStream {
                    dataset: "linux.auth.journald".into(),
                },
                message: None,
                sudo: None,
            }
        };
        let mut buf = DurableBuffer::open(&buf_path, &ckpt, 1, 300).unwrap();
        for _ in 0..10 {
            buf.append(&mk(), None, false).unwrap();
        }
        assert!(buf.rotations >= 1, "rotation happened");
        assert!(rotated_path(&buf_path).exists(), ".1 generation retained");
        assert!(buf_path.exists());
        buf.sync_and_checkpoint().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&buf_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "buffer is owner-only");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
