//! Durable local buffer: append-only NDJSON of normalized ECS events.
//! This is the stand-in storage until an Elasticsearch endpoint is
//! provisioned (user decision, Phase Zero). Data is flushed with
//! `sync_data` every `sync_every_events` writes; the journal checkpoint
//! cursor is only advanced after that sync, via temp-file + rename.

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
}

pub struct DurableBuffer {
    writer: BufWriter<File>,
    checkpoint_path: PathBuf,
    sync_every: usize,
    since_sync: usize,
    /// Cursor to persist on the next checkpoint write.
    pending_cursor: Option<String>,
    pub written: u64,
}

impl DurableBuffer {
    pub fn open(
        buffer_path: &Path,
        checkpoint_path: &Path,
        sync_every: usize,
    ) -> Result<Self, BufferError> {
        if let Some(parent) = buffer_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| BufferError::Open {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(buffer_path)
            .map_err(|source| BufferError::Open {
                path: buffer_path.to_path_buf(),
                source,
            })?;
        Ok(Self {
            writer: BufWriter::new(file),
            checkpoint_path: checkpoint_path.to_path_buf(),
            sync_every: sync_every.max(1),
            since_sync: 0,
            pending_cursor: None,
            written: 0,
        })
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
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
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
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_checkpoint(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
