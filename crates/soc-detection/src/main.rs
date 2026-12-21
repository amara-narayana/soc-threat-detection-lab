//! soc-detect: streaming detection over the collector's ECS buffer.
//! Reads new NDJSON lines from a persisted byte offset, evaluates rules,
//! appends alerts to the alerts file (sync_data per alert), and persists
//! offset + suppression state atomically after each pass. Until an
//! Elasticsearch indexing layer exists, the buffer/alerts files are the
//! system of record; paths come from the detection config.
//!
//! Reliability rules (audit Phase 1):
//! - The committed offset only advances past complete, newline-terminated
//!   records. A partial final line (collector mid-write) is retried next
//!   pass, never skipped.
//! - Corrupt state JSON is moved aside to `<state>.corrupt` and reported,
//!   never silently treated as fresh state without a trace.
//! - Buffer rotation/replacement is detected by inode + head fingerprint
//!   (not just size), resetting the offset to 0 for the new file.
//! - Single-instance lock; alert appends share the alerts lock with
//!   `socctl` transitions.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use clap::Parser;
use serde::{Deserialize, Serialize};
use soc_common::{acquire_lock, lock_path_for};
use soc_detection::{DetectionConfig, Engine};

#[derive(Parser)]
#[command(
    name = "soc-detect",
    about = "SOC detection engine (buffer -> rules -> alerts)"
)]
struct Cli {
    #[arg(long, help = "Path to detection.toml")]
    config: Option<PathBuf>,
    #[arg(long, help = "Process available events once, then exit")]
    once: bool,
    #[arg(long, help = "Override buffer_path (e.g. an isolated test copy)")]
    buffer: Option<PathBuf>,
    #[arg(long, help = "Override alerts_path")]
    alerts: Option<PathBuf>,
    #[arg(long, help = "Override state_path")]
    state: Option<PathBuf>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// Byte offset into the buffer file.
    offset: u64,
    /// dedup key -> last firing time (RFC3339)
    suppression: HashMap<String, String>,
    /// Buffer identity at last persist (rotation detection).
    #[serde(default)]
    buffer_inode: Option<u64>,
    #[serde(default)]
    buffer_head: Option<String>,
    #[serde(default)]
    buffer_head_len: u64,
}

fn corrupt_backup_path(path: &Path) -> PathBuf {
    path.with_extension("json.corrupt")
}

/// Load state with visible corruption recovery: a corrupt file is moved
/// to `<state>.json.corrupt` (preserved for inspection) and detection
/// restarts from offset 0. Missing file is normal first-run.
fn recover_state(path: &Path) -> State {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
        Err(e) => {
            tracing::error!(error = %e, path = %path.display(), "cannot read detection state; starting fresh");
            State::default()
        }
        Ok(text) => match serde_json::from_str::<State>(&text) {
            Ok(s) => s,
            Err(e) => {
                let backup = corrupt_backup_path(path);
                match std::fs::rename(path, &backup) {
                    Ok(()) => tracing::error!(
                        error = %e,
                        path = %path.display(),
                        backup = %backup.display(),
                        "corrupt detection state moved aside; restarting from offset 0"
                    ),
                    Err(re) => tracing::error!(
                        error = %e,
                        rename_error = %re,
                        path = %path.display(),
                        "corrupt detection state (backup rename failed); restarting from offset 0"
                    ),
                }
                State::default()
            }
        },
    }
}

fn save_state(path: &Path, state: &State) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(state)?)?;
    soc_common::fsutil::ensure_private(&tmp);
    std::fs::rename(&tmp, path)?;
    soc_common::fsutil::ensure_private(path);
    Ok(())
}

/// FNV-1a 64-bit fingerprint, hex-encoded. Stability, not crypto.
fn fingerprint_bytes(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Fingerprint of the first `max_len` bytes (or fewer at EOF).
fn head_fingerprint(path: &Path, max_len: u64) -> Option<(String, u64)> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let _ = std::io::Read::by_ref(&mut f)
        .take(max_len)
        .read_to_end(&mut buf);
    let len = buf.len() as u64;
    Some((fingerprint_bytes(&buf), len))
}

fn buffer_inode(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

struct Runner {
    cfg: DetectionConfig,
    engine: Engine,
    alerts: std::io::BufWriter<std::fs::File>,
    alerts_lock_path: PathBuf,
    state: State,
    processed: u64,
    fired: u64,
    malformed: u64,
    partial_warned: bool,
}

impl Runner {
    fn open(cfg: DetectionConfig) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(parent) = cfg.alerts_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let alerts_file = opts.open(&cfg.alerts_path)?;
        soc_common::fsutil::ensure_private(&cfg.alerts_path);
        let alerts_lock_path = lock_path_for(&cfg.alerts_path);

        let state = recover_state(&cfg.state_path);
        let mut engine = Engine::new(cfg.clone());
        let suppression: HashMap<String, DateTime<Utc>> = state
            .suppression
            .iter()
            .filter_map(|(k, v)| {
                DateTime::parse_from_rfc3339(v)
                    .ok()
                    .map(|d| (k.clone(), d.with_timezone(&Utc)))
            })
            .collect();
        engine.restore_suppression(suppression);

        let mut runner = Self {
            cfg,
            engine,
            alerts: std::io::BufWriter::new(alerts_file),
            alerts_lock_path,
            state,
            processed: 0,
            fired: 0,
            malformed: 0,
            partial_warned: false,
        };
        runner.check_rotation();
        Ok(runner)
    }

    /// Detect truncation/replacement/rotation (including same-size
    /// replacement) via inode + head fingerprint; reset offset if the
    /// file identity changed since the last persist.
    fn check_rotation(&mut self) {
        let path = &self.cfg.buffer_path;
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let inode = buffer_inode(path);
        let rotated = if self.state.buffer_inode.is_some() || self.state.buffer_head.is_some() {
            let head_now = self.state.buffer_head_len.min(meta.len());
            let fp_now = head_fingerprint(path, head_now).map(|(f, _)| f);
            self.state.buffer_inode != inode
                || (self.state.buffer_head_len > 0 && fp_now != self.state.buffer_head)
                || meta.len() < self.state.offset
        } else {
            meta.len() < self.state.offset
        };
        if rotated {
            tracing::warn!(
                offset = self.state.offset,
                len = meta.len(),
                "buffer rotated/replaced/truncated; restarting from offset 0"
            );
            self.state.offset = 0;
        }
        self.state.buffer_inode = inode;
        let want = meta.len().min(8192);
        if let Some((fp, len)) = head_fingerprint(path, want) {
            // Once a head is recorded, keep its length stable so later
            // appends (growth) never look like rotation.
            if self.state.buffer_head.is_none() || rotated {
                self.state.buffer_head = Some(fp);
                self.state.buffer_head_len = len;
            }
        }
    }

    fn persist_state(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.state.suppression = self
            .engine
            .suppression()
            .iter()
            .map(|(k, v)| (k.clone(), v.to_rfc3339()))
            .collect();
        save_state(&self.cfg.state_path, &self.state)
    }

    fn append_alert(
        &mut self,
        alert: &soc_common::Alert,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Shared with socctl transitions: serialize writers.
        let _lock = acquire_lock(&self.alerts_lock_path, 100)?;
        let s = serde_json::to_string(alert)?;
        self.alerts.write_all(s.as_bytes())?;
        self.alerts.write_all(b"\n")?;
        self.alerts.flush()?;
        self.alerts.get_ref().sync_data()?;
        Ok(())
    }

    /// One pass over newly appended buffer lines. Returns lines processed.
    /// The persisted offset advances only past complete newline-terminated
    /// records that were fully processed in this pass.
    fn pass(&mut self) -> Result<u64, Box<dyn std::error::Error>> {
        self.check_rotation();
        let mut file = match std::fs::File::open(&self.cfg.buffer_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(Box::new(e)),
        };
        file.seek(SeekFrom::Start(self.state.offset))?;
        let mut reader = BufReader::new(file);
        let mut buf = String::new();
        let mut n = 0u64;
        loop {
            buf.clear();
            let chunk_start = self.state.offset;
            let read = reader.read_line(&mut buf)?;
            if read == 0 {
                break;
            }
            if !buf.ends_with('\n') {
                // Partial final record (writer mid-append): retry next
                // pass from chunk_start. Offset is NOT advanced.
                if !self.partial_warned {
                    tracing::warn!(
                        offset = chunk_start,
                        partial_len = read,
                        "partial final buffer record; will retry next pass"
                    );
                    self.partial_warned = true;
                }
                break;
            }
            self.partial_warned = false;
            let line = buf.trim_end();
            if line.is_empty() {
                self.state.offset = chunk_start + read as u64;
                continue;
            }
            n += 1;
            self.processed += 1;
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(v) => {
                    if let Some(alert) = self.engine.process(&v) {
                        self.append_alert(&alert)?;
                        self.fired += 1;
                        tracing::warn!(alert_id = %alert.alert_id, rule = %alert.rule_id, severity = %alert.severity, "ALERT fired");
                    }
                }
                Err(e) => {
                    self.malformed += 1;
                    tracing::warn!(error = %e, "malformed buffer line skipped");
                }
            }
            // Advance only after the record was fully processed.
            self.state.offset = chunk_start + read as u64;
        }
        Ok(n)
    }
}

fn load_config(path: Option<PathBuf>) -> Result<DetectionConfig, Box<dyn std::error::Error>> {
    let effective = match path {
        Some(p) => Some(p),
        None if Path::new("config/detection.toml").exists() => {
            Some(PathBuf::from("config/detection.toml"))
        }
        None => None,
    };
    Ok(DetectionConfig::load(effective.as_deref())?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let mut cfg = load_config(cli.config)?;
    if let Some(b) = cli.buffer {
        cfg.buffer_path = b;
    }
    if let Some(a) = cli.alerts {
        cfg.alerts_path = a;
    }
    if let Some(s) = cli.state {
        cfg.state_path = s;
    }

    // Single-instance lock (derived from the state file path).
    let _lock = acquire_lock(&lock_path_for(&cfg.state_path), 100)
        .map_err(|e| format!("{e} (another soc-detect may be running)"))?;

    let mut runner = Runner::open(cfg)?;
    tracing::info!(buffer = %runner.cfg.buffer_path.display(), alerts = %runner.cfg.alerts_path.display(), offset = runner.state.offset, once = cli.once, "detection starting");

    if cli.once {
        let n = runner.pass()?;
        runner.persist_state()?;
        tracing::info!(
            processed_this_pass = n,
            total_processed = runner.processed,
            alerts_fired_total = runner.fired,
            malformed = runner.malformed,
            skipped_no_timestamp = runner.engine.skipped_no_timestamp,
            "detection pass complete"
        );
        return Ok(());
    }

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    loop {
        let n = runner.pass()?;
        runner.persist_state()?;
        if n > 0 {
            tracing::info!(
                processed_this_pass = n,
                alerts_fired_total = runner.fired,
                "detection pass"
            );
        }
        tokio::select! {
            _ = &mut ctrl_c => {
                tracing::info!("shutdown requested (SIGINT)");
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(runner.cfg.poll_seconds.max(1))) => {}
        }
    }
    runner.persist_state()?;
    tracing::info!(
        total_processed = runner.processed,
        alerts_fired_total = runner.fired,
        malformed = runner.malformed,
        "detection stopped"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_state_is_moved_aside_and_recovered() {
        let dir = std::env::temp_dir().join(format!("soc-det-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        std::fs::write(&path, "{not json").unwrap();
        let s = recover_state(&path);
        assert_eq!(s.offset, 0);
        assert!(!path.exists(), "corrupt state moved aside");
        let backup = corrupt_backup_path(&path);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "{not json");
        // Second load: missing file is a clean default.
        let s2 = recover_state(&path);
        assert_eq!(s2.offset, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_state_round_trips() {
        let dir = std::env::temp_dir().join(format!("soc-det-state-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let s = State {
            offset: 42,
            buffer_inode: Some(7),
            buffer_head: Some("abc".into()),
            buffer_head_len: 100,
            ..Default::default()
        };
        save_state(&path, &s).unwrap();
        let loaded = recover_state(&path);
        assert_eq!(loaded.offset, 42);
        assert_eq!(loaded.buffer_inode, Some(7));
        assert_eq!(loaded.buffer_head.as_deref(), Some("abc"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fingerprint_detects_head_change() {
        assert_eq!(fingerprint_bytes(b"hello"), fingerprint_bytes(b"hello"));
        assert_ne!(fingerprint_bytes(b"hello"), fingerprint_bytes(b"hallo"));
        // Same stored prefix after append-growth fingerprints equal
        // when recomputed over the stored length.
        let before = fingerprint_bytes(&b"line-one\nline-two\n"[..9]);
        let after = fingerprint_bytes(&b"line-one\nline-two\nmore\n"[..9]);
        assert_eq!(before, after);
    }
}
