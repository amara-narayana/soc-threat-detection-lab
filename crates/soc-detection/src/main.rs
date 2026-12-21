//! soc-detect: streaming detection over the collector's ECS buffer.
//! Reads new NDJSON lines from a persisted byte offset, evaluates rules,
//! appends alerts to the alerts file (sync_data per alert), and persists
//! offset + suppression state atomically after each pass. Until an
//! Elasticsearch indexing layer exists, the buffer/alerts files are the
//! system of record; paths come from the detection config.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use clap::Parser;
use serde::{Deserialize, Serialize};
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
}

fn load_state(path: &std::path::Path) -> State {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_state(path: &std::path::Path, state: &State) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(state)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

struct Runner {
    cfg: DetectionConfig,
    engine: Engine,
    alerts: std::io::BufWriter<std::fs::File>,
    state: State,
    processed: u64,
    fired: u64,
    malformed: u64,
}

impl Runner {
    fn open(cfg: DetectionConfig) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(parent) = cfg.alerts_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let alerts_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.alerts_path)?;
        let mut state = load_state(&cfg.state_path);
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
        // Rotation/truncation guard: a shorter buffer restarts at 0.
        if let Ok(meta) = std::fs::metadata(&cfg.buffer_path) {
            if meta.len() < state.offset {
                tracing::warn!(
                    offset = state.offset,
                    len = meta.len(),
                    "buffer shorter than state offset; restarting from 0"
                );
                state.offset = 0;
            }
        }
        Ok(Self {
            cfg,
            engine,
            alerts: std::io::BufWriter::new(alerts_file),
            state,
            processed: 0,
            fired: 0,
            malformed: 0,
        })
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

    /// One pass over newly appended buffer lines. Returns lines processed.
    fn pass(&mut self) -> Result<u64, Box<dyn std::error::Error>> {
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
            let read = reader.read_line(&mut buf)?;
            if read == 0 {
                break;
            }
            self.state.offset += read as u64;
            let line = buf.trim_end();
            if line.is_empty() {
                continue;
            }
            n += 1;
            self.processed += 1;
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(v) => {
                    if let Some(alert) = self.engine.process(&v) {
                        let s = serde_json::to_string(&alert)?;
                        self.alerts.write_all(s.as_bytes())?;
                        self.alerts.write_all(b"\n")?;
                        self.alerts.flush()?;
                        self.alerts.get_ref().sync_data()?;
                        self.fired += 1;
                        tracing::warn!(alert_id = %alert.alert_id, rule = %alert.rule_id, severity = %alert.severity, "ALERT fired");
                    }
                }
                Err(e) => {
                    self.malformed += 1;
                    tracing::warn!(error = %e, "malformed buffer line skipped");
                }
            }
        }
        Ok(n)
    }
}

fn load_config(path: Option<PathBuf>) -> Result<DetectionConfig, Box<dyn std::error::Error>> {
    let effective = match path {
        Some(p) => Some(p),
        None if std::path::Path::new("config/detection.toml").exists() => {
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
