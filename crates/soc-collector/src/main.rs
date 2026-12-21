//! soc-collector: journald authentication adapter -> ECS -> durable buffer.
//!
//! Modes:
//!   run     follow the journal live (`journalctl -f`), resume from checkpoint
//!   replay  read a bounded historical window, then exit (verification/tests)
//! Elasticsearch delivery is intentionally not in this binary yet: no
//! endpoint was provisioned in Phase Zero (see docs/PHASE-ZERO.md).

use std::path::PathBuf;
use std::process::Stdio;

use clap::{Parser, Subcommand};
use soc_collector::buffer::{read_checkpoint, DurableBuffer};
use soc_collector::{journal, normalize};
use soc_common::Config;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[derive(Parser)]
#[command(
    name = "soc-collector",
    about = "Linux telemetry collector (journald authentication source)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Follow the system journal live; resume from the checkpoint cursor.
    Run {
        #[arg(long, help = "Path to collector.toml (defaults are used when omitted)")]
        config: Option<PathBuf>,
    },
    /// Read a historical window from the journal once, then exit.
    Replay {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(
            long = "since",
            default_value = "-30 minutes",
            allow_hyphen_values = true,
            help = "journalctl --since value, e.g. \"-30 minutes\""
        )]
        since: String,
        #[arg(long, help = "Stop after N written events")]
        limit: Option<usize>,
        #[arg(long, help = "Resume after the checkpoint cursor")]
        use_checkpoint: bool,
        #[arg(long, help = "Advance the checkpoint to the last replayed event")]
        update_checkpoint: bool,
    },
}

#[derive(Default, Debug)]
struct Stats {
    lines: u64,
    filtered_out: u64,
    parse_errors: u64,
    normalize_errors: u64,
    oversized: u64,
}

fn load_config(path: Option<PathBuf>) -> Result<Config, Box<dyn std::error::Error>> {
    let cfg = Config::load(path.as_deref())?;
    tracing::info!(dataset = %cfg.dataset, buffer = %cfg.buffer_path.display(), "config loaded");
    Ok(cfg)
}

fn journal_args(follow: bool, since: Option<&str>, after_cursor: Option<&str>) -> Vec<String> {
    let mut args = vec!["--no-pager".into(), "--output=json".into()];
    if follow {
        args.push("-f".into());
        if after_cursor.is_none() {
            // Without a cursor, start at the newest entry instead of
            // replaying the last 10 lines journalctl -f would print.
            args.push("-n".into());
            args.push("0".into());
        }
    }
    // journalctl rejects --since combined with --after-cursor; a resume
    // cursor is authoritative, so --since only applies without one.
    if after_cursor.is_none() {
        if let Some(since) = since {
            args.push("--since".into());
            args.push(since.into());
        }
    }
    if let Some(cursor) = after_cursor {
        args.push(format!("--after-cursor={cursor}"));
    }
    args
}

async fn pump<R: tokio::io::AsyncBufRead + Unpin>(
    reader: R,
    cfg: &Config,
    buffer: &mut DurableBuffer,
    follow: bool,
    limit: Option<usize>,
    update_checkpoint: bool,
) -> Result<Stats, Box<dyn std::error::Error>> {
    let mut lines = reader.lines();
    let mut stats = Stats::default();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        if let Some(l) = limit {
            if buffer.written as usize >= l {
                break;
            }
        }
        let next = tokio::select! {
            line = lines.next_line() => line,
            _ = &mut ctrl_c, if follow => {
                tracing::info!("shutdown requested (SIGINT)");
                break;
            }
        };
        let Some(line) = next? else { break }; // EOF

        if line.len() > cfg.max_line_bytes {
            stats.oversized += 1;
            tracing::warn!(len = line.len(), "oversized journal line skipped");
            continue;
        }
        if !journal::prefilter(&line) {
            continue;
        }
        stats.lines += 1;
        let rec: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                stats.parse_errors += 1;
                tracing::warn!(error = %e, "malformed journal JSON skipped");
                continue;
            }
        };
        if !journal::is_auth_record(&rec) {
            stats.filtered_out += 1;
            continue;
        }
        let cursor = rec
            .get("__CURSOR")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        match normalize::normalize(&line, &rec, &cfg.dataset) {
            Ok(event) => {
                buffer.append(&event, cursor.as_deref(), update_checkpoint)?;
                if buffer.written.is_multiple_of(500) {
                    tracing::info!(written = buffer.written, "collector progress");
                }
            }
            Err(e) => {
                stats.normalize_errors += 1;
                tracing::warn!(error = %e, "record rejected by normalizer");
            }
        }
    }
    Ok(stats)
}

async fn run_mode(cfg: Config) -> Result<(), Box<dyn std::error::Error>> {
    // PID file (best effort: a stale pidfile must never block collection).
    let pid_path = cfg.pidfile_path.clone();
    if let Some(parent) = pid_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&pid_path, format!("{}\n", std::process::id()));

    let result = run_mode_inner(cfg).await;
    let _ = std::fs::remove_file(&pid_path);
    result
}

async fn run_mode_inner(cfg: Config) -> Result<(), Box<dyn std::error::Error>> {
    let cursor = read_checkpoint(&cfg.checkpoint_path);
    let mut child = Command::new(&cfg.journalctl_path)
        .args(journal_args(true, None, cursor.as_deref()))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot spawn {}: {e}", cfg.journalctl_path))?;
    let stdout = child.stdout.take().expect("stdout piped");
    let mut buffer = DurableBuffer::open(
        &cfg.buffer_path,
        &cfg.checkpoint_path,
        cfg.sync_every_events,
    )?;
    tracing::info!(
        resume_from_checkpoint = cursor.is_some(),
        "following journal (authentication records only)"
    );

    let stats = pump(BufReader::new(stdout), &cfg, &mut buffer, true, None, true).await;
    let _ = child.kill().await;
    let _ = child.wait().await;
    buffer.sync_and_checkpoint()?;
    match stats {
        Ok(s) => {
            tracing::info!(
                written = buffer.written,
                lines = s.lines,
                filtered_out = s.filtered_out,
                parse_errors = s.parse_errors,
                normalize_errors = s.normalize_errors,
                oversized = s.oversized,
                "collector stopped"
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

async fn replay_mode(
    cfg: Config,
    since: String,
    limit: Option<usize>,
    use_checkpoint: bool,
    update_checkpoint: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cursor = if use_checkpoint {
        read_checkpoint(&cfg.checkpoint_path)
    } else {
        None
    };
    let mut child = Command::new(&cfg.journalctl_path)
        .args(journal_args(false, Some(&since), cursor.as_deref()))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot spawn {}: {e}", cfg.journalctl_path))?;
    let stdout = child.stdout.take().expect("stdout piped");
    let mut buffer = DurableBuffer::open(
        &cfg.buffer_path,
        &cfg.checkpoint_path,
        cfg.sync_every_events,
    )?;

    let stats = pump(
        BufReader::new(stdout),
        &cfg,
        &mut buffer,
        false,
        limit,
        update_checkpoint,
    )
    .await;
    let status = child.wait().await?;
    buffer.sync_and_checkpoint()?;
    let s = stats?;
    tracing::info!(written = buffer.written, lines = s.lines, filtered_out = s.filtered_out, parse_errors = s.parse_errors, normalize_errors = s.normalize_errors, oversized = s.oversized, journalctl_status = %status, "replay finished");
    if !status.success() && buffer.written == 0 {
        return Err(format!("journalctl exited with {status} and no events were collected").into());
    }
    Ok(())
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
    match cli.cmd {
        Cmd::Run { config } => run_mode(load_config(config)?).await,
        Cmd::Replay {
            config,
            since,
            limit,
            use_checkpoint,
            update_checkpoint,
        } => {
            replay_mode(
                load_config(config)?,
                since,
                limit,
                use_checkpoint,
                update_checkpoint,
            )
            .await
        }
    }
}
