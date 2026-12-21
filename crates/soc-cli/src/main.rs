//! socctl: operator CLI over the collector's local state (config, buffer,
//! checkpoint, pidfile). Every command reads real files produced by
//! soc-collector; there is no other data source behind this CLI yet.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use soc_common::{acquire_lock, lock_path_for, Alert, Config};
use soc_detection::DetectionConfig;

#[derive(Parser)]
#[command(name = "socctl", about = "SOC platform operator CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check collector prerequisites and local state.
    Health {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Collector {
        #[command(subcommand)]
        cmd: CollectorCmd,
    },
    Events {
        #[command(subcommand)]
        cmd: EventsCmd,
    },
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
    Alerts {
        #[command(subcommand)]
        cmd: AlertsCmd,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// List configured detection rules and thresholds.
    List {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Parse and validate the detection config without firing anything.
    Validate {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AlertsCmd {
    /// List alerts from the alerts file (most recent last).
    List {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "20")]
        limit: usize,
        #[arg(long, help = "severity filter, e.g. high")]
        severity: Option<String>,
        #[arg(long, help = "MITRE technique filter, e.g. T1110")]
        technique: Option<String>,
        #[arg(long, help = "status filter, e.g. open")]
        status: Option<String>,
    },
    /// Show one alert as JSON by alert_id.
    Show {
        #[arg(long)]
        config: Option<PathBuf>,
        id: String,
    },
    /// Acknowledge an alert (open -> acknowledged).
    Ack {
        #[arg(long)]
        config: Option<PathBuf>,
        id: String,
        #[arg(long, help = "Acting user (default: $USER)")]
        by: Option<String>,
        #[arg(long, help = "Investigation note recorded in alert history")]
        note: Option<String>,
    },
    /// Resolve an alert (open/acknowledged -> resolved).
    Resolve {
        #[arg(long)]
        config: Option<PathBuf>,
        id: String,
        #[arg(long, help = "Acting user (default: $USER)")]
        by: Option<String>,
        #[arg(long, help = "Resolution note recorded in alert history")]
        note: Option<String>,
    },
    /// Reopen a resolved alert (resolved -> open).
    Reopen {
        #[arg(long)]
        config: Option<PathBuf>,
        id: String,
        #[arg(long, help = "Acting user (default: $USER)")]
        by: Option<String>,
        #[arg(long, help = "Note recorded in alert history")]
        note: Option<String>,
    },
}

#[derive(Subcommand)]
enum CollectorCmd {
    /// Is a collector process running (pidfile + /proc), and how fresh is it?
    Status {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Configured telemetry sources.
    Sources {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum EventsCmd {
    /// Search the durable event buffer. Prints matching ECS events as NDJSON.
    Search {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(
            long,
            default_value = "20",
            help = "Max events to print (the most recent matches)"
        )]
        limit: usize,
        #[arg(long, help = "event.outcome filter, e.g. failure")]
        outcome: Option<String>,
        #[arg(long, help = "event.action filter, e.g. authentication_failure")]
        action: Option<String>,
        #[arg(long, help = "user.name filter")]
        user: Option<String>,
        #[arg(long, help = "Substring match over the whole event JSON")]
        query: Option<String>,
    },
}

fn load(path: Option<PathBuf>) -> Result<(Config, bool), Box<dyn std::error::Error>> {
    // Default to config/collector.toml when run from the repo root and the
    // file exists; otherwise built-in defaults.
    let effective = match path {
        Some(p) => Some(p),
        None if Path::new("config/collector.toml").exists() => {
            Some(PathBuf::from("config/collector.toml"))
        }
        None => None,
    };
    let from_file = effective.is_some();
    Ok((Config::load(effective.as_deref())?, from_file))
}

fn on_path(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.exists().then_some(p);
    }
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|d| d.join(program))
        .find(|p| p.is_file())
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn read_pid(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn file_age_secs(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()
        .map(|d| d.as_secs())
}

fn health(config: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, from_file) = load(config)?;
    let mut critical_fail = false;

    match on_path(&cfg.journalctl_path) {
        Some(p) => println!("[OK]   journalctl: {}", p.display()),
        None => {
            println!(
                "[FAIL] journalctl {:?} not found on PATH",
                cfg.journalctl_path
            );
            critical_fail = true;
        }
    }
    if from_file {
        println!("[OK]   config: loaded");
    } else {
        println!("[WARN] config: no file given/found, using built-in defaults");
    }
    match std::fs::metadata(&cfg.buffer_path) {
        Ok(m) => println!(
            "[OK]   buffer: {} ({} bytes)",
            cfg.buffer_path.display(),
            m.len()
        ),
        Err(_) => println!(
            "[WARN] buffer: {} not created yet (collector has not run)",
            cfg.buffer_path.display()
        ),
    }
    match file_age_secs(&cfg.checkpoint_path) {
        Some(age) => println!("[OK]   checkpoint: present, updated {age}s ago"),
        None => println!(
            "[WARN] checkpoint: {} absent (follow mode will start at journal tail)",
            cfg.checkpoint_path.display()
        ),
    }
    match read_pid(&cfg.pidfile_path) {
        Some(pid) if pid_alive(pid) => println!("[OK]   collector process: pid {pid} alive"),
        Some(pid) => {
            println!("[WARN] collector process: pidfile pid {pid} not alive (stale pidfile)")
        }
        None => {
            println!("[WARN] collector process: no pidfile (collector not running in follow mode)")
        }
    }
    if critical_fail {
        std::process::exit(1);
    }
    Ok(())
}

fn collector_status(config: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, _) = load(config)?;
    match read_pid(&cfg.pidfile_path) {
        Some(pid) if pid_alive(pid) => println!("running (pid {pid})"),
        Some(pid) => println!("not running (stale pidfile pid {pid})"),
        None => println!("not running (no pidfile)"),
    }
    match (
        std::fs::read_to_string(&cfg.checkpoint_path),
        file_age_secs(&cfg.checkpoint_path),
    ) {
        (Ok(c), Some(age)) => println!(
            "checkpoint: {}… (updated {age}s ago)",
            c.trim().chars().take(48).collect::<String>()
        ),
        _ => println!("checkpoint: none"),
    }
    match std::fs::metadata(&cfg.buffer_path) {
        Ok(m) => println!("buffer: {} ({} bytes)", cfg.buffer_path.display(), m.len()),
        Err(_) => println!("buffer: {} (not created yet)", cfg.buffer_path.display()),
    }
    Ok(())
}

fn collector_sources(config: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, from_file) = load(config)?;
    println!(
        "journald-auth      journalctl={} dataset={} (config {})",
        cfg.journalctl_path,
        cfg.dataset,
        if from_file { "file" } else { "defaults" }
    );
    println!("buffer (NDJSON)    {}", cfg.buffer_path.display());
    println!("checkpoint         {}", cfg.checkpoint_path.display());
    println!(
        "note: auditd, Zeek and nftables adapters are not implemented yet (see docs/PHASE-ZERO.md)"
    );
    Ok(())
}

fn events_search(
    config: Option<PathBuf>,
    limit: usize,
    outcome: Option<String>,
    action: Option<String>,
    user: Option<String>,
    query: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, _) = load(config)?;
    let file = std::fs::File::open(&cfg.buffer_path).map_err(|e| {
        format!(
            "cannot open buffer {}: {e} (has soc-collector run?)",
            cfg.buffer_path.display()
        )
    })?;
    use std::io::{BufRead, BufReader};
    let mut recent: VecDeque<String> = VecDeque::new();
    let mut scanned = 0u64;
    for line in BufReader::new(file).lines() {
        let line = line?;
        scanned += 1;
        if let Some(q) = &query {
            if !line.contains(q.as_str()) {
                continue;
            }
        }
        if outcome.is_some() || action.is_some() || user.is_some() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if let Some(want) = outcome.as_deref() {
                if v["event"]["outcome"].as_str() != Some(want) {
                    continue;
                }
            }
            if let Some(want) = action.as_deref() {
                if v["event"]["action"].as_str() != Some(want) {
                    continue;
                }
            }
            if let Some(want) = user.as_deref() {
                if v["user"]["name"].as_str() != Some(want) {
                    continue;
                }
            }
        }
        recent.push_back(line);
        while recent.len() > limit.max(1) {
            recent.pop_front();
        }
    }
    for line in &recent {
        println!("{line}");
    }
    eprintln!(
        "scanned {scanned} buffered event(s), {n} match(es) printed",
        n = recent.len()
    );
    Ok(())
}

fn detection_load(
    path: Option<PathBuf>,
) -> Result<(DetectionConfig, bool), Box<dyn std::error::Error>> {
    let effective = match path {
        Some(p) => Some(p),
        None if Path::new("config/detection.toml").exists() => {
            Some(PathBuf::from("config/detection.toml"))
        }
        None => None,
    };
    let from_file = effective.is_some();
    Ok((DetectionConfig::load(effective.as_deref())?, from_file))
}

fn rules_list(config: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, from_file) = detection_load(config)?;
    let src = if from_file {
        "config file"
    } else {
        "built-in defaults"
    };
    println!("detection config: {src}");
    println!(
        "ssh-brute-force              enabled={} threshold={} window={}s suppression={}s  [T1110 Credential Access]",
        cfg.ssh_bruteforce.enabled, cfg.ssh_bruteforce.threshold, cfg.ssh_bruteforce.window_seconds, cfg.ssh_bruteforce.suppression_seconds
    );
    println!(
        "priv-esc.sudo-failure-burst  enabled={} threshold={} window={}s suppression={}s  [T1548 Privilege Escalation]",
        cfg.sudo_failure_burst.enabled, cfg.sudo_failure_burst.threshold, cfg.sudo_failure_burst.window_seconds, cfg.sudo_failure_burst.suppression_seconds
    );
    println!(
        "priv-esc.sudo-nonallowlisted enabled={} allowlist={:?}  [T1548 Privilege Escalation]",
        !cfg.sudo_allowlisted_users.is_empty(),
        cfg.sudo_allowlisted_users
    );
    println!(
        "lateral-movement.cross-host  enabled={} min_hosts={} window={}s suppression={}s  [T1021 Lateral Movement]",
        cfg.lateral_movement.enabled, cfg.lateral_movement.min_hosts, cfg.lateral_movement.window_seconds, cfg.lateral_movement.suppression_seconds
    );
    println!(
        "ssh.success-after-failures   enabled={} min_prior={} window={}s suppression={}s  [T1078 Initial Access]",
        cfg.ssh_success_after_failures.enabled,
        cfg.ssh_success_after_failures.min_prior_failures,
        cfg.ssh_success_after_failures.window_seconds,
        cfg.ssh_success_after_failures.suppression_seconds
    );
    println!(
        "ssh.password-spray           enabled={} min_distinct_users={} window={}s suppression={}s  [T1110 Credential Access]",
        cfg.password_spray.enabled,
        cfg.password_spray.min_distinct_users,
        cfg.password_spray.window_seconds,
        cfg.password_spray.suppression_seconds
    );
    println!(
        "priv-esc.sensitive-sudo      enabled={} commands={}  [T1548 Privilege Escalation]",
        cfg.sensitive_sudo.enabled,
        cfg.sensitive_sudo.commands.len()
    );
    println!(
        "ssh.off-hours-success        enabled={} utc_offset={}min allowed={:02}:{:02}-{:02}:{:02} local  [T1078 Initial Access]",
        cfg.off_hours_ssh.enabled,
        cfg.off_hours_ssh.utc_offset_minutes,
        cfg.off_hours_ssh.allowed_start_minute / 60,
        cfg.off_hours_ssh.allowed_start_minute % 60,
        cfg.off_hours_ssh.allowed_end_minute / 60,
        cfg.off_hours_ssh.allowed_end_minute % 60
    );
    println!(
        "buffer={} alerts={}",
        cfg.buffer_path.display(),
        cfg.alerts_path.display()
    );
    Ok(())
}

fn rules_validate(config: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, from_file) = detection_load(config)?;
    cfg.validate()?;
    println!(
        "detection config valid ({}); no rules were evaluated",
        if from_file { "file" } else { "defaults" }
    );
    Ok(())
}

/// Alerts file is append-only: lifecycle transitions append a new version
/// of the alert (same alert_id). The effective alert is the LAST version
/// for each id; order follows first appearance.
fn dedup_latest(alerts: Vec<Alert>) -> Vec<Alert> {
    use std::collections::HashMap;
    let mut order: Vec<String> = Vec::new();
    let mut latest: HashMap<String, Alert> = HashMap::new();
    for a in alerts {
        if !latest.contains_key(&a.alert_id) {
            order.push(a.alert_id.clone());
        }
        latest.insert(a.alert_id.clone(), a);
    }
    order
        .into_iter()
        .filter_map(|id| latest.remove(&id))
        .collect()
}

fn read_alerts_with_path(
    config: Option<PathBuf>,
) -> Result<(PathBuf, Vec<Alert>), Box<dyn std::error::Error>> {
    let (cfg, _) = detection_load(config)?;
    let file = std::fs::File::open(&cfg.alerts_path).map_err(|e| {
        format!(
            "cannot open alerts file {}: {e} (has soc-detect run?)",
            cfg.alerts_path.display()
        )
    })?;
    use std::io::{BufRead, BufReader};
    let mut raw = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Alert>(&line) {
            Ok(a) => raw.push(a),
            Err(e) => eprintln!("warning: skipping malformed alert line: {e}"),
        }
    }
    Ok((cfg.alerts_path, dedup_latest(raw)))
}

fn read_alerts(config: Option<PathBuf>) -> Result<Vec<Alert>, Box<dyn std::error::Error>> {
    Ok(read_alerts_with_path(config)?.1)
}

/// Lifecycle: open -> acknowledged -> resolved; resolved -> open (reopen).
fn allowed_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("open", "acknowledged")
            | ("open", "resolved")
            | ("acknowledged", "resolved")
            | ("resolved", "open")
    )
}

fn validate_actor_note(
    actor: &str,
    note: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    if actor.trim().is_empty() || actor.chars().any(|c| c.is_control()) {
        return Err("actor must be non-empty and contain no control characters".into());
    }
    if let Some(n) = note {
        if n.chars().any(|c| c.is_control()) {
            return Err("note must contain no control characters".into());
        }
    }
    Ok(())
}

fn now_rfc3339() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    chrono::DateTime::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos())
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00.000000Z".to_string())
}

fn alerts_transition(
    config: Option<PathBuf>,
    id: String,
    to: &str,
    by: Option<String>,
    note: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Serialize against concurrent transitions and detector appends:
    // lock is held across read-modify-append.
    let (cfg, _) = detection_load(config.clone())?;
    let _lock = acquire_lock(&lock_path_for(&cfg.alerts_path), 100)
        .map_err(|e| format!("{e} (alerts file is being written)"))?;
    let (path, alerts) = read_alerts_with_path(config)?;
    let current = alerts
        .iter()
        .find(|a| a.alert_id == id)
        .ok_or_else(|| format!("no alert with id {id}"))?
        .clone();
    if current.status == to {
        return Err(format!("alert {id} is already {to}").into());
    }
    if !allowed_transition(&current.status, to) {
        return Err(format!(
            "invalid alert transition {} -> {to} for {id} (allowed: open->acknowledged, open->resolved, acknowledged->resolved, resolved->open)",
            current.status
        )
        .into());
    }
    let actor = by
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "unknown".to_string());
    validate_actor_note(&actor, &note)?;
    let now = now_rfc3339();
    let mut next = current.clone();
    next.history.push(soc_common::HistoryEntry {
        at: now.clone(),
        actor,
        from: current.status.clone(),
        to: to.to_string(),
        note,
    });
    next.status = to.to_string();
    next.updated_at = Some(now);

    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
    file.write_all(serde_json::to_string(&next)?.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    file.sync_data()?;
    println!("alert {id}: {} -> {to}", current.status);
    Ok(())
}

fn alerts_list(
    config: Option<PathBuf>,
    limit: usize,
    severity: Option<String>,
    technique: Option<String>,
    status: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let alerts = read_alerts(config)?;
    let filtered: Vec<&Alert> = alerts
        .iter()
        .filter(|a| severity.as_deref().is_none_or(|s| a.severity == s))
        .filter(|a| technique.as_deref().is_none_or(|t| a.mitre.technique == t))
        .filter(|a| status.as_deref().is_none_or(|s| a.status == s))
        .collect();
    let start = filtered.len().saturating_sub(limit.max(1));
    for a in &filtered[start..] {
        println!(
            "{}  {:<6} {:<10} {}  users={:?} count={} first={} status={}",
            a.alert_id,
            a.severity,
            a.mitre.technique,
            a.rule_id,
            a.users,
            a.count,
            a.first_seen,
            a.status
        );
    }
    eprintln!(
        "{} alert(s) matched, {} printed",
        filtered.len(),
        filtered.len() - start
    );
    Ok(())
}

fn alerts_show(config: Option<PathBuf>, id: String) -> Result<(), Box<dyn std::error::Error>> {
    let alerts = read_alerts(config)?;
    match alerts.iter().find(|a| a.alert_id == id) {
        Some(a) => {
            println!("{}", serde_json::to_string_pretty(a)?);
            Ok(())
        }
        None => Err(format!("no alert with id {id}").into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Health { config } => health(config),
        Cmd::Collector { cmd } => match cmd {
            CollectorCmd::Status { config } => collector_status(config),
            CollectorCmd::Sources { config } => collector_sources(config),
        },
        Cmd::Events { cmd } => match cmd {
            EventsCmd::Search {
                config,
                limit,
                outcome,
                action,
                user,
                query,
            } => events_search(config, limit, outcome, action, user, query),
        },
        Cmd::Rules { cmd } => match cmd {
            RulesCmd::List { config } => rules_list(config),
            RulesCmd::Validate { config } => rules_validate(config),
        },
        Cmd::Alerts { cmd } => match cmd {
            AlertsCmd::List {
                config,
                limit,
                severity,
                technique,
                status,
            } => alerts_list(config, limit, severity, technique, status),
            AlertsCmd::Show { config, id } => alerts_show(config, id),
            AlertsCmd::Ack {
                config,
                id,
                by,
                note,
            } => alerts_transition(config, id, "acknowledged", by, note),
            AlertsCmd::Resolve {
                config,
                id,
                by,
                note,
            } => alerts_transition(config, id, "resolved", by, note),
            AlertsCmd::Reopen {
                config,
                id,
                by,
                note,
            } => alerts_transition(config, id, "open", by, note),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: &str, status: &str) -> Alert {
        Alert {
            alert_id: id.into(),
            rule_id: "r".into(),
            name: "n".into(),
            severity: "medium".into(),
            confidence: "medium".into(),
            first_seen: "2026-01-01T00:00:00Z".into(),
            last_seen: "2026-01-01T00:00:00Z".into(),
            count: 1,
            hosts: vec![],
            source_ip: None,
            users: vec![],
            mitre: soc_common::Mitre {
                tactic: "t".into(),
                technique: "T0000".into(),
            },
            evidence: soc_common::Evidence {
                summary: "s".into(),
                event_ids: vec![],
                subsequent_success: false,
            },
            status: status.into(),
            updated_at: None,
            history: vec![],
        }
    }

    #[test]
    fn dedup_keeps_latest_version_per_id() {
        let out = dedup_latest(vec![
            alert("a:1", "open"),
            alert("b:1", "open"),
            alert("a:1", "resolved"),
        ]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].alert_id, "a:1");
        assert_eq!(out[0].status, "resolved");
        assert_eq!(out[1].alert_id, "b:1");
    }

    #[test]
    fn lifecycle_transitions() {
        assert!(allowed_transition("open", "acknowledged"));
        assert!(allowed_transition("open", "resolved"));
        assert!(allowed_transition("acknowledged", "resolved"));
        assert!(allowed_transition("resolved", "open"));
        assert!(!allowed_transition("resolved", "acknowledged"));
        assert!(!allowed_transition("acknowledged", "open"));
        assert!(!allowed_transition("open", "open"));
    }

    #[test]
    fn actor_note_validation() {
        assert!(validate_actor_note("narayana", &Some("ok note".into())).is_ok());
        assert!(validate_actor_note("narayana", &None).is_ok());
        assert!(validate_actor_note("", &None).is_err());
        assert!(validate_actor_note("a\nb", &None).is_err());
        assert!(validate_actor_note("ok", &Some("bad\nnote".into())).is_err());
    }
}
