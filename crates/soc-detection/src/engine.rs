//! Streaming rule evaluation over normalized ECS events (from the
//! collector buffer). Rules are threshold/window based with per-key
//! suppression. An alert is an evidence-backed indicator — it never
//! asserts a confirmed compromise (see docs/DETECTIONS.md).

use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, SecondsFormat, TimeDelta, Timelike, Utc};
use serde_json::Value;
use soc_common::{Alert, Evidence, Mitre};

use crate::config::DetectionConfig;

#[derive(Debug, Clone)]
struct Probe {
    ts: DateTime<Utc>,
    user: Option<String>,
    host: String,
    event_id: Option<String>,
}

fn get_str<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_str()
}

fn ts_of(v: &Value) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(get_str(v, &["@timestamp"])?)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

fn fmt_ts(ts: &DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn sanitize(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn unique_sorted(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items.dedup();
    items
}

pub struct Engine {
    cfg: DetectionConfig,
    brute_windows: HashMap<String, VecDeque<Probe>>,
    /// All recent sshd failures per source IP (for spray / success-after rules).
    fail_history: HashMap<String, VecDeque<Probe>>,
    brute_successes: HashMap<String, VecDeque<DateTime<Utc>>>,
    sudo_windows: HashMap<String, VecDeque<Probe>>,
    lateral_windows: HashMap<String, VecDeque<Probe>>,
    /// dedup key -> last firing time (restored from state across restarts)
    suppression: HashMap<String, DateTime<Utc>>,
    pub skipped_no_timestamp: u64,
}

impl Engine {
    pub fn new(cfg: DetectionConfig) -> Self {
        Self {
            cfg,
            brute_windows: HashMap::new(),
            fail_history: HashMap::new(),
            brute_successes: HashMap::new(),
            sudo_windows: HashMap::new(),
            lateral_windows: HashMap::new(),
            suppression: HashMap::new(),
            skipped_no_timestamp: 0,
        }
    }

    pub fn suppression(&self) -> &HashMap<String, DateTime<Utc>> {
        &self.suppression
    }

    pub fn restore_suppression(&mut self, map: HashMap<String, DateTime<Utc>>) {
        self.suppression = map;
    }

    fn suppressed(&self, key: &str, now: DateTime<Utc>, window_secs: u64) -> bool {
        self.suppression.get(key).is_some_and(|last| {
            now.signed_duration_since(*last) < TimeDelta::seconds(window_secs as i64)
        })
    }

    #[allow(clippy::too_many_arguments)] // internal builder; callers pass rule-specific fields
    fn make_alert(
        &self,
        rule_id: &str,
        name: &str,
        severity: &str,
        confidence: &str,
        key: &str,
        probes: &[Probe],
        source_ip: Option<String>,
        mitre: Mitre,
        summary: String,
        subsequent_success: bool,
    ) -> Alert {
        // Every firing rule passes at least one probe; epoch is only a
        // defensive fallback (chrono is built without the clock feature).
        let first = probes
            .first()
            .map(|p| p.ts)
            .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap());
        Alert {
            alert_id: format!("{}:{}:{}", rule_id, sanitize(key), first.timestamp()),
            rule_id: rule_id.to_string(),
            name: name.to_string(),
            severity: severity.to_string(),
            confidence: confidence.to_string(),
            first_seen: fmt_ts(&first),
            last_seen: probes
                .last()
                .map(|p| fmt_ts(&p.ts))
                .unwrap_or_else(|| fmt_ts(&first)),
            count: probes.len() as u64,
            hosts: unique_sorted(probes.iter().map(|p| p.host.clone()).collect()),
            source_ip,
            users: unique_sorted(probes.iter().filter_map(|p| p.user.clone()).collect()),
            mitre,
            evidence: Evidence {
                summary,
                event_ids: probes
                    .iter()
                    .filter_map(|p| p.event_id.clone())
                    .take(20)
                    .collect(),
                subsequent_success,
            },
            status: "open".to_string(),
            updated_at: None,
            history: Vec::new(),
        }
    }

    fn push_pruned(
        map: &mut HashMap<String, VecDeque<Probe>>,
        key: String,
        probe: Probe,
        window_secs: u64,
    ) -> Vec<Probe> {
        let w = map.entry(key).or_default();
        let cutoff = probe.ts - TimeDelta::seconds(window_secs as i64);
        while w.front().is_some_and(|p| p.ts < cutoff) {
            w.pop_front();
        }
        w.push_back(probe);
        w.iter().cloned().collect()
    }

    /// Evaluate one ECS event. Returns an alert if a rule fires on it.
    pub fn process(&mut self, v: &Value) -> Option<Alert> {
        let Some(now) = ts_of(v) else {
            self.skipped_no_timestamp += 1;
            return None;
        };
        let action = get_str(v, &["event", "action"]).unwrap_or("");
        let user = get_str(v, &["user", "name"]).map(str::to_string);
        let source_ip = get_str(v, &["source", "ip"]).map(str::to_string);
        let host = get_str(v, &["host", "name"])
            .unwrap_or("unknown")
            .to_string();
        let process_name = get_str(v, &["process", "name"]).unwrap_or("");
        let event_id = get_str(v, &["event", "id"]).map(str::to_string);
        let sudo_command = get_str(v, &["sudo", "command"]).map(str::to_string);
        let has_sudo = v.get("sudo").is_some_and(Value::is_object);

        let probe = Probe {
            ts: now,
            user: user.clone(),
            host: host.clone(),
            event_id,
        };

        // --- SSH success-based rules ---
        if process_name == "sshd" && action == "authentication_success" {
            let key = source_ip.clone().unwrap_or_else(|| "unknown".into());
            // Record for the brute-force subsequent-success evidence flag.
            {
                let w = self.brute_successes.entry(key.clone()).or_default();
                let cutoff =
                    now - TimeDelta::seconds(self.cfg.ssh_bruteforce.window_seconds as i64);
                while w.front().is_some_and(|t| *t < cutoff) {
                    w.pop_front();
                }
                w.push_back(now);
            }
            // Successful login after failures from same source (T1078).
            if self.cfg.ssh_success_after_failures.enabled {
                let r = &self.cfg.ssh_success_after_failures;
                let cutoff = now - TimeDelta::seconds(r.window_seconds as i64);
                let prior: Vec<Probe> = self
                    .fail_history
                    .get(&key)
                    .map(|w| w.iter().filter(|p| p.ts >= cutoff).cloned().collect())
                    .unwrap_or_default();
                let skey = format!("success-after:{key}");
                if prior.len() as u64 >= r.min_prior_failures
                    && !self.suppressed(&skey, now, r.suppression_seconds)
                {
                    let mut probes = prior.clone();
                    probes.push(probe.clone());
                    let summary = format!(
                        "{} failed SSH authentication(s) from {} within {}s followed by successful authentication for {}",
                        prior.len(),
                        key,
                        r.window_seconds,
                        user.as_deref().unwrap_or("unknown")
                    );
                    let alert = self.make_alert(
                        "ssh.success-after-failures",
                        "Successful SSH Login After Authentication Failures",
                        "high",
                        "low",
                        &key,
                        &probes,
                        Some(key.clone()),
                        Mitre {
                            tactic: "Initial Access".into(),
                            technique: "T1078".into(),
                        },
                        summary,
                        false,
                    );
                    self.suppression.insert(skey, now);
                    self.fail_history.remove(&key);
                    return Some(alert);
                }
            }
            // Off-hours successful SSH authentication.
            if self.cfg.off_hours_ssh.enabled {
                let r = &self.cfg.off_hours_ssh;
                let utc_min = (now.hour() * 60 + now.minute()) as i64;
                let local_min = ((utc_min + i64::from(r.utc_offset_minutes)) % 1440 + 1440) % 1440;
                let outside = local_min < i64::from(r.allowed_start_minute)
                    || local_min >= i64::from(r.allowed_end_minute);
                if outside {
                    let skey = format!("off-hours:{}@{key}", user.as_deref().unwrap_or("unknown"));
                    if !self.suppressed(&skey, now, r.suppression_seconds) {
                        let summary = format!(
                            "successful SSH authentication for {} from {} at local time {:02}:{:02}, outside allowed window {:02}:{:02}-{:02}:{:02}",
                            user.as_deref().unwrap_or("unknown"),
                            key,
                            local_min / 60,
                            local_min % 60,
                            r.allowed_start_minute / 60,
                            r.allowed_start_minute % 60,
                            r.allowed_end_minute / 60,
                            r.allowed_end_minute % 60
                        );
                        let alert = self.make_alert(
                            "ssh.off-hours-success",
                            "Off-Hours Successful SSH Authentication",
                            "low",
                            "low",
                            &skey,
                            std::slice::from_ref(&probe),
                            Some(key.clone()),
                            Mitre {
                                tactic: "Initial Access".into(),
                                technique: "T1078".into(),
                            },
                            summary,
                            false,
                        );
                        self.suppression.insert(skey, now);
                        return Some(alert);
                    }
                }
            }
        }
        // Track every sshd failure for spray / success-after rules,
        // independent of the brute-force rule's own window.
        if process_name == "sshd" && action == "authentication_failure" {
            let key = source_ip.clone().unwrap_or_else(|| "unknown".into());
            let max_window = self
                .cfg
                .ssh_bruteforce
                .window_seconds
                .max(self.cfg.password_spray.window_seconds)
                .max(self.cfg.ssh_success_after_failures.window_seconds);
            Self::push_pruned(&mut self.fail_history, key, probe.clone(), max_window);
        }

        // --- SSH brute force (T1110) ---
        if self.cfg.ssh_bruteforce.enabled
            && process_name == "sshd"
            && action == "authentication_failure"
        {
            let key = source_ip.clone().unwrap_or_else(|| "unknown".into());
            let probes = Self::push_pruned(
                &mut self.brute_windows,
                key.clone(),
                probe.clone(),
                self.cfg.ssh_bruteforce.window_seconds,
            );
            let r = &self.cfg.ssh_bruteforce;
            if probes.len() as u64 >= r.threshold
                && !self.suppressed(&key, now, r.suppression_seconds)
            {
                let subsequent = self
                    .brute_successes
                    .get(&key)
                    .is_some_and(|s| s.iter().any(|t| *t >= probes[0].ts));
                let summary = format!(
                    "{} failed SSH authentication(s) from {} within {}s (threshold {})",
                    probes.len(),
                    key,
                    r.window_seconds,
                    r.threshold
                );
                let alert = self.make_alert(
                    "ssh-brute-force",
                    "SSH Authentication Failure Burst",
                    "high",
                    "medium",
                    &key,
                    &probes,
                    Some(key.clone()),
                    Mitre {
                        tactic: "Credential Access".into(),
                        technique: "T1110".into(),
                    },
                    summary,
                    subsequent,
                );
                self.suppression.insert(key.clone(), now);
                self.brute_windows.remove(&key);
                return Some(alert);
            }
        }

        // --- SSH password spraying (T1110): many distinct users from
        // one source. Checked after brute force so a same-user burst is
        // reported as brute force first. ---
        if self.cfg.password_spray.enabled
            && process_name == "sshd"
            && action == "authentication_failure"
        {
            let key = source_ip.clone().unwrap_or_else(|| "unknown".into());
            let r = &self.cfg.password_spray;
            let cutoff = now - TimeDelta::seconds(r.window_seconds as i64);
            let probes: Vec<Probe> = self
                .fail_history
                .get(&key)
                .map(|w| w.iter().filter(|p| p.ts >= cutoff).cloned().collect())
                .unwrap_or_default();
            let distinct =
                unique_sorted(probes.iter().filter_map(|p| p.user.clone()).collect()).len();
            let skey = format!("spray:{key}");
            if distinct >= r.min_distinct_users
                && !self.suppressed(&skey, now, r.suppression_seconds)
            {
                let summary = format!(
                    "failed SSH authentication(s) for {} distinct users from {} within {}s (threshold {})",
                    distinct,
                    key,
                    r.window_seconds,
                    r.min_distinct_users
                );
                let alert = self.make_alert(
                    "ssh.password-spray",
                    "SSH Password Spraying Pattern",
                    "medium",
                    "medium",
                    &key,
                    &probes,
                    Some(key.clone()),
                    Mitre {
                        tactic: "Credential Access".into(),
                        technique: "T1110".into(),
                    },
                    summary,
                    false,
                );
                self.suppression.insert(skey, now);
                return Some(alert);
            }
        }

        // --- Privilege escalation indicators (T1548) ---
        if self.cfg.sudo_failure_burst.enabled && action == "authentication_failure" && has_sudo {
            let key = user.clone().unwrap_or_else(|| "unknown".into());
            let probes = Self::push_pruned(
                &mut self.sudo_windows,
                key.clone(),
                probe.clone(),
                self.cfg.sudo_failure_burst.window_seconds,
            );
            let r = &self.cfg.sudo_failure_burst;
            if probes.len() as u64 >= r.threshold
                && !self.suppressed(&key, now, r.suppression_seconds)
            {
                let summary = format!(
                    "{} failed sudo authentication(s) by {} within {}s (threshold {})",
                    probes.len(),
                    key,
                    r.window_seconds,
                    r.threshold
                );
                let alert = self.make_alert(
                    "priv-esc.sudo-failure-burst",
                    "Repeated Sudo Authentication Failures",
                    "medium",
                    "medium",
                    &key,
                    &probes,
                    None,
                    Mitre {
                        tactic: "Privilege Escalation".into(),
                        technique: "T1548".into(),
                    },
                    summary,
                    false,
                );
                self.suppression.insert(key.clone(), now);
                self.sudo_windows.remove(&key);
                return Some(alert);
            }
        }
        if action == "sudo_command" && self.cfg.sensitive_sudo.enabled {
            if let Some(cmd) = &sudo_command {
                let exe = cmd.split_whitespace().next().unwrap_or("");
                let base = exe.rsplit('/').next().unwrap_or(exe);
                if self.cfg.sensitive_sudo.commands.iter().any(|c| c == base) {
                    let actor = user.clone().unwrap_or_else(|| "unknown".into());
                    let key = format!("{actor}:{cmd}");
                    let skey = format!("sensitive-sudo:{key}");
                    if !self.suppressed(&skey, now, self.cfg.sensitive_sudo.suppression_seconds) {
                        let summary = format!("sensitive command via sudo by {actor}: {cmd}");
                        let alert = self.make_alert(
                            "priv-esc.sensitive-sudo",
                            "Sensitive Command Executed Via Sudo",
                            "medium",
                            "low",
                            &key,
                            std::slice::from_ref(&probe),
                            None,
                            Mitre {
                                tactic: "Privilege Escalation".into(),
                                technique: "T1548".into(),
                            },
                            summary,
                            false,
                        );
                        self.suppression.insert(skey, now);
                        return Some(alert);
                    }
                }
            }
        }
        if action == "sudo_command" && !self.cfg.sudo_allowlisted_users.is_empty() {
            let actor = user.clone().unwrap_or_else(|| "unknown".into());
            if !self.cfg.sudo_allowlisted_users.contains(&actor) {
                let key = format!("{actor}:{}", sudo_command.as_deref().unwrap_or(""));
                if !self.suppressed(&key, now, self.cfg.sudo_failure_burst.suppression_seconds) {
                    let summary = format!(
                        "sudo executed by non-allowlisted user {actor}: {}",
                        sudo_command.as_deref().unwrap_or("?")
                    );
                    let alert = self.make_alert(
                        "priv-esc.sudo-nonallowlisted",
                        "Sudo by Non-Allowlisted User",
                        "medium",
                        "low",
                        &key,
                        std::slice::from_ref(&probe),
                        None,
                        Mitre {
                            tactic: "Privilege Escalation".into(),
                            technique: "T1548".into(),
                        },
                        summary,
                        false,
                    );
                    self.suppression.insert(key, now);
                    return Some(alert);
                }
            }
        }

        // --- Lateral movement indicator (T1021): same user, successful
        // authentication on multiple hosts inside the window. A single
        // connection is never classified as confirmed lateral movement;
        // on a single-host deployment this rule simply cannot fire. ---
        if self.cfg.lateral_movement.enabled && action == "authentication_success" {
            if let Some(u) = &user {
                let probes = Self::push_pruned(
                    &mut self.lateral_windows,
                    u.clone(),
                    probe.clone(),
                    self.cfg.lateral_movement.window_seconds,
                );
                let hosts = unique_sorted(probes.iter().map(|p| p.host.clone()).collect());
                if hosts.len() >= self.cfg.lateral_movement.min_hosts
                    && !self.suppressed(u, now, self.cfg.lateral_movement.suppression_seconds)
                {
                    let summary = format!(
                        "user {u} authenticated successfully on {} hosts ({}) within {}s; correlate before concluding lateral movement",
                        hosts.len(),
                        hosts.join(", "),
                        self.cfg.lateral_movement.window_seconds
                    );
                    let alert = self.make_alert(
                        "lateral-movement.cross-host-auth",
                        "Same User Authenticated on Multiple Hosts",
                        "high",
                        "low",
                        u,
                        &probes,
                        source_ip.clone(),
                        Mitre {
                            tactic: "Lateral Movement".into(),
                            technique: "T1021".into(),
                        },
                        summary,
                        false,
                    );
                    self.suppression.insert(u.clone(), now);
                    self.lateral_windows.remove(u);
                    return Some(alert);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DetectionConfig;
    use serde_json::json;

    fn ev(ts: &str, action: &str, user: &str, ip: Option<&str>, proc: &str, host: &str) -> Value {
        let mut v = json!({
            "@timestamp": ts,
            "event": {"action": action, "outcome": if action.contains("failure") {"failure"} else {"success"}, "id": format!("id-{ts}-{user}")},
            "host": {"name": host},
            "user": {"name": user},
            "process": {"name": proc},
        });
        if let Some(ip) = ip {
            v["source"] = json!({"ip": ip});
        }
        v
    }

    fn test_cfg() -> DetectionConfig {
        let mut c = DetectionConfig::default();
        c.ssh_bruteforce.threshold = 3;
        c.sudo_failure_burst.threshold = 3;
        c.sudo_allowlisted_users = vec!["alice".into()];
        // Off-hours is exercised by its own test; other tests use
        // midnight-UTC timestamps that are off-hours in IST.
        c.off_hours_ssh.enabled = false;
        c
    }

    #[test]
    fn ssh_bruteforce_fires_at_threshold_and_suppresses() {
        let mut e = Engine::new(test_cfg());
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:00Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:10Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        let a = e
            .process(&ev(
                "2026-01-01T00:00:20Z",
                "authentication_failure",
                "carol",
                Some("203.0.113.9"),
                "sshd",
                "h1",
            ))
            .expect("fires");
        assert_eq!(a.rule_id, "ssh-brute-force");
        assert_eq!(a.mitre.technique, "T1110");
        assert_eq!(a.count, 3);
        assert_eq!(a.users, vec!["bob".to_string(), "carol".to_string()]);
        // Suppressed repeat inside suppression window (window was cleared,
        // three more failures still within suppression -> no alert).
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:30Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:40Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:50Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
    }

    #[test]
    fn bruteforce_window_prunes_old_failures() {
        let mut e = Engine::new(test_cfg());
        e.process(&ev(
            "2026-01-01T00:00:00Z",
            "authentication_failure",
            "bob",
            Some("203.0.113.9"),
            "sshd",
            "h1",
        ));
        // 301s later (window=300): earlier failure pruned, count restarts.
        assert!(e
            .process(&ev(
                "2026-01-01T00:05:01Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:05:02Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:05:03Z",
                "authentication_failure",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_some());
    }

    #[test]
    fn sudo_rules_respect_allowlist() {
        let mut e = Engine::new(test_cfg());
        let sudo_evt = |ts: &str, user: &str, cmd: &str| {
            let mut v = ev(ts, "sudo_command", user, None, "id", "h1");
            v["sudo"] = json!({"target_user": "root", "command": cmd});
            v
        };
        assert!(e
            .process(&sudo_evt("2026-01-01T00:00:00Z", "alice", "/usr/bin/id"))
            .is_none());
        let a = e
            .process(&sudo_evt("2026-01-01T00:01:00Z", "mallory", "/usr/bin/id"))
            .expect("non-allowlisted fires");
        assert_eq!(a.rule_id, "priv-esc.sudo-nonallowlisted");
        assert_eq!(a.mitre.technique, "T1548");
        // duplicate within suppression: no second alert
        assert!(e
            .process(&sudo_evt("2026-01-01T00:02:00Z", "mallory", "/usr/bin/id"))
            .is_none());
    }

    #[test]
    fn sudo_failure_burst_fires() {
        let mut e = Engine::new(test_cfg());
        let fail = |ts: &str| {
            let mut v = ev(ts, "authentication_failure", "mallory", None, "true", "h1");
            v["sudo"] = json!({"target_user": "root", "command": "/usr/bin/true"});
            v
        };
        assert!(e.process(&fail("2026-01-01T00:00:00Z")).is_none());
        assert!(e.process(&fail("2026-01-01T00:00:10Z")).is_none());
        let a = e
            .process(&fail("2026-01-01T00:00:20Z"))
            .expect("burst fires");
        assert_eq!(a.rule_id, "priv-esc.sudo-failure-burst");
    }

    #[test]
    fn lateral_movement_needs_two_hosts() {
        let mut e = Engine::new(test_cfg());
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:00Z",
                "authentication_success",
                "alice",
                Some("10.0.0.5"),
                "sshd",
                "host-a"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:10:00Z",
                "authentication_success",
                "alice",
                Some("10.0.0.6"),
                "sshd",
                "host-a"
            ))
            .is_none());
        let a = e
            .process(&ev(
                "2026-01-01T00:20:00Z",
                "authentication_success",
                "alice",
                Some("10.0.0.6"),
                "sshd",
                "host-b",
            ))
            .expect("cross-host fires");
        assert_eq!(a.mitre.technique, "T1021");
        assert_eq!(a.hosts.len(), 2);
    }

    #[test]
    fn success_after_failures_fires() {
        // Raise brute threshold so it does not fire (and return) first.
        let mut c = test_cfg();
        c.ssh_bruteforce.threshold = 5;
        let mut e = Engine::new(c);
        for (i, ts) in [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:10Z",
            "2026-01-01T00:00:20Z",
        ]
        .iter()
        .enumerate()
        {
            let _ = i;
            assert!(e
                .process(&ev(
                    ts,
                    "authentication_failure",
                    "bob",
                    Some("203.0.113.9"),
                    "sshd",
                    "h1"
                ))
                .is_none());
        }
        let a = e
            .process(&ev(
                "2026-01-01T00:00:30Z",
                "authentication_success",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1",
            ))
            .expect("success-after-failures fires");
        assert_eq!(a.rule_id, "ssh.success-after-failures");
        assert_eq!(a.mitre.technique, "T1078");
        assert_eq!(a.count, 4); // 3 failures + the success
    }

    #[test]
    fn password_spray_fires_on_distinct_users() {
        // Production brute threshold is 5: spray (3 distinct users)
        // fires before brute force would.
        let mut c = test_cfg();
        c.ssh_bruteforce.threshold = 5;
        let mut e = Engine::new(c);
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:00Z",
                "authentication_failure",
                "u1",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        assert!(e
            .process(&ev(
                "2026-01-01T00:00:10Z",
                "authentication_failure",
                "u2",
                Some("203.0.113.9"),
                "sshd",
                "h1"
            ))
            .is_none());
        let a = e
            .process(&ev(
                "2026-01-01T00:00:20Z",
                "authentication_failure",
                "u3",
                Some("203.0.113.9"),
                "sshd",
                "h1",
            ))
            .expect("spray fires");
        assert_eq!(a.rule_id, "ssh.password-spray");
        assert_eq!(a.users.len(), 3);
    }

    #[test]
    fn sensitive_sudo_fires_even_for_allowlisted() {
        let mut e = Engine::new(test_cfg());
        let mut v = ev(
            "2026-01-01T00:00:00Z",
            "sudo_command",
            "alice",
            None,
            "bash",
            "h1",
        );
        v["sudo"] = json!({"target_user": "root", "command": "/bin/bash"});
        let a = e.process(&v).expect("sensitive sudo fires");
        assert_eq!(a.rule_id, "priv-esc.sensitive-sudo");
        assert_eq!(a.mitre.technique, "T1548");
        // ordinary allowlisted command does not fire sensitive rule
        let mut v2 = ev(
            "2026-01-01T00:01:00Z",
            "sudo_command",
            "alice",
            None,
            "id",
            "h1",
        );
        v2["sudo"] = json!({"target_user": "root", "command": "/usr/bin/id"});
        assert!(e.process(&v2).is_none());
    }

    #[test]
    fn off_hours_success_fires() {
        // UTC+05:30, allowed 06:00-23:00 local (test_cfg disables the
        // rule by default; enable it here).
        // 21:30Z = 03:00 IST next day -> outside window.
        let mut c = test_cfg();
        c.off_hours_ssh.enabled = true;
        let mut e = Engine::new(c);
        let a = e
            .process(&ev(
                "2026-01-01T21:30:00Z",
                "authentication_success",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1",
            ))
            .expect("off-hours fires");
        assert_eq!(a.rule_id, "ssh.off-hours-success");
        assert_eq!(a.severity, "low");
        // 06:30Z = 12:00 IST -> inside window, no alert.
        let mut c2 = test_cfg();
        c2.off_hours_ssh.enabled = true;
        let mut e2 = Engine::new(c2);
        assert!(e2
            .process(&ev(
                "2026-01-01T06:30:00Z",
                "authentication_success",
                "bob",
                Some("203.0.113.9"),
                "sshd",
                "h1",
            ))
            .is_none());
    }
}
