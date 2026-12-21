//! Journal record -> ECS normalization. See `docs/PHASE-ZERO.md` and
//! README for the mapping table. Unknown/missing source fields stay
//! absent; the full original line is preserved in `event.original`.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use soc_common::event::{DataStream, Event, Host, Observer, Process, Source, SudoInfo, User};
use soc_common::EcsEvent;

use crate::journal;

#[derive(Debug, thiserror::Error)]
pub enum NormalizeError {
    #[error("journal record has no __REALTIME_TIMESTAMP")]
    MissingTimestamp,
    #[error("invalid __REALTIME_TIMESTAMP {0:?}")]
    InvalidTimestamp(String),
    #[error("journal record has no MESSAGE")]
    MissingMessage,
}

fn timestamp_rfc3339(rec: &Value) -> Result<String, NormalizeError> {
    let raw = rec
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .ok_or(NormalizeError::MissingTimestamp)?;
    let micros: i64 = raw
        .parse()
        .map_err(|_| NormalizeError::InvalidTimestamp(raw.to_string()))?;
    let dt: DateTime<Utc> = DateTime::from_timestamp_micros(micros)
        .ok_or_else(|| NormalizeError::InvalidTimestamp(raw.to_string()))?;
    Ok(dt.to_rfc3339_opts(SecondsFormat::Micros, true))
}

fn classify(msg: &str) -> (&'static str, &'static str) {
    if msg.contains("authentication failure")
        || msg.contains("Failed password")
        || msg.contains("a password is required")
    {
        ("authentication_failure", "failure")
    } else if msg.contains("Accepted password") || msg.contains("Accepted publickey") {
        ("authentication_success", "success")
    } else if msg.contains("session opened for user") || msg.contains("New session '") {
        ("session_opened", "success")
    } else if msg.contains("session closed for user") || msg.contains("Removed session '") {
        ("session_closed", "success")
    } else if journal::parse_sudo_command(msg).is_some() {
        ("sudo_command", "success")
    } else {
        ("auth_event", "unknown")
    }
}

pub fn normalize(line: &str, rec: &Value, dataset: &str) -> Result<EcsEvent, NormalizeError> {
    let msg = journal::message_of(rec).ok_or(NormalizeError::MissingMessage)?;
    let (action, outcome) = classify(&msg);
    let sudo_raw = journal::parse_sudo_command(&msg);
    let sshd = journal::parse_sshd_auth(&msg);

    let user: Option<User> = if let Some(s) = &sudo_raw {
        Some(User {
            name: s.actor.clone(),
            id: None,
        })
    } else if let Some((name, uid)) = journal::parse_session_user(&msg) {
        Some(User { name, id: uid })
    } else if let Some((Some(name), _, _)) = &sshd {
        Some(User {
            name: name.clone(),
            id: None,
        })
    } else {
        journal::parse_pam_failure_user(&msg).map(|name| User { name, id: None })
    };

    let source = sshd.as_ref().and_then(|(_, ip, port)| {
        if ip.is_none() && port.is_none() {
            None
        } else {
            Some(Source {
                ip: ip.clone(),
                port: *port,
            })
        }
    });

    // For a sudo command line the meaningful process is the command run;
    // otherwise it is the emitting program recorded by journald.
    let process = if let Some(s) = &sudo_raw {
        let exe = s.command.split_whitespace().next().map(str::to_string);
        let name = exe
            .as_ref()
            .and_then(|e| e.rsplit('/').next())
            .map(str::to_string);
        Some(Process {
            name,
            executable: exe,
            pid: None,
        })
    } else {
        let pid = rec
            .get("_PID")
            .and_then(Value::as_str)
            .and_then(|p| p.parse().ok());
        Some(Process {
            name: journal::identifier_of(rec),
            executable: rec.get("_EXE").and_then(Value::as_str).map(str::to_string),
            pid,
        })
    };

    let category: Vec<String> = if action == "sudo_command" {
        vec!["authentication".into(), "process".into()]
    } else {
        vec!["authentication".into()]
    };

    Ok(EcsEvent {
        timestamp: timestamp_rfc3339(rec)?,
        event: Event {
            id: rec
                .get("__CURSOR")
                .and_then(Value::as_str)
                .map(str::to_string),
            kind: "event".to_string(),
            category,
            type_: vec!["info".to_string()],
            action: action.to_string(),
            outcome: outcome.to_string(),
            original: Some(line.to_string()),
        },
        host: Host {
            name: rec
                .get("_HOSTNAME")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            id: rec
                .get("_MACHINE_ID")
                .and_then(Value::as_str)
                .map(str::to_string),
        },
        user,
        source,
        process,
        observer: Observer {
            name: "soc-collector".to_string(),
            type_: "sensor".to_string(),
        },
        data_stream: DataStream {
            dataset: dataset.to_string(),
        },
        message: Some(msg),
        sudo: sudo_raw.map(|s| SudoInfo {
            target_user: s.target_user,
            tty: s.tty,
            pwd: s.pwd,
            command: Some(s.command),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rec(msg: &str) -> Value {
        json!({
            "__REALTIME_TIMESTAMP": "1735372800000000",
            "__CURSOR": "s=x;i=1",
            "_HOSTNAME": "kali-test",
            "SYSLOG_IDENTIFIER": "sshd",
            "_PID": "4242",
            "MESSAGE": msg,
        })
    }

    #[test]
    fn failed_password_maps_to_ecs() {
        let line = r#"{"MESSAGE":"Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2"}"#;
        let ev = normalize(
            line,
            &rec("Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2"),
            "linux.auth.journald",
        )
        .unwrap();
        assert_eq!(ev.event.action, "authentication_failure");
        assert_eq!(ev.event.outcome, "failure");
        assert_eq!(ev.user.unwrap().name, "admin");
        let src = ev.source.unwrap();
        assert_eq!(src.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(src.port, Some(51234));
        assert!(ev.timestamp.starts_with("2024-12-28T"));
    }

    #[test]
    fn sudo_command_maps_actor_target_and_command() {
        let m = "narayana : TTY=pts/0 ; PWD=/home/narayana ; USER=root ; COMMAND=/usr/bin/id";
        let ev = normalize(m, &rec(m), "linux.auth.journald").unwrap();
        assert_eq!(ev.event.action, "sudo_command");
        assert_eq!(ev.user.unwrap().name, "narayana");
        let sudo = ev.sudo.unwrap();
        assert_eq!(sudo.target_user.as_deref(), Some("root"));
        assert_eq!(sudo.command.as_deref(), Some("/usr/bin/id"));
    }

    #[test]
    fn missing_timestamp_is_rejected() {
        let mut r = rec("Failed password for x from 10.0.0.1 port 1 ssh2");
        r.as_object_mut().unwrap().remove("__REALTIME_TIMESTAMP");
        assert!(matches!(
            normalize("{}", &r, "d"),
            Err(NormalizeError::MissingTimestamp)
        ));
    }
}
