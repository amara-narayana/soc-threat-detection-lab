//! systemd-journal authentication source adapter.
//!
//! The collector spawns `journalctl --output=json` and filters in Rust.
//! A cheap substring pre-filter on the raw line avoids JSON-parsing the
//! full journal stream; `is_auth_record` then makes the authoritative call
//! on the parsed record. No fields are invented: extraction only reads
//! values the source actually emitted.

use serde_json::Value;

/// Coarse pre-filter substrings. Must stay a superset of `is_auth_record`.
pub const PREFILTER_MARKERS: &[&str] = &[
    "pam_unix(",
    "Failed password",
    "Accepted password",
    "Accepted publickey",
    "session opened for user",
    "session closed for user",
    "New session",
    "Removed session",
    "authentication failure",
    "COMMAND=",
];

pub fn prefilter(line: &str) -> bool {
    PREFILTER_MARKERS.iter().any(|m| line.contains(m))
}

pub fn message_of(rec: &Value) -> Option<String> {
    rec.get("MESSAGE")
        .and_then(Value::as_str)
        .map(str::to_string)
}

pub fn identifier_of(rec: &Value) -> Option<String> {
    ["SYSLOG_IDENTIFIER", "_COMM"]
        .iter()
        .find_map(|k| rec.get(*k).and_then(Value::as_str))
        .map(str::to_string)
}

/// Authoritative authentication-record test on a parsed journal entry.
pub fn is_auth_record(rec: &Value) -> bool {
    let Some(msg) = message_of(rec) else {
        return false;
    };
    is_auth_message(&msg)
}

pub fn is_auth_message(msg: &str) -> bool {
    msg.contains("pam_unix(")
        || msg.contains("Failed password")
        || msg.contains("Accepted password")
        || msg.contains("Accepted publickey")
        || msg.contains("session opened for user")
        || msg.contains("session closed for user")
        || msg.contains("New session '")
        || msg.contains("Removed session '")
        || msg.contains("authentication failure")
        || parse_sudo_command(msg).is_some()
}

/// `pam_unix(lightdm:session): session opened for user lightdm(uid=115) by ...`
/// Returns (user, uid-as-parsed-from-message).
pub fn parse_session_user(msg: &str) -> Option<(String, Option<String>)> {
    for marker in ["session opened for user ", "session closed for user "] {
        if let Some(rest) = msg.split(marker).nth(1) {
            let name: String = rest
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '(')
                .collect();
            if name.is_empty() {
                continue;
            }
            let uid = rest
                .strip_prefix(&format!("{name}(uid="))
                .and_then(|r| r.split(')').next())
                .map(str::to_string);
            return Some((name, uid));
        }
    }
    // systemd-logind: "New session '2' of user 'narayana' with class ..."
    if let Some(rest) = msg.split("of user '").nth(1) {
        let name: String = rest.chars().take_while(|c| *c != '\'').collect();
        if !name.is_empty() {
            return Some((name, None));
        }
    }
    None
}

/// `pam_unix(sshd:auth): authentication failure; ... user=bob`
/// Also handles `ruser=` last, so check plain ` user=` first.
pub fn parse_pam_failure_user(msg: &str) -> Option<String> {
    msg.split(" user=")
        .nth(1)
        .map(|r| {
            r.chars()
                .take_while(|c| !c.is_whitespace())
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
}

/// `Failed password for invalid user alice from 10.0.0.2 port 51234 ssh2`
/// `Accepted password for alice from 10.0.0.2 port 51234 ssh2`
/// Returns (user, source ip, source port).
pub fn parse_sshd_auth(msg: &str) -> Option<(Option<String>, Option<String>, Option<u64>)> {
    let rest = msg
        .strip_prefix("Failed password for ")
        .or_else(|| msg.strip_prefix("Accepted password for "))
        .or_else(|| msg.strip_prefix("Accepted publickey for "))?;
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let mut parts = rest.split_whitespace();
    let user = parts.next().map(str::to_string);
    let mut ip = None;
    let mut port = None;
    let toks: Vec<&str> = parts.collect();
    if let Some(pos) = toks.iter().position(|t| *t == "from") {
        ip = toks.get(pos + 1).map(|s| s.to_string());
        if toks.get(pos + 2) == Some(&"port") {
            port = toks.get(pos + 3).and_then(|p| p.parse().ok());
        }
    }
    Some((user, ip, port))
}

pub struct SudoCommand {
    pub actor: String,
    pub target_user: Option<String>,
    pub tty: Option<String>,
    pub pwd: Option<String>,
    pub command: String,
}

/// Success: `narayana : TTY=pts/0 ; PWD=/home/narayana ; USER=root ; COMMAND=/usr/bin/id`
/// Failure: `narayana : a password is required ; PWD=... ; USER=root ; COMMAND=...`
pub fn parse_sudo_command(msg: &str) -> Option<SudoCommand> {
    let (actor, rest) = msg.split_once(" : ")?;
    if actor.is_empty() || actor.contains(' ') {
        return None;
    }
    let mut sudo = SudoCommand {
        actor: actor.to_string(),
        target_user: None,
        tty: None,
        pwd: None,
        command: String::new(),
    };
    for seg in rest.split(" ; ") {
        if let Some(v) = seg.strip_prefix("TTY=") {
            sudo.tty = Some(v.trim().to_string());
        } else if let Some(v) = seg.strip_prefix("PWD=") {
            sudo.pwd = Some(v.trim().to_string());
        } else if let Some(v) = seg.strip_prefix("USER=") {
            sudo.target_user = Some(v.trim().to_string());
        } else if let Some(v) = seg.strip_prefix("COMMAND=") {
            sudo.command = v.trim().to_string();
        }
    }
    if sudo.command.is_empty() {
        return None;
    }
    Some(sudo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sshd_failure_with_invalid_user() {
        let m = "Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2";
        assert_eq!(
            parse_sshd_auth(m),
            Some((
                Some("admin".into()),
                Some("203.0.113.7".into()),
                Some(51234)
            ))
        );
    }

    #[test]
    fn parses_session_and_sudo() {
        let (u, uid) = parse_session_user(
            "pam_unix(lightdm:session): session opened for user lightdm(uid=115) by (uid=0)",
        )
        .unwrap();
        assert_eq!((u.as_str(), uid.as_deref()), ("lightdm", Some("115")));
        let s = parse_sudo_command(
            "narayana : TTY=pts/0 ; PWD=/home/narayana ; USER=root ; COMMAND=/usr/bin/id",
        )
        .unwrap();
        assert_eq!(s.actor, "narayana");
        assert_eq!(s.target_user.as_deref(), Some("root"));
        assert_eq!(s.command, "/usr/bin/id");
        // sudo failure form (observed live from `sudo -n true`):
        let f = parse_sudo_command(
            "narayana : a password is required ; PWD=/home/narayana ; USER=root ; COMMAND=/usr/bin/true",
        )
        .unwrap();
        assert_eq!(f.actor, "narayana");
        assert_eq!(f.target_user.as_deref(), Some("root"));
        assert_eq!(f.command, "/usr/bin/true");
        assert!(f.tty.is_none());
    }

    #[test]
    fn non_auth_messages_rejected() {
        assert!(!is_auth_message("Started Daily apt download activities."));
        assert!(is_auth_message(
            "pam_unix(sudo:auth): authentication failure; logname= uid=1000 user=narayana"
        ));
    }
}
