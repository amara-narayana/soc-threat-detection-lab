use serde::{Deserialize, Serialize};

/// A detection alert: an evidence-backed indicator, never a confirmed
/// compromise. `evidence.event_ids` reference journal cursors in the
/// normalized event buffer (ECS `event.id`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: String,
    pub rule_id: String,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub first_seen: String,
    pub last_seen: String,
    /// Number of contributing events in the firing window.
    pub count: u64,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub users: Vec<String>,
    pub mitre: Mitre,
    pub evidence: Evidence,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mitre {
    pub tactic: String,
    pub technique: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub summary: String,
    #[serde(default)]
    pub event_ids: Vec<String>,
    /// For SSH brute force: a successful sshd login from the same source
    /// was observed inside the firing window.
    #[serde(default, skip_serializing_if = "is_false")]
    pub subsequent_success: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}
