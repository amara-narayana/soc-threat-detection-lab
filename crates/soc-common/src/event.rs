use serde::Serialize;

/// One normalized security event, shaped after Elastic Common Schema (ECS).
/// Fields a source did not provide are omitted (`skip_serializing_if`),
/// never fabricated.
#[derive(Debug, Clone, Serialize)]
pub struct EcsEvent {
    #[serde(rename = "@timestamp")]
    pub timestamp: String,
    pub event: Event,
    pub host: Host,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    pub observer: Observer,
    pub data_stream: DataStream,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Extracted `sudo` context (acting user is `user.name`; this records the
    /// target user and command exactly as logged). Not standard ECS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sudo: Option<SudoInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// Journal cursor when available: stable, unique per journal entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub kind: String,
    pub category: Vec<String>,
    #[serde(rename = "type")]
    pub type_: Vec<String>,
    pub action: String,
    pub outcome: String,
    /// The complete original journal JSON line, preserving every source
    /// field losslessly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Host {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub name: String,
    /// UID parsed from the message itself, e.g. `user lightdm(uid=115)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Source {
    #[serde(rename = "ip", skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Process {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(rename = "pid", skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observer {
    pub name: String,
    #[serde(rename = "type")]
    pub type_: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataStream {
    pub dataset: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SudoInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tty: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "pwd")]
    pub pwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}
