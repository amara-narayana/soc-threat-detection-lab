use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum DetectionConfigError {
    #[error("cannot read detection config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid detection config {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid detection config: {0}")]
    Validation(String),
}

/// Threshold rule parameters. Windows/suppression are in seconds.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ThresholdRule {
    pub enabled: bool,
    pub threshold: u64,
    pub window_seconds: u64,
    pub suppression_seconds: u64,
}

impl Default for ThresholdRule {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: 5,
            window_seconds: 300,
            suppression_seconds: 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SuccessAfterFailuresRule {
    pub enabled: bool,
    pub min_prior_failures: u64,
    pub window_seconds: u64,
    pub suppression_seconds: u64,
}

impl Default for SuccessAfterFailuresRule {
    fn default() -> Self {
        Self {
            enabled: true,
            min_prior_failures: 3,
            window_seconds: 300,
            suppression_seconds: 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PasswordSprayRule {
    pub enabled: bool,
    pub min_distinct_users: usize,
    pub window_seconds: u64,
    pub suppression_seconds: u64,
}

impl Default for PasswordSprayRule {
    fn default() -> Self {
        Self {
            enabled: true,
            min_distinct_users: 3,
            window_seconds: 300,
            suppression_seconds: 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SensitiveSudoRule {
    pub enabled: bool,
    pub suppression_seconds: u64,
    /// Basenames of commands considered sensitive when run via sudo
    /// (shells, editors that spawn shells, account/package tools).
    pub commands: Vec<String>,
}

impl Default for SensitiveSudoRule {
    fn default() -> Self {
        Self {
            enabled: true,
            suppression_seconds: 3600,
            commands: [
                "sh",
                "bash",
                "zsh",
                "su",
                "visudo",
                "passwd",
                "chmod",
                "chown",
                "systemctl",
                "apt",
                "apt-get",
                "dpkg",
                "vim",
                "vi",
                "nano",
                "less",
                "more",
                "env",
                "find",
                "python3",
                "perl",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OffHoursRule {
    pub enabled: bool,
    /// Host local-time offset from UTC in minutes (e.g. 330 for UTC+05:30).
    pub utc_offset_minutes: i32,
    /// Allowed local window [start, end) in minutes since local midnight.
    pub allowed_start_minute: u32,
    pub allowed_end_minute: u32,
    pub suppression_seconds: u64,
}

impl Default for OffHoursRule {
    fn default() -> Self {
        Self {
            enabled: true,
            utc_offset_minutes: 330,
            allowed_start_minute: 360,
            allowed_end_minute: 1380,
            suppression_seconds: 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LateralMovementRule {
    pub enabled: bool,
    /// Distinct hosts for the same user inside the window needed to fire.
    pub min_hosts: usize,
    pub window_seconds: u64,
    pub suppression_seconds: u64,
}

impl Default for LateralMovementRule {
    fn default() -> Self {
        Self {
            enabled: true,
            min_hosts: 2,
            window_seconds: 3600,
            suppression_seconds: 3600,
        }
    }
}

/// Detection configuration (`config/detection.toml`).
/// `buffer_path` must match the collector's `buffer_path`; it is repeated
/// here so the detector can run (and be tested) independently.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DetectionConfig {
    pub buffer_path: PathBuf,
    pub alerts_path: PathBuf,
    pub state_path: PathBuf,
    pub poll_seconds: u64,
    pub ssh_bruteforce: ThresholdRule,
    pub sudo_failure_burst: ThresholdRule,
    /// Users whose sudo use is expected administration on this host.
    /// Empty list disables the non-allowlisted-sudo rule.
    pub sudo_allowlisted_users: Vec<String>,
    pub lateral_movement: LateralMovementRule,
    pub ssh_success_after_failures: SuccessAfterFailuresRule,
    pub password_spray: PasswordSprayRule,
    pub sensitive_sudo: SensitiveSudoRule,
    pub off_hours_ssh: OffHoursRule,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            buffer_path: PathBuf::from("data/buffer/auth-events.ndjson"),
            alerts_path: PathBuf::from("data/alerts/alerts.ndjson"),
            state_path: PathBuf::from("data/detection/state.json"),
            poll_seconds: 2,
            ssh_bruteforce: ThresholdRule::default(),
            sudo_failure_burst: ThresholdRule {
                threshold: 3,
                ..Default::default()
            },
            sudo_allowlisted_users: Vec::new(),
            lateral_movement: LateralMovementRule::default(),
            ssh_success_after_failures: SuccessAfterFailuresRule::default(),
            password_spray: PasswordSprayRule::default(),
            sensitive_sudo: SensitiveSudoRule::default(),
            off_hours_ssh: OffHoursRule::default(),
        }
    }
}

impl DetectionConfig {
    pub fn load(path: Option<&Path>) -> Result<Self, DetectionConfigError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path).map_err(|source| DetectionConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: Self = toml::from_str(&text).map_err(|source| DetectionConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), DetectionConfigError> {
        for (name, r) in [
            ("ssh_bruteforce", &self.ssh_bruteforce),
            ("sudo_failure_burst", &self.sudo_failure_burst),
        ] {
            if r.enabled && r.threshold == 0 {
                return Err(DetectionConfigError::Validation(format!(
                    "{name}.threshold must be >= 1"
                )));
            }
            if r.window_seconds == 0 {
                return Err(DetectionConfigError::Validation(format!(
                    "{name}.window_seconds must be >= 1"
                )));
            }
        }
        let lm = &self.lateral_movement;
        if lm.enabled && lm.min_hosts < 2 {
            return Err(DetectionConfigError::Validation(
                "lateral_movement.min_hosts must be >= 2".into(),
            ));
        }
        if lm.window_seconds == 0 {
            return Err(DetectionConfigError::Validation(
                "lateral_movement.window_seconds must be >= 1".into(),
            ));
        }
        let saf = &self.ssh_success_after_failures;
        if saf.enabled && (saf.min_prior_failures == 0 || saf.window_seconds == 0) {
            return Err(DetectionConfigError::Validation(
                "ssh_success_after_failures: min_prior_failures and window_seconds must be >= 1"
                    .into(),
            ));
        }
        let spray = &self.password_spray;
        if spray.enabled && (spray.min_distinct_users < 2 || spray.window_seconds == 0) {
            return Err(DetectionConfigError::Validation(
                "password_spray: min_distinct_users must be >= 2 and window_seconds >= 1".into(),
            ));
        }
        let oh = &self.off_hours_ssh;
        if oh.enabled
            && (oh.allowed_start_minute >= oh.allowed_end_minute
                || oh.allowed_end_minute > 1440
                || !(-1440..1440).contains(&oh.utc_offset_minutes))
        {
            return Err(DetectionConfigError::Validation(
                "off_hours_ssh: require start < end <= 1440 and -1440 < utc_offset_minutes < 1440"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        assert!(DetectionConfig::default().validate().is_ok());
    }

    #[test]
    fn zero_threshold_rejected() {
        let cfg: DetectionConfig = toml::from_str("[ssh_bruteforce]\nthreshold = 0\n").unwrap();
        assert!(cfg.validate().is_err());
    }
}
