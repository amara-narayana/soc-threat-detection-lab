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
