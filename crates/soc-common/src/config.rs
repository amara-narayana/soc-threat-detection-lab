use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
}

/// Collector configuration (`config/collector.toml`).
/// Relative paths are resolved against the current working directory;
/// run the binaries from the repository root.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub journalctl_path: String,
    /// Durable NDJSON buffer: one normalized ECS event per line.
    pub buffer_path: PathBuf,
    /// Last processed journal cursor (follow mode resume point).
    pub checkpoint_path: PathBuf,
    pub pidfile_path: PathBuf,
    pub dataset: String,
    /// Journal lines longer than this are skipped and counted.
    pub max_line_bytes: usize,
    /// `sync_data` + checkpoint after this many written events
    /// (1 = every event; authentication volume is low).
    pub sync_every_events: usize,
    /// Rotate the buffer (keeping one `.1` generation) when it grows past
    /// this size in bytes. 0 disables rotation.
    pub max_buffer_bytes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            journalctl_path: "journalctl".to_string(),
            buffer_path: PathBuf::from("data/buffer/auth-events.ndjson"),
            checkpoint_path: PathBuf::from("data/buffer/checkpoint.cursor"),
            pidfile_path: PathBuf::from("data/buffer/soc-collector.pid"),
            dataset: "linux.auth.journald".to_string(),
            max_line_bytes: 65_536,
            sync_every_events: 1,
            max_buffer_bytes: 64 * 1024 * 1024,
        }
    }
}

impl Config {
    /// `None` path means built-in defaults. A path that was given must exist.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let c = Config::default();
        assert_eq!(c.dataset, "linux.auth.journald");
        assert!(c.max_line_bytes > 0 && c.sync_every_events >= 1);
    }

    #[test]
    fn parses_partial_toml_over_defaults() {
        let c: Config =
            toml::from_str("dataset = \"linux.auth.journald\"\nmax_line_bytes = 1024\n").unwrap();
        assert_eq!(c.max_line_bytes, 1024);
        assert_eq!(c.journalctl_path, "journalctl");
    }
}
