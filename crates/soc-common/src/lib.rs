//! Shared types for the SOC platform: ECS event model and collector config.
//! Only functionality that exists today lives here; storage (Elasticsearch)
//! and detection types will be added alongside their implementations.

pub mod alert;
pub mod config;
pub mod event;
pub mod fsutil;
pub mod lock;

pub use alert::{Alert, Evidence, HistoryEntry, Mitre};
pub use config::{Config, ConfigError};
pub use event::{EcsEvent, SudoInfo};
pub use lock::{acquire_lock, lock_path_for, FileLock, LockError};
