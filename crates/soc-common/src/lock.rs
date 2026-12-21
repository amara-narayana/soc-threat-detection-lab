//! Advisory exclusive file lock for single-instance enforcement.
//! Cooperating processes (collector, detector, socctl transitions) use
//! this to serialize; it is not a security boundary against a hostile
//! same-user process (see docs/THREAT-MODEL.md).

use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("cannot create lock file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("lock {path} is held by pid {holder}")]
    Held { path: PathBuf, holder: String },
}

/// `alerts.ndjson` -> `alerts.lock`, `soc-collector.pid` -> `soc-collector.lock`.
pub fn lock_path_for(file: &Path) -> PathBuf {
    file.with_extension("lock")
}

pub fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn read_holder(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

/// RAII lock guard: removes the lock file on drop if it is still ours.
pub struct FileLock {
    path: PathBuf,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if read_holder(&self.path).as_deref() == Some(std::process::id().to_string().as_str()) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Acquire the lock, retrying briefly while a live holder exists.
/// A lock left by a dead pid is stolen (crash recovery).
/// `attempts` × 50ms is the maximum wait for a live holder.
pub fn acquire_lock(path: &Path, attempts: u32) -> Result<FileLock, LockError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| LockError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    for _ in 0..attempts.max(1) {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = writeln!(f, "{}", std::process::id());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                }
                return Ok(FileLock {
                    path: path.to_path_buf(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let holder = read_holder(path).unwrap_or_else(|| "unknown".to_string());
                let dead = holder
                    .parse::<u32>()
                    .is_ok_and(|pid| pid != std::process::id() && !pid_alive(pid));
                if dead {
                    tracing_lock_note(path, &holder);
                    let _ = std::fs::remove_file(path);
                    continue;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(source) => {
                return Err(LockError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            }
        }
    }
    Err(LockError::Held {
        path: path.to_path_buf(),
        holder: read_holder(path).unwrap_or_else(|| "unknown".into()),
    })
}

fn tracing_lock_note(path: &Path, dead_pid: &str) {
    // soc-common has no tracing dep; stderr note keeps recovery visible.
    eprintln!(
        "warning: stealing stale lock {} (dead pid {dead_pid})",
        path.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_lock(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("soc-lock-test-{}-{name}.lock", std::process::id()))
    }

    #[test]
    fn acquire_excludes_second_holder_and_releases() {
        let path = tmp_lock("excl");
        let _ = std::fs::remove_file(&path);
        let first = acquire_lock(&path, 3).expect("first acquires");
        assert!(path.exists());
        // Same process is a live holder: second acquire must fail fast.
        assert!(matches!(
            acquire_lock(&path, 3),
            Err(LockError::Held { .. })
        ));
        drop(first);
        assert!(!path.exists(), "drop removes lock file");
        let second = acquire_lock(&path, 3).expect("reacquire after release");
        drop(second);
    }

    #[test]
    fn stale_lock_from_dead_pid_is_stolen() {
        let path = tmp_lock("stale");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "999999999\n").unwrap();
        let lock = acquire_lock(&path, 3).expect("stale lock stolen");
        assert_eq!(
            read_holder(&path).as_deref(),
            Some(std::process::id().to_string().as_str())
        );
        drop(lock);
        assert!(!path.exists());
    }

    #[test]
    fn lock_path_replaces_extension() {
        assert_eq!(
            lock_path_for(Path::new("alerts.ndjson")),
            PathBuf::from("alerts.lock")
        );
        assert_eq!(
            lock_path_for(Path::new("soc-collector.pid")),
            PathBuf::from("soc-collector.lock")
        );
    }
}
