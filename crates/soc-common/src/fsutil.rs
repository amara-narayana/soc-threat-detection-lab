use std::path::Path;

/// Tighten an existing file to owner-only (0600) on Unix; no-op elsewhere
/// or when the file does not exist. Best-effort: callers that create the
/// file (buffer/alerts/state) are the primary enforcers.
pub fn ensure_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.permissions().mode() & 0o777 != 0o600 {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
