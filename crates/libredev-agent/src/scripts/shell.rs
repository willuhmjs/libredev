//! User shell and working-directory resolution (the `agent/usershell` job in
//! the reference, reduced to what a container entrypoint needs).

use std::path::{Path, PathBuf};

/// Resolve the shell to execute scripts through: `$SHELL` when set, `sh`
/// otherwise.
#[must_use]
pub fn resolve_shell() -> PathBuf {
    match std::env::var("SHELL") {
        Ok(shell) if !shell.trim().is_empty() => PathBuf::from(shell),
        _ => PathBuf::from("sh"),
    }
}

/// Resolve the working directory: the configured `dir` when it exists, the
/// user's home directory otherwise (`ResolveWorkingDirectory` fallback).
#[must_use]
pub fn resolve_working_dir(configured: &str) -> PathBuf {
    let dir = expand_home(configured);
    if dir.is_dir() {
        return dir;
    }
    home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

/// Expand a leading `~` in paths.
#[must_use]
pub fn expand_home(path: &str) -> PathBuf {
    if path == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    }
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_dir())
}

/// Best-effort: ensure `dir` exists (startup scripts may expect it).
///
/// # Errors
///
/// I/O errors from directory creation.
pub fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn working_dir_falls_back_to_home() {
        let missing = std::path::Path::new("/nonexistent/libredev-test-dir-9e1f");
        let got = resolve_working_dir(missing.to_str().expect("utf-8 temp path"));
        assert!(got.is_dir());
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(got, PathBuf::from(home), "fallback is the home directory");
        }
    }

    #[test]
    fn tilde_expansion() {
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(expand_home("~/work"), PathBuf::from(home).join("work"));
        }
        assert_eq!(expand_home("/abs/path"), PathBuf::from("/abs/path"));
    }
}
