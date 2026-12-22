//! On-disk session store (spec 11 "Session/config dir").
//!
//! The store is a directory of single-purpose plaintext files with mode
//! `0600` inside a `0750` directory: `session` (raw token, trimmed on read),
//! `url`, and `organization`. The default directory is the XDG config home
//! (`$XDG_CONFIG_HOME` or `~/.config`) plus `libredev`, overridable with
//! `--global-config` / `LIBREDEV_CONFIG_DIR`.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use thiserror::Error;
use url::Url;

/// File names inside the session directory.
pub const SESSION_FILE: &str = "session";
/// See [`SESSION_FILE`].
pub const URL_FILE: &str = "url";
/// See [`SESSION_FILE`].
pub const ORGANIZATION_FILE: &str = "organization";

/// Errors from reading or writing the session store.
#[derive(Debug, Error)]
pub enum SessionError {
    /// A store file or the directory could not be read or written.
    #[error("failed to access {}: {source}", path.display())]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying IO error.
        source: std::io::Error,
    },
    /// A stored or supplied URL is not usable.
    #[error("invalid deployment URL {value:?}: {reason}")]
    InvalidUrl {
        /// The rejected value.
        value: String,
        /// Why it was rejected.
        reason: String,
    },
}

/// Validate a deployment URL: absolute, http/https, with a host. Trailing
/// slashes are normalized away so joined API paths stay clean.
///
/// # Errors
///
/// [`SessionError::InvalidUrl`] when the value is not an absolute http(s)
/// URL with a host.
pub fn validate_url(raw: &str) -> Result<Url, SessionError> {
    let trimmed = raw.trim();
    let invalid = |reason: String| SessionError::InvalidUrl {
        value: raw.to_owned(),
        reason,
    };
    let url = Url::parse(trimmed).map_err(|e| invalid(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid(format!(
            "scheme {:?} must be http or https",
            url.scheme()
        )));
    }
    if url.host_str().unwrap_or_default().is_empty() {
        return Err(invalid("missing host".to_owned()));
    }
    let normalized = url.as_str().trim_end_matches('/');
    Url::parse(normalized).map_err(|e| invalid(e.to_string()))
}

/// A view of everything the store holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    /// Raw session token.
    pub token: Option<String>,
    /// Deployment URL the token belongs to.
    pub url: Option<Url>,
    /// Organization the session defaults to.
    pub organization: Option<String>,
}

/// Directory-backed session store.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
}

impl SessionStore {
    /// Default store directory: `$XDG_CONFIG_HOME/libredev` or
    /// `~/.config/libredev` (spec 11).
    #[must_use]
    pub fn default_dir() -> PathBuf {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("libredev");
        }
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("libredev")
    }

    /// Store rooted at `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Directory backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of one of the store's single-purpose files.
    #[must_use]
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Persist a deployment URL (validated) as the `url` file.
    ///
    /// # Errors
    ///
    /// [`SessionError::InvalidUrl`] for a bad URL, [`SessionError::Io`] for
    /// filesystem failures.
    pub fn save_url(&self, url: &Url) -> Result<(), SessionError> {
        write_private(
            &self.ensure_dir()?,
            URL_FILE,
            url.as_str().trim_end_matches('/'),
        )
    }

    /// Persist a raw session token as the `session` file.
    ///
    /// # Errors
    ///
    /// [`SessionError::Io`] for filesystem failures.
    pub fn save_token(&self, token: &str) -> Result<(), SessionError> {
        write_private(&self.ensure_dir()?, SESSION_FILE, token.trim())
    }

    /// Persist the default organization as the `organization` file.
    ///
    /// # Errors
    ///
    /// [`SessionError::Io`] for filesystem failures.
    pub fn save_organization(&self, organization: &str) -> Result<(), SessionError> {
        write_private(&self.ensure_dir()?, ORGANIZATION_FILE, organization.trim())
    }

    /// Read the store. Missing files read as `None`; unreadable content is an
    /// error.
    ///
    /// # Errors
    ///
    /// [`SessionError::Io`] for filesystem failures,
    /// [`SessionError::InvalidUrl`] for a corrupt `url` file.
    pub fn load(&self) -> Result<Session, SessionError> {
        Ok(Session {
            token: read_trimmed(&self.path(SESSION_FILE))?,
            url: read_trimmed(&self.path(URL_FILE))?
                .as_deref()
                .map(validate_url)
                .transpose()?,
            organization: read_trimmed(&self.path(ORGANIZATION_FILE))?,
        })
    }

    /// Delete the stored token (what `logout` does). Missing files are fine.
    ///
    /// # Errors
    ///
    /// [`SessionError::Io`] for filesystem failures other than a missing
    /// file.
    pub fn delete_token(&self) -> Result<(), SessionError> {
        match fs::remove_file(self.path(SESSION_FILE)) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(SessionError::Io {
                path: self.path(SESSION_FILE),
                source,
            }),
        }
    }

    fn ensure_dir(&self) -> Result<PathBuf, SessionError> {
        fs::create_dir_all(&self.dir).map_err(|source| SessionError::Io {
            path: self.dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o750)).map_err(
                |source| SessionError::Io {
                    path: self.dir.clone(),
                    source,
                },
            )?;
        }
        Ok(self.dir.clone())
    }
}

fn read_trimmed(path: &Path) -> Result<Option<String>, SessionError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text.trim().to_owned())),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(SessionError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Write `contents` to `dir/name` with mode `0600`, created atomically at
/// that mode (no world-readable window).
fn write_private(dir: &Path, name: &str, contents: &str) -> Result<(), SessionError> {
    let path = dir.join(name);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path).map_err(|source| SessionError::Io {
        path: path.clone(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|source| SessionError::Io {
            path: path.clone(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_url_accepts_http_and_https() {
        assert_eq!(
            validate_url("https://dev.example.com/").unwrap().as_str(),
            "https://dev.example.com/"
        );
        assert_eq!(
            validate_url(" http://127.0.0.1:3001 ").unwrap().as_str(),
            "http://127.0.0.1:3001/"
        );
    }

    #[test]
    fn validate_url_rejects_non_http_and_hostless() {
        assert!(validate_url("ftp://example.com").is_err());
        assert!(validate_url("not a url").is_err());
        assert!(validate_url("http://").is_err());
    }
}
