//! Runtime retrieval and lifetime management for Git credentials.
//!
//! The control-plane routes are the only source of these credentials. This
//! module never puts a token in a URL, never includes private key material in
//! an error, and never overwrites an existing SSH identity. A retrieved SSH
//! key is written to a unique temporary file and is removed when the guard is
//! dropped, closed, or the process receives a handled termination signal.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::api::{AgentApi, ExternalAuthResponse, GitSshKeyResponse};

/// Hello capability that permits the agent to call `GET /agent/gitsshkey`.
/// Older servers omit it, so they never receive a speculative credential call.
pub const GIT_SSH_FEATURE: &str = "git-ssh";

#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("agent credential request failed")]
    Request,
    #[error("agent credential response was invalid")]
    InvalidResponse,
    #[error("Git URL is invalid or contains userinfo")]
    InvalidGitUrl,
    #[error("temporary Git identity file operation failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Retrieve and validate one build-scoped external Git credential.
///
/// A linked response contains an access token for use by a Git HTTP header or
/// askpass mechanism. An unlinked response contains only the local login path;
/// callers must not turn that path into a provider URL or append credentials.
pub async fn retrieve_external_auth(
    api: &Arc<dyn AgentApi>,
    provider_id: &str,
    git_url: &str,
) -> Result<ExternalAuthResponse, CredentialError> {
    validate_git_url(git_url)?;
    let response = api
        .external_auth(provider_id, git_url)
        .await
        .map_err(|_| CredentialError::Request)?;
    validate_external_auth_response(&response, provider_id)?;
    Ok(response)
}

/// Fetch the current agent-bound Git SSH keypair without writing it to disk.
pub async fn retrieve_git_ssh_key(
    api: &Arc<dyn AgentApi>,
) -> Result<GitSshKeyResponse, CredentialError> {
    let response = api
        .git_ssh_key()
        .await
        .map_err(|_| CredentialError::Request)?;
    if response.public_key.trim().is_empty()
        || response.private_key.trim().is_empty()
        || response.private_key.contains('\0')
        || response.public_key.contains('\0')
    {
        return Err(CredentialError::InvalidResponse);
    }
    Ok(response)
}

fn validate_git_url(raw: &str) -> Result<(), CredentialError> {
    let url = url::Url::parse(raw.trim()).map_err(|_| CredentialError::InvalidGitUrl)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(CredentialError::InvalidGitUrl);
    }
    Ok(())
}

fn validate_external_auth_response(
    response: &ExternalAuthResponse,
    provider_id: &str,
) -> Result<(), CredentialError> {
    if response.provider_id != provider_id {
        return Err(CredentialError::InvalidResponse);
    }
    let valid = if response.authenticated {
        response.login_url.is_none()
            && response
                .access_token
                .as_deref()
                .is_some_and(|token| !token.trim().is_empty())
    } else {
        response.access_token.is_none()
            && response.login_url.as_deref() == Some(expected_login_url(provider_id).as_str())
    };
    if valid {
        Ok(())
    } else {
        Err(CredentialError::InvalidResponse)
    }
}

fn expected_login_url(provider_id: &str) -> String {
    format!("/api/v1/external-auth/{provider_id}/authorize")
}

/// A temporary private identity file. Dropping this value is the normal
/// cleanup path; `close` exposes cleanup errors to callers that need them.
pub struct TemporaryIdentity {
    path: PathBuf,
    signal_task: Option<tokio::task::JoinHandle<()>>,
    #[cfg(unix)]
    file_identity: FileIdentity,
}

impl std::fmt::Debug for TemporaryIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TemporaryIdentity")
            .field("path", &self.path)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

#[cfg(unix)]
#[derive(Clone, Copy)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

impl TemporaryIdentity {
    /// Path callers can pass to SSH via `-i` or `GIT_SSH_COMMAND`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Remove this exact file, if it still exists. A replaced path is left
    /// alone rather than deleting another user's or process's identity file.
    pub fn close(mut self) -> std::io::Result<()> {
        self.cleanup()
    }

    fn cleanup(&mut self) -> std::io::Result<()> {
        if let Some(task) = self.signal_task.take() {
            task.abort();
        }
        #[cfg(unix)]
        let result = cleanup_path(&self.path, Some(self.file_identity));
        #[cfg(not(unix))]
        let result = cleanup_path(&self.path);
        result
    }

    fn arm_signal_cleanup(&mut self) {
        if self.signal_task.is_some() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let path = self.path.clone();
        #[cfg(unix)]
        let identity = self.file_identity;
        self.signal_task = Some(runtime.spawn(async move {
            wait_for_termination_signal().await;
            #[cfg(unix)]
            let _ = cleanup_path(&path, Some(identity));
            #[cfg(not(unix))]
            let _ = cleanup_path(&path);
        }));
    }
}

impl Drop for TemporaryIdentity {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// An identity selected without taking ownership of a pre-existing file.
pub enum GitSshIdentity {
    Existing(PathBuf),
    Temporary(TemporaryIdentity),
}

impl GitSshIdentity {
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Existing(path) => path,
            Self::Temporary(identity) => identity.path(),
        }
    }

    #[must_use]
    pub fn is_temporary(&self) -> bool {
        matches!(self, Self::Temporary(_))
    }

    /// Close a temporary identity. Existing identities are never removed.
    pub fn close(self) -> std::io::Result<()> {
        match self {
            Self::Existing(_) => Ok(()),
            Self::Temporary(identity) => identity.close(),
        }
    }
}

impl std::fmt::Debug for GitSshIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GitSshIdentity")
            .field("path", &self.path())
            .field("temporary", &self.is_temporary())
            .finish()
    }
}

/// Retrieve an SSH identity only when `identity_file` does not already exist.
/// Existing files (including their contents and permissions) are preserved and
/// returned as `Existing`; otherwise the fetched key is written to a unique
/// owner-only temporary file in the same directory.
pub async fn retrieve_git_ssh_identity(
    api: &Arc<dyn AgentApi>,
    identity_file: &Path,
) -> Result<GitSshIdentity, CredentialError> {
    match std::fs::symlink_metadata(identity_file) {
        Ok(_) => return Ok(GitSshIdentity::Existing(identity_file.to_path_buf())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(CredentialError::Io(error)),
    }
    let key = retrieve_git_ssh_key(api).await?;
    let parent = identity_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = write_temporary_identity(parent, &key.private_key)?;
    temporary.arm_signal_cleanup();
    Ok(GitSshIdentity::Temporary(temporary))
}

/// Write a unique private identity file with `create_new` and mode `0600` on
/// Unix. The returned guard owns cleanup of that exact file.
pub fn write_temporary_identity(
    directory: &Path,
    private_key: &str,
) -> std::io::Result<TemporaryIdentity> {
    use std::io::Write as _;

    let directory_existed = directory.exists();
    std::fs::create_dir_all(directory)?;
    #[cfg(unix)]
    if !directory_existed {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    let temporary = directory.join(format!(
        ".libredev-git-identity-{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(private_key.as_bytes())?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        let file_identity = {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = std::fs::metadata(&temporary)?;
            FileIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        };
        let mut identity = TemporaryIdentity {
            path: temporary.clone(),
            signal_task: None,
            #[cfg(unix)]
            file_identity,
        };
        identity.arm_signal_cleanup();
        Ok(identity)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn cleanup_path(path: &Path, identity: Option<FileIdentity>) -> std::io::Result<()> {
    if let Some(expected) = identity {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.file_type().is_symlink()
                || metadata.dev() != expected.device
                || metadata.ino() != expected.inode
            {
                return Ok(());
            }
        }
    }
    remove_file_if_present(path)
}

#[cfg(not(unix))]
fn cleanup_path(path: &Path) -> std::io::Result<()> {
    remove_file_if_present(path)
}

fn remove_file_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

async fn wait_for_termination_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = ctrl_c => {},
                    _ = terminate.recv() => {},
                }
            }
            Err(_) => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

/// Build an SSH command that references only the identity path, never the
/// private key. Single-quote escaping keeps state-directory paths from becoming
/// shell syntax when scripts consume this value.
#[must_use]
pub fn git_ssh_command(identity: &Path) -> String {
    let path = identity.to_string_lossy().replace('\'', "'\"'\"'");
    format!("ssh -i '{path}' -o IdentitiesOnly=yes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::HttpAgentApi;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const AGENT_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";

    async fn key_server(private_key: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await.unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
            }
            let body = serde_json::json!({
                "public_key": "ssh-ed25519 public",
                "private_key": private_key,
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        (format!("http://{address}"), server)
    }

    fn api(base: &str) -> Arc<dyn AgentApi> {
        Arc::new(HttpAgentApi::new(base, AGENT_TOKEN).expect("API"))
    }

    #[test]
    fn response_debug_redacts_token_key_and_login_url_canaries() {
        let token = "token-canary";
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nkey-canary";
        let external = ExternalAuthResponse {
            provider_id: "github".to_owned(),
            authenticated: true,
            access_token: Some(token.to_owned()),
            login_url: None,
            expires_at: None,
            optional: false,
        };
        let ssh = GitSshKeyResponse {
            public_key: "ssh-ed25519 public".to_owned(),
            private_key: key.to_owned(),
        };
        let rendered = format!("{external:?} {ssh:?}");
        assert!(!rendered.contains(token));
        assert!(!rendered.contains("key-canary"));
        assert!(!rendered.contains("OPENSSH PRIVATE KEY"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn unlinked_response_must_be_the_exact_local_login_path() {
        let provider = "github";
        let mut response = ExternalAuthResponse {
            provider_id: provider.to_owned(),
            authenticated: false,
            access_token: None,
            login_url: Some(expected_login_url(provider)),
            expires_at: None,
            optional: true,
        };
        assert!(validate_external_auth_response(&response, provider).is_ok());
        response.login_url = Some("https://evil.example/steal?access_token=canary".to_owned());
        assert!(validate_external_auth_response(&response, provider).is_err());
        response.login_url = Some(expected_login_url(provider));
        response.access_token = Some("canary".to_owned());
        assert!(validate_external_auth_response(&response, provider).is_err());
    }

    #[test]
    fn temporary_identity_is_owner_only_and_drop_cleans_it() {
        let directory = std::env::temp_dir().join(format!(
            "libredev-agent-credential-test-{}",
            uuid::Uuid::new_v4()
        ));
        let identity = write_temporary_identity(&directory, "private-key-canary").expect("write");
        let path = identity.path().to_path_buf();
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(identity);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn cleanup_does_not_remove_a_replaced_file() {
        let directory = std::env::temp_dir().join(format!(
            "libredev-agent-credential-replace-test-{}",
            uuid::Uuid::new_v4()
        ));
        let mut identity = write_temporary_identity(&directory, "first").expect("write");
        let path = identity.path().to_path_buf();
        std::fs::remove_file(&path).expect("remove original");
        std::fs::write(&path, "replacement").expect("replacement");
        identity.cleanup().expect("cleanup");
        assert_eq!(
            std::fs::read_to_string(&path).expect("preserved"),
            "replacement"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn ssh_command_contains_path_but_never_private_material() {
        let command = git_ssh_command(Path::new("/state with space/id_ed25519"));
        assert!(command.contains("/state with space/id_ed25519"));
        assert!(!command.contains("PRIVATE KEY"));
    }

    #[tokio::test]
    async fn valid_retrieval_and_reconnect_clean_up_each_temporary_identity() {
        let directory = std::env::temp_dir().join(format!(
            "libredev-agent-credential-reconnect-{}",
            uuid::Uuid::new_v4()
        ));
        let identity_file = directory.join("id_ed25519");

        let (base, server) = key_server("first-private-key").await;
        let first = retrieve_git_ssh_identity(&api(&base), &identity_file)
            .await
            .expect("first retrieval");
        server.await.unwrap();
        assert!(first.is_temporary());
        let first_path = first.path().to_path_buf();
        assert_ne!(first_path, identity_file);
        assert_eq!(
            std::fs::read_to_string(&first_path).expect("first key"),
            "first-private-key"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&first_path)
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        first.close().expect("first cleanup");
        assert!(!first_path.exists());

        let (base, server) = key_server("second-private-key").await;
        let second = retrieve_git_ssh_identity(&api(&base), &identity_file)
            .await
            .expect("second retrieval");
        server.await.unwrap();
        let second_path = second.path().to_path_buf();
        assert_ne!(first_path, second_path);
        assert!(!first_path.exists(), "reconnect removed the old identity");
        assert_eq!(
            std::fs::read_to_string(&second_path).expect("second key"),
            "second-private-key"
        );
        second.close().expect("second cleanup");
        assert!(!second_path.exists());
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn existing_identity_is_preserved_without_a_network_request() {
        let directory = std::env::temp_dir().join(format!(
            "libredev-agent-credential-existing-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&directory).expect("directory");
        let identity_file = directory.join("id_ed25519");
        std::fs::write(&identity_file, "existing-private-key").expect("existing key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&identity_file, std::fs::Permissions::from_mode(0o400))
                .expect("permissions");
        }
        // Port 1 is intentionally not a server. Reaching it would fail the
        // test, proving the existing-file fast path did not fetch a key.
        let api = api("http://127.0.0.1:1");
        let identity = retrieve_git_ssh_identity(&api, &identity_file)
            .await
            .expect("existing identity");
        assert!(!identity.is_temporary());
        assert_eq!(identity.path(), identity_file);
        identity.close().expect("existing close");
        assert_eq!(
            std::fs::read_to_string(&identity_file).expect("preserved key"),
            "existing-private-key"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&identity_file)
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o400
            );
        }
        let _ = std::fs::remove_dir_all(directory);
    }
}
