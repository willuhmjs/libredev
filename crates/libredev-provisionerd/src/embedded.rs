//! Embedded daemon spawn helper (spec 06 "Deployment shapes"): the server
//! starts the provisioner daemon as a supervised child process with a
//! PSK-style localhost token. Same binary and protocol as external; only
//! the token flavor and transport differ.

use std::path::PathBuf;
use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

use crate::tags::Tags;

/// How to launch and authenticate an embedded daemon child.
#[derive(Clone)]
pub struct EmbeddedConfig {
    /// Path to the provisioner daemon binary (`libredev provisioner`).
    pub binary: PathBuf,
    /// Control-plane gRPC endpoint, e.g. `http://127.0.0.1:3001`.
    pub server_url: String,
    /// Localhost PSK-style token; passed over stdin, never argv.
    pub token: String,
    pub name: String,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub extra_args: Vec<String>,
}

impl std::fmt::Debug for EmbeddedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedConfig")
            .field("binary", &self.binary)
            .field("server_url", &self.server_url)
            .field("token", &"[redacted]")
            .field("name", &self.name)
            .field("provisioners", &self.provisioners)
            .field("tags", &self.tags)
            .field("extra_args", &self.extra_args)
            .finish()
    }
}

impl EmbeddedConfig {
    fn args(&self) -> Vec<String> {
        let mut args = vec![
            "provisioner".to_string(),
            "daemon".to_string(),
            "--server".to_string(),
            self.server_url.clone(),
            "--name".to_string(),
            self.name.clone(),
            "--token-stdin".to_string(),
        ];
        for p in &self.provisioners {
            args.extend(["--provisioner".to_string(), p.clone()]);
        }
        let tags: Vec<String> = self.tags.iter().map(|(k, v)| format!("{k}={v}")).collect();
        if !tags.is_empty() {
            args.extend(["--tags".to_string(), tags.join(",")]);
        }
        args.extend(self.extra_args.iter().cloned());
        args
    }
}

/// A running embedded daemon child. Dropping kills it; [`EmbeddedDaemon::stop`]
/// is graceful (stdin close + SIGTERM, SIGKILL after a grace period).
pub struct EmbeddedDaemon {
    child: Child,
    grace: std::time::Duration,
}

impl EmbeddedDaemon {
    /// Spawn the child with pipes for the token and log capture, then write
    /// the token while keeping stdin open for graceful shutdown.
    pub async fn spawn(cfg: EmbeddedConfig) -> std::io::Result<Self> {
        let mut child = Command::new(&cfg.binary)
            .args(cfg.args())
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin.write_all(cfg.token.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await?;
        }
        Ok(Self {
            child,
            grace: std::time::Duration::from_secs(10),
        })
    }

    #[must_use]
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    /// Close stdin and send SIGTERM, escalating to SIGKILL after the grace period.
    pub async fn stop(mut self) -> std::io::Result<std::process::ExitStatus> {
        drop(self.child.stdin.take());
        if self.child.try_wait()?.is_none() {
            terminate(&mut self.child).await?;
        }
        match tokio::time::timeout(self.grace, self.child.wait()).await {
            Ok(status) => status,
            Err(_) => {
                self.child.start_kill()?;
                self.child.wait().await
            }
        }
    }

    /// Kill the child when the token fires.
    pub async fn run_until(
        mut self,
        cancel: CancellationToken,
    ) -> std::io::Result<std::process::ExitStatus> {
        tokio::select! {
            () = cancel.cancelled() => self.stop().await,
            status = self.child.wait() => status,
        }
    }
}

#[cfg(unix)]
async fn terminate(child: &mut Child) -> std::io::Result<()> {
    let pid = child
        .id()
        .ok_or_else(|| std::io::Error::other("embedded daemon has no process id"))?;
    let status = Command::new("/bin/kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .await?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "SIGTERM failed with status {status}"
        )))
    }
}

#[cfg(not(unix))]
async fn terminate(child: &mut Child) -> std::io::Result<()> {
    child.start_kill()
}

impl Drop for EmbeddedDaemon {
    fn drop(&mut self) {
        // kill_on_drop on the tokio child handles the actual kill.
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[cfg(unix)]
    async fn spawn_script(source: &str) -> (EmbeddedDaemon, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!("libredev-embedded-{}", uuid::Uuid::now_v7()));
        tokio::fs::create_dir(&dir)
            .await
            .expect("create script directory");
        let path = dir.join("child.sh");
        tokio::fs::write(&path, source).await.expect("write script");
        let mut permissions = tokio::fs::metadata(&path)
            .await
            .expect("script metadata")
            .permissions();
        permissions.set_mode(0o700);
        tokio::fs::set_permissions(&path, permissions)
            .await
            .expect("make script executable");
        let ready = PathBuf::from(format!("{}.ready", path.display()));
        let daemon = EmbeddedDaemon::spawn(EmbeddedConfig {
            binary: path.clone(),
            server_url: "http://127.0.0.1:3001".into(),
            token: "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            name: "built-in".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::new(),
            extra_args: vec![],
        })
        .await
        .expect("spawn script");
        // Generous budget: under full-workspace parallel load a /bin/sh
        // spawn can exceed a second, and these tests exercise stop
        // escalation, not spawn latency.
        for _ in 0..500 {
            if tokio::fs::try_exists(&ready)
                .await
                .expect("check readiness")
            {
                return (daemon, dir);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("script did not become ready");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_closes_stdin_before_escalating() {
        let (mut daemon, dir) = spawn_script(
            "#!/bin/sh\ntrap '' TERM\nIFS= read -r token\ntouch \"$0.ready\"\nwhile IFS= read -r line; do :; done\nexit 43\n",
        )
        .await;
        let stdin = daemon
            .child
            .stdin
            .as_mut()
            .expect("stdin remains open after token delivery");
        stdin
            .write_all(b"still-connected\n")
            .await
            .expect("write after token");
        stdin.flush().await.expect("flush after token");
        daemon.grace = Duration::from_secs(2);
        let status = daemon.stop().await.expect("stop after stdin close");
        assert_eq!(status.code(), Some(43));
        tokio::fs::remove_dir_all(dir)
            .await
            .expect("remove scripts");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_allows_sigterm_to_finish_within_grace() {
        let (mut daemon, dir) = spawn_script(
            "#!/bin/sh\nIFS= read -r token\ntrap 'exit 42' TERM\ntouch \"$0.ready\"\nwhile :; do sleep 1; done\n",
        )
        .await;
        daemon.grace = Duration::from_secs(3);
        let status = daemon.stop().await.expect("stop on SIGTERM");
        assert_eq!(status.code(), Some(42));
        tokio::fs::remove_dir_all(dir)
            .await
            .expect("remove scripts");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_kills_a_child_that_ignores_sigterm_after_grace() {
        use std::os::unix::process::ExitStatusExt as _;

        let (mut daemon, dir) = spawn_script(
            "#!/bin/sh\nIFS= read -r token\ntrap 'touch \"$0.term\"' TERM\ntouch \"$0.ready\"\nwhile :; do :; done\n",
        )
        .await;
        daemon.grace = Duration::from_millis(500);
        let status = daemon.stop().await.expect("kill after grace");
        assert_eq!(status.signal(), Some(9));
        assert!(
            tokio::fs::try_exists(dir.join("child.sh.term"))
                .await
                .expect("check SIGTERM marker"),
            "SIGTERM must precede escalation"
        );
        tokio::fs::remove_dir_all(dir)
            .await
            .expect("remove scripts");
    }

    #[test]
    fn argv_carries_identity_but_never_the_token() {
        let cfg = EmbeddedConfig {
            binary: "/usr/bin/true".into(),
            server_url: "http://127.0.0.1:3001".into(),
            token: "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            name: "built-in".into(),
            provisioners: vec!["terraform".into()],
            tags: Tags::from([("scope".into(), "organization".into())]),
            extra_args: vec![],
        };
        let args = cfg.args();
        assert!(args.contains(&"--token-stdin".to_string()));
        assert!(!args.iter().any(|a| a.contains("ldv_pr_")));
        assert!(args.contains(&"scope=organization".to_string()));
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("0123456789abcdef"));
        assert!(debug.contains("[redacted]"));
    }
}
