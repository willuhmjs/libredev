//! The two-variable bootstrap contract (spec 38 section 4), consumed verbatim
//! by every lane:
//!
//! | Input             | Flag               | Env                     | Value |
//! |-------------------|--------------------|-------------------------|-------|
//! | Control plane URL | `--agent-url`      | `LIBREDEV_AGENT_URL`    | The deployment's canonical access URL (the value the parent received). |
//! | Bootstrap token   | `--agent-token`    | `LIBREDEV_AGENT_TOKEN`  | Single-use child bootstrap credential (`ldv_ag_` grammar). |
//!
//! Precedence: flag beats env; `--agent-token-file` /
//! `LIBREDEV_AGENT_TOKEN_FILE` is the documented fallback location, and the
//! controller always uses the exec env. Nothing else may be required;
//! everything else arrives over `GET /manifest`.
//!
//! Bootstrap validation failures are fatal exit 2 with stable `LDC10`..
//! `LDC12` messages (see [`crate::config::ConfigError::code`]); `LDC13` is the
//! runtime verdict that the server rejected a grammatically valid bootstrap
//! credential as consumed or expired ([`BootstrapRejected`]).

use std::collections::{BTreeMap, HashMap};

use thiserror::Error;

/// Control plane URL environment input.
pub const ENV_URL: &str = "LIBREDEV_AGENT_URL";
/// Bootstrap (or build-scoped) token environment input.
pub const ENV_TOKEN: &str = "LIBREDEV_AGENT_TOKEN";
/// Documented token file fallback location.
pub const ENV_TOKEN_FILE: &str = "LIBREDEV_AGENT_TOKEN_FILE";
/// Control plane URL flag (beats [`ENV_URL`]).
pub const FLAG_URL: &str = "--agent-url";
/// Bootstrap token flag (beats [`ENV_TOKEN`]).
pub const FLAG_TOKEN: &str = "--agent-token";
/// Token file flag (beats [`ENV_TOKEN_FILE`]).
pub const FLAG_TOKEN_FILE: &str = "--agent-token-file";
/// Authentication mechanism flag (beats `LIBREDEV_AGENT_AUTH`).
pub const FLAG_AUTH: &str = "--auth";
/// Instance-identity agent selector flag (beats `LIBREDEV_AGENT_NAME`).
pub const FLAG_AGENT_NAME: &str = "--agent-name";
/// Positional subcommand the controller execs (`libredev_agent agent`).
pub const POSITIONAL_SUBCOMMAND: &str = "agent";
/// In-container agent binary path the controller uploads and execs
/// (spec 38 section 3 steps 5 and 7).
pub const AGENT_BINARY_PATH: &str = "/usr/local/lib/libredev/libredev_agent";

/// Flag-level bootstrap inputs; `Some` value always beats the environment
/// equivalent (spec 38 section 4 precedence rule).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapOverrides {
    /// Value of `--agent-url`.
    pub url: Option<String>,
    /// Value of `--agent-token`.
    pub token: Option<String>,
    /// Value of `--agent-token-file`.
    pub token_file: Option<String>,
    /// Value of `--auth` (`token` or a cloud instance-identity provider).
    pub auth: Option<String>,
    /// Value of `--agent-name`, used to disambiguate shared instance IDs.
    pub agent_name: Option<String>,
    /// True when the process was execed in the controller's child form
    /// (`libredev_agent agent`, spec 38 section 3 step 7). Distinguishes a
    /// bootstrap child from a parent agent that shares the same two
    /// environment variables.
    pub exec_subcommand: bool,
}

impl BootstrapOverrides {
    /// Parse the process argument list (argv without the program name). The
    /// leading `agent` subcommand is accepted so the controller exec form and
    /// the flag form share one entry point.
    pub fn from_args<I, S>(args: I) -> Result<Self, BootstrapArgError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut overrides = Self::default();
        let mut args = args.into_iter().map(Into::into).peekable();
        if args.peek().is_some_and(|arg| arg == POSITIONAL_SUBCOMMAND) {
            args.next();
            overrides.exec_subcommand = true;
        }
        while let Some(arg) = args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_owned())),
                None => (arg.as_str(), None),
            };
            let flag = flag.to_owned();
            let target = match flag.as_str() {
                FLAG_URL => Some(&mut overrides.url),
                FLAG_TOKEN => Some(&mut overrides.token),
                FLAG_TOKEN_FILE => Some(&mut overrides.token_file),
                FLAG_AUTH => Some(&mut overrides.auth),
                FLAG_AGENT_NAME => Some(&mut overrides.agent_name),
                _ => None,
            };
            let Some(target) = target else {
                return Err(BootstrapArgError::Unknown(arg));
            };
            *target = Some(match inline {
                Some(value) => value,
                None => args.next().ok_or(BootstrapArgError::MissingValue(flag))?,
            });
        }
        Ok(overrides)
    }

    /// True when no flag carried a bootstrap input and the process was not
    /// execed in the child form.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.url.is_none() && self.token.is_none() && self.token_file.is_none()
    }

    /// True when this process is a bootstrap child: execed in the controller's
    /// child form or given bootstrap flags. Only such a process may hit
    /// `LDC13`; a parent agent's credential is never a bootstrap.
    #[must_use]
    pub fn bootstrap_in_use(&self) -> bool {
        self.exec_subcommand || !self.is_empty()
    }
}

/// Malformed bootstrap flag usage (exit 2 class).
#[derive(Debug, Error)]
pub enum BootstrapArgError {
    #[error("unknown argument {0}")]
    Unknown(String),
    #[error("{0} requires a value")]
    MissingValue(String),
}

/// Grammatical bootstrap rejection surface: the server refused a token that
/// parses (`LDC13`). The child exits 2; the controller supervision loop
/// re-injects a freshly minted credential (spec 38 section 3 step 7).
#[derive(Debug, Error)]
#[error(
    "LDC13: bootstrap credential rejected by the control plane as consumed or expired (docs: ldc13); the controller re-injects a fresh one"
)]
pub struct BootstrapRejected;

/// Whether a failed first `hello` means the injected credential is dead.
///
/// Only the initial hello of a process that loaded no persisted token can be
/// a bootstrap rejection; everything later is ordinary connectivity and keeps
/// the spec 07 reconnect posture.
#[must_use]
pub const fn is_bootstrap_rejection(status: u16) -> bool {
    matches!(status, 401)
}

/// Names the parent agent must remove from every command environment before
/// it reaches a container-bound path (spec 38 section 4, parity with the
/// reference env filter and stricter than its Docker-scope posture):
/// `DOCKER_*`, `LIBREDEV_AGENT_TOKEN`, `LIBREDEV_WORKSPACE_AGENT_NAME`, and
/// `LIBREDEV_AGENT_*_ENABLE`-class inputs.
#[must_use]
pub fn is_container_bound_scrubbed(name: &str) -> bool {
    const PREFIX: &str = "LIBREDEV_AGENT_";
    const SUFFIX: &str = "_ENABLE";
    name.starts_with("DOCKER_")
        || matches!(name, ENV_TOKEN | "LIBREDEV_WORKSPACE_AGENT_NAME")
        || (name.len() > PREFIX.len() + SUFFIX.len()
            && name.starts_with(PREFIX)
            && name.ends_with(SUFFIX))
}

/// Remove every container-bound-scrubbed entry from `env` in place.
pub fn scrub_container_bound_env<S>(env: &mut HashMap<String, String, S>) {
    env.retain(|name, _| !is_container_bound_scrubbed(name));
}

/// Build the child agent exec environment exactly as spec 38 sections 4 and 9
/// define it: the config's `containerEnv` minus scrubbed names, plus the
/// bootstrap variables. `containerEnv` may not override the two bootstrap
/// variables, and nothing from the parent process is carried. A plain-http
/// endpoint additionally rides `LIBREDEV_AGENT_ALLOW_INSECURE=1` (the env is
/// built from scratch; without it the https default refuses an http access
/// URL the deployment itself issued). Lock-step mirror of the server's
/// `devcontainers::docker::exec_bootstrap_env`.
///
/// The returned `KEY=VALUE` strings are sorted by name for stable audits and
/// tests.
#[must_use]
pub fn exec_bootstrap_env(
    container_env: &[(String, String)],
    url: &str,
    token: &str,
) -> Vec<String> {
    let mut env: BTreeMap<String, String> = container_env
        .iter()
        .filter(|(name, _)| {
            !is_container_bound_scrubbed(name) && name != ENV_URL && name != ENV_TOKEN
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    env.insert(ENV_URL.to_owned(), url.to_owned());
    env.insert(ENV_TOKEN.to_owned(), token.to_owned());
    if url.starts_with("http://") {
        env.insert("LIBREDEV_AGENT_ALLOW_INSECURE".to_owned(), "1".to_owned());
    }
    env.into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn flags_parse_with_equals_and_separate_value_forms() {
        let overrides = BootstrapOverrides::from_args([
            "agent",
            "--agent-url",
            "https://cp.example",
            "--agent-token=tok",
            "--agent-token-file",
            "/run/secrets/token",
        ])
        .expect("controller exec form plus flags parses");
        assert_eq!(overrides.url.as_deref(), Some("https://cp.example"));
        assert_eq!(overrides.token.as_deref(), Some("tok"));
        assert_eq!(overrides.token_file.as_deref(), Some("/run/secrets/token"));
        assert!(overrides.bootstrap_in_use(), "child exec form is bootstrap");
        assert!(BootstrapOverrides::from_args(["agent"]).unwrap().is_empty());
        assert!(
            !BootstrapOverrides::default().bootstrap_in_use(),
            "a bare env-driven parent start is not bootstrap"
        );
    }

    #[test]
    fn unknown_flags_and_missing_values_are_rejected() {
        assert!(BootstrapOverrides::from_args(["--nope"]).is_err());
        assert!(matches!(
            BootstrapOverrides::from_args(["--agent-url"]),
            Err(BootstrapArgError::MissingValue(flag)) if flag == FLAG_URL
        ));
    }

    #[test]
    fn only_the_two_variables_plus_clean_container_env() {
        let container_env = pairs(&[("NODE_ENV", "development"), ("PATH", "/usr/bin")]);
        let env = exec_bootstrap_env(&container_env, "https://cp.example", "ldv_ag_x_y");
        assert_eq!(
            env,
            vec![
                "LIBREDEV_AGENT_TOKEN=ldv_ag_x_y".to_owned(),
                "LIBREDEV_AGENT_URL=https://cp.example".to_owned(),
                "NODE_ENV=development".to_owned(),
                "PATH=/usr/bin".to_owned(),
            ]
        );
    }

    #[test]
    fn container_env_cannot_smuggle_docker_or_parent_inputs() {
        let container_env = pairs(&[
            ("DOCKER_HOST", "unix:///var/run/docker.sock"),
            ("DOCKER_CONTEXT", "host"),
            ("LIBREDEV_AGENT_TOKEN", "stolen"),
            ("LIBREDEV_AGENT_URL", "https://evil.example"),
            ("LIBREDEV_WORKSPACE_AGENT_NAME", "parent"),
            ("LIBREDEV_AGENT_DEVCONTAINERS_ENABLE", "1"),
            ("KEEP_ME", "yes"),
        ]);
        let env = exec_bootstrap_env(&container_env, "https://cp.example", "bootstrap-token");
        assert_eq!(
            env,
            vec![
                "KEEP_ME=yes".to_owned(),
                "LIBREDEV_AGENT_TOKEN=bootstrap-token".to_owned(),
                "LIBREDEV_AGENT_URL=https://cp.example".to_owned(),
            ]
        );
    }

    #[test]
    fn scrubber_targets_named_classes() {
        assert!(is_container_bound_scrubbed("DOCKER_HOST"));
        assert!(is_container_bound_scrubbed("DOCKER_CONTEXT"));
        assert!(is_container_bound_scrubbed("DOCKER_API_VERSION"));
        assert!(is_container_bound_scrubbed("LIBREDEV_AGENT_TOKEN"));
        assert!(is_container_bound_scrubbed("LIBREDEV_WORKSPACE_AGENT_NAME"));
        assert!(is_container_bound_scrubbed(
            "LIBREDEV_AGENT_DEVCONTAINERS_ENABLE"
        ));
        // Not the marker itself, not an unrelated credential, not a bare prefix.
        assert!(!is_container_bound_scrubbed("LIBREDEV_AGENT_NAME"));
        assert!(!is_container_bound_scrubbed("LIBREDEV_AGENT_URL"));
        assert!(!is_container_bound_scrubbed("LIBREDEV_AGENT_"));
        assert!(!is_container_bound_scrubbed("_ENABLE"));
        assert!(!is_container_bound_scrubbed("PATH"));

        let mut env = HashMap::from([
            ("DOCKER_HOST".to_owned(), "unix:///x".to_owned()),
            ("PATH".to_owned(), "/usr/bin".to_owned()),
        ]);
        scrub_container_bound_env(&mut env);
        assert_eq!(env.len(), 1);
        assert!(env.contains_key("PATH"));
    }

    #[test]
    fn bootstrap_rejection_is_401_only() {
        assert!(is_bootstrap_rejection(401));
        assert!(!is_bootstrap_rejection(403));
        assert!(!is_bootstrap_rejection(409));
        assert!(!is_bootstrap_rejection(500));
    }
}
