//! Deployment-wide prebuild reconciliation controls.
//!
//! This module is intentionally **unregistered** while the CLI integration
//! lane owns `cli.rs` and `lib.rs`. [`command`] and [`parse_from`] provide a
//! standalone clap parser for the same [`PrebuildsArgs`] used by the future
//! root command, so parsing and failure behavior can be tested without
//! registering a command in the root tree. The later integration only needs
//! the module declaration, a `Command::Prebuilds` variant, and a dispatch arm;
//! see `reports/prebuild-pause-resume-cli.md`.
//!
//! The implementation is independent of the Coder enterprise CLI. It consumes
//! the existing typed Rust client method and leaves authorization, durability,
//! auditing, and all server behavior to the mounted prebuild handler.

// Clap's public type names intentionally mirror the command group.
#![allow(clippy::module_name_repetitions)]

use std::io::Write;

use anyhow::{Context as _, Result};
use clap::{Args, FromArgMatches, Subcommand};
use libredev_client::Client;
use libredev_client::types::{ReconciliationRequest, ReconciliationView};

use crate::{EXIT_ERROR, EXIT_OK};

/// Arguments for `libredev prebuilds` (alias `libredev prebuild`).
///
/// This is a normal nested clap `Args` type. [`command`] and [`parse_from`]
/// provide the same grammar as a standalone command without requiring the
/// root `Command` enum to be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Args)]
pub struct PrebuildsArgs {
    /// Reconciliation operation to perform.
    #[command(subcommand)]
    pub action: PrebuildsCommand,
}

/// Prebuild reconciliation operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum PrebuildsCommand {
    /// Pause reconciliation of all prebuild pools.
    Pause,
    /// Resume reconciliation of all prebuild pools.
    Resume,
}

impl PrebuildsCommand {
    /// Whether this operation requests a paused reconciliation state.
    fn paused(self) -> bool {
        match self {
            Self::Pause => true,
            Self::Resume => false,
        }
    }

    /// Operator-facing name used in error context.
    fn verb(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
        }
    }
}

/// Build the standalone `prebuilds` command tree.
///
/// The root integration uses the same [`PrebuildsArgs`] and explicitly adds
/// the `prebuild` alias to its `Command::Prebuilds` variant. Keeping this
/// builder here lets parser tests run before that registration exists.
#[must_use]
pub fn command() -> clap::Command {
    <PrebuildsArgs as Args>::augment_args(
        clap::Command::new("prebuilds")
            .visible_alias("prebuild")
            .about("Manage deployment-wide prebuild reconciliation")
            .subcommand_required(true)
            .arg_required_else_help(true),
    )
}

/// Parse a standalone `prebuilds`/`prebuild` invocation.
///
/// # Errors
/// Returns clap's usage error for a missing or unknown subcommand, or another
/// invalid argument shape.
pub fn parse_from<I, T>(argv: I) -> std::result::Result<PrebuildsArgs, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = command().try_get_matches_from(argv)?;
    <PrebuildsArgs as FromArgMatches>::from_arg_matches(&matches)
}

/// Render the state returned by the server, rather than assuming the requested
/// state was applied.
///
/// # Errors
/// Returns an error when the output stream cannot be written.
pub fn render(state: &ReconciliationView, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "reconciliation_paused: {}", state.reconciliation_paused)?;
    Ok(())
}

/// Execute one parsed prebuild operation with the typed control-plane client.
///
/// SDK API and transport errors are deliberately propagated. The future root
/// dispatcher can use [`execute`] for the same exit-code behavior as the rest
/// of the CLI, or call this function and let the root error handler render the
/// error.
///
/// # Errors
/// Returns an error for RBAC, transport, decoding, or output failures. No
/// success rendering occurs when the reconciliation request fails.
pub async fn run(
    args: PrebuildsArgs,
    client: &Client,
    out: &mut dyn Write,
) -> Result<i32> {
    let paused = args.action.paused();
    let request = ReconciliationRequest { paused };
    let state = client
        .put_prebuild_reconciliation(&request)
        .await
        .with_context(|| {
            format!("could not {} prebuild reconciliation", args.action.verb())
        })?;
    render(&state, out)?;
    Ok(EXIT_OK)
}

/// Execute a prebuild operation and return its process exit code.
///
/// This is the registration-independent counterpart to the root CLI's error
/// adapter: API/transport failures are written to `err` and return
/// [`EXIT_ERROR`], while successful state rendering returns [`EXIT_OK`].
pub async fn execute(
    args: PrebuildsArgs,
    client: &Client,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    match run(args, client, out).await {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(err, "error: {error:#}");
            EXIT_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn args(action: PrebuildsCommand) -> PrebuildsArgs {
        PrebuildsArgs { action }
    }

    #[test]
    fn standalone_parser_accepts_prebuilds_and_prebuild() {
        for (argv, expected) in [
            (vec!["prebuilds", "pause"], PrebuildsCommand::Pause),
            (vec!["prebuild", "pause"], PrebuildsCommand::Pause),
            (vec!["prebuilds", "resume"], PrebuildsCommand::Resume),
            (vec!["prebuild", "resume"], PrebuildsCommand::Resume),
        ] {
            let parsed = parse_from(argv.iter().copied())
                .unwrap_or_else(|error| panic!("{argv:?} must parse: {error}"));
            assert_eq!(parsed.action, expected);
        }
    }

    #[test]
    fn standalone_parser_is_valid_without_root_registration() {
        command().debug_assert();
    }

    #[test]
    fn missing_subcommand_is_a_usage_error_not_a_default() {
        let error = parse_from(["prebuilds"])
            .expect_err("a missing action must not silently succeed");
        assert_eq!(error.exit_code(), 2);
        let rendered = error.render().to_string();
        assert!(rendered.contains("Usage:"), "{rendered}");
        assert!(rendered.contains("pause"), "{rendered}");
        assert!(rendered.contains("resume"), "{rendered}");
    }

    #[test]
    fn unknown_subcommand_is_honest_usage_error() {
        let error = parse_from(["prebuild", "restart"])
            .expect_err("unknown actions must be rejected");
        assert_eq!(error.exit_code(), 2);
        let rendered = error.render().to_string();
        assert!(rendered.contains("unrecognized subcommand"), "{rendered}");
        assert!(rendered.contains("restart"), "{rendered}");
    }

    #[test]
    fn rendering_uses_the_returned_state() {
        for paused in [false, true] {
            let mut out = Vec::new();
            render(
                &ReconciliationView {
                    reconciliation_paused: paused,
                },
                &mut out,
            )
            .expect("render reconciliation state");
            assert_eq!(
                String::from_utf8(out).expect("UTF-8 output"),
                format!("reconciliation_paused: {paused}\n")
            );
        }
    }

    #[tokio::test]
    async fn pause_and_resume_use_exact_typed_wire_requests() {
        for (action, paused) in [
            (PrebuildsCommand::Pause, true),
            (PrebuildsCommand::Resume, false),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("PUT"))
                .and(path("/api/v1/prebuilds/reconciliation"))
                .and(body_json(json!({ "paused": paused })))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "reconciliation_paused": paused
                })))
                .expect(1)
                .mount(&server)
                .await;

            let client = Client::new(server.uri(), "test-token");
            let mut out = Vec::new();
            let code = run(args(action), &client, &mut out)
                .await
                .unwrap_or_else(|error| panic!("{action:?} failed: {error:#}"));
            assert_eq!(code, EXIT_OK);
            assert_eq!(
                String::from_utf8(out).expect("UTF-8 output"),
                format!("reconciliation_paused: {paused}\n")
            );
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn rbac_403_is_nonzero_and_never_renders_success() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v1/prebuilds/reconciliation"))
            .and(body_json(json!({ "paused": true })))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "message": "deployment administrator required",
                "code": "FORBIDDEN",
                "request_id": "req-prebuild-forbidden"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = Client::new(server.uri(), "test-token");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(args(PrebuildsCommand::Pause), &client, &mut out, &mut err).await;
        assert_eq!(code, EXIT_ERROR);
        assert!(out.is_empty(), "failed request wrote success output");
        let err = String::from_utf8(err).expect("UTF-8 error output");
        assert!(err.contains("403"), "{err}");
        assert!(err.contains("FORBIDDEN"), "{err}");
        assert!(err.contains("deployment administrator required"), "{err}");
        server.verify().await;
    }

    #[tokio::test]
    async fn transport_failure_is_nonzero_and_never_renders_success() {
        let server = MockServer::start().await;
        let uri = server.uri();
        drop(server);
        let client = Client::new(uri, "test-token");
        let mut out = Vec::new();
        let mut err = Vec::new();

        let code = execute(
            args(PrebuildsCommand::Resume),
            &client,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, EXIT_ERROR);
        assert!(out.is_empty(), "failed request wrote success output");
        let err = String::from_utf8(err).expect("UTF-8 error output");
        assert!(err.contains("could not resume prebuild reconciliation"), "{err}");
        assert!(err.contains("transport error"), "{err}");
    }
}
