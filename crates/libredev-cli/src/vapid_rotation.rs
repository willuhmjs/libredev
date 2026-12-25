//! `libredev server rotate-vapid-keypair` — explicit, confirmed VAPID
//! keypair rotation (domain lane; NOT yet registered).
//!
//! This module is deliberately an *unregistered* implementation: gate 75
//! actively owns `crates/libredev-cli/src/lib.rs` and `src/cli.rs`, so the
//! `mod vapid_rotation;` declaration and the `ServerCommand` variant are an
//! explicit integration handoff documented in
//! `reports/explicit-vapid-key-rotation.md`. Until registered, this file
//! compiles into nothing (it is not part of the module tree).
//!
//! Behavioral shape (independently implemented; the Coder
//! `server_regenerate_vapid_keypair` verb is reference only):
//!
//! - The verb refuses outright when deployment configuration supplies the
//!   VAPID keys. Those settings take precedence over the stored identity, so
//!   "rotating" them would silently do nothing; the honest operator path is
//!   to remove `webpush.vapid_public_key` / `webpush.vapid_private_key` and
//!   restart. No key material is changed by the refusal.
//! - It requires an explicit confirmation: `--confirm rotate`, or — on an
//!   interactive terminal — typing the word `rotate` at a prompt that shows
//!   the current public key and the subscription-deletion consequence. A
//!   non-interactive run without the flag fails instead of prompting into
//!   nothing.
//! - The rotation itself is the server crate's single-transaction flow:
//!   fresh pair generated, invalid subscriptions deleted, the new ENCRYPTED
//!   identity plus the audit row commit together, the shared rotation epoch
//!   notifies every replica at commit, and any failure rolls the whole
//!   transaction back.
//! - Output contains public material only. The private key never leaves the
//!   encrypted settings row, and nothing here reads, prints, logs, or
//!   returns it.

use std::io::{BufRead as _, IsTerminal as _, Write};
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use libredev_config::Deployment;
use libredev_db::single_connection_pool;
use libredev_server::audit::{AuditRecorder, SqlAuditStore};
use libredev_server::webpush::{VapidRotationOutcome, WebpushError, WebpushService};

/// The literal operator confirmation the rotation demands, mirroring the
/// destructive consequence: every stored browser push subscription becomes
/// permanently invalid.
pub const CONFIRM_PHRASE: &str = "rotate";

/// Arguments for `server rotate-vapid-keypair`. The clap definition (a
/// hidden-or-visible `ServerCommand` variant, per the handoff) fills this.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotateVapidKeyPairArgs {
    /// Literal confirmation phrase; must equal [`CONFIRM_PHRASE`].
    pub confirm: Option<String>,
}

/// Resolve the flag-only part of the confirmation gate.
///
/// `Ok(Some(true))` — the flag carries the exact phrase; `Ok(Some(false))` —
/// not possible (wrong phrases are hard errors, never a silent cancel);
/// `Ok(None)` — no flag supplied, the caller must prompt on a terminal.
///
/// # Errors
/// Returns an error when a wrong confirmation phrase was supplied.
pub fn confirmed_by_flag(args: &RotateVapidKeyPairArgs) -> Result<Option<bool>> {
    match args.confirm.as_deref() {
        Some(phrase) if phrase == CONFIRM_PHRASE => Ok(Some(true)),
        Some(phrase) => bail!(
            "--confirm must be exactly `{CONFIRM_PHRASE}` (got {phrase:?}); nothing was rotated"
        ),
        None => Ok(None),
    }
}

/// Run the confirmed rotation against the configured deployment database.
///
/// The caller supplies the already-resolved server `Deployment` (the same
/// loader the `server` verb uses), so flags, env, and config file all land
/// through the standard precedence before this sees a single value.
///
/// # Errors
/// Returns an honest, key-free error when configuration supplies the VAPID
/// keys, the database is unreachable, the transaction fails (nothing
/// changed), or the operator declines/cancels confirmation.
pub async fn rotate_vapid_keypair(
    args: &RotateVapidKeyPairArgs,
    config: &Deployment,
    out: &mut dyn Write,
) -> Result<i32> {
    if config.webpush.is_some() {
        // Mirror of WebpushService's refusal, before any connection: a
        // "rotation" that the configuration precedence would silently
        // ignore is worse than no rotation at all.
        bail!(
            "the Web Push VAPID identity is supplied by deployment configuration \
             (webpush.vapid_public_key / webpush.vapid_private_key), which takes precedence \
             over the stored identity; remove both settings and restart the server to manage \
             the VAPID identity as stored, rotatable key material. Nothing was changed."
        );
    }
    let url = config
        .postgres
        .url
        .as_ref()
        .map(|secret| secret.reveal().to_owned())
        .ok_or_else(|| {
            anyhow!(
                "server rotate-vapid-keypair needs a database URL: set postgres.url, \
                 LIBREDEV_PG_CONNECTION_URL, or pass --postgres-url"
            )
        })?;
    let pool = single_connection_pool(&url).context("could not prepare the deployment database")?;
    let service = WebpushService::new(config.clone(), Some(pool.clone()));

    // Public-only preview for the confirmation prompt. No stored identity
    // yet is honest "first generation" news, not an error at this point.
    let current_public = match service.public_key().await {
        Ok(public) => Some(public),
        Err(WebpushError::Unavailable(_)) | Err(WebpushError::Database) => None,
        Err(error) => return Err(anyhow!(honest_failure(&error))),
    };

    if confirmed_by_flag(args)?.is_none() {
        if !std::io::stdin().is_terminal() {
            bail!(
                "VAPID rotation permanently invalidates every stored browser push \
                 subscription and requires confirmation: pass --confirm rotate \
                 (or run interactively). Nothing was rotated."
            );
        }
        write_confirmation_prompt(current_public.as_deref(), out)?;
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .context("failed to read the confirmation")?;
        if answer.trim() != CONFIRM_PHRASE {
            writeln!(out, "Cancelled; nothing was rotated.")?;
            return Ok(crate::EXIT_OK);
        }
    } else if let Some(current) = current_public.as_deref() {
        // Flag-confirmed non-interactive runs still disclose what changes.
        writeln!(out, "Current VAPID public key: {current}")?;
    }

    let recorder =
        AuditRecorder::new(Arc::new(SqlAuditStore::new(pool))).without_exporters();
    let outcome = service
        .rotate_vapid_identity(None, &recorder)
        .await
        .map_err(|error| anyhow!(honest_failure(&error)))?;
    render_rotation(&outcome, out)?;
    Ok(crate::EXIT_OK)
}

fn write_confirmation_prompt(current_public: Option<&str>, out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "Rotating the deployment VAPID keypair generates a fresh identity, deletes \
         every stored browser push subscription (they can never receive pushes \
         again), and requires every user to re-subscribe from their notification \
         settings. The deployment must hold a root key; existing keys are not \
         retained."
    )?;
    match current_public {
        Some(public) => {
            writeln!(out, "Current VAPID public key: {public}")?;
        }
        None => {
            writeln!(
                out,
                "No stored VAPID identity exists yet; this rotation stores the first one."
            )?;
        }
    }
    write!(out, "Type `{CONFIRM_PHRASE}` to confirm the rotation: ")?;
    out.flush()?;
    Ok(())
}

/// Render the rotation result. Only public material and counters appear.
///
/// # Errors
/// Propagates write failures on the output stream.
pub fn render_rotation(outcome: &VapidRotationOutcome, out: &mut dyn Write) -> Result<()> {
    if let Some(previous) = outcome.previous_public_key.as_deref() {
        writeln!(out, "Previous VAPID public key: {previous}")?;
    }
    writeln!(out, "Rotated the deployment Web Push VAPID keypair.")?;
    writeln!(out, "New VAPID public key: {}", outcome.public_key)?;
    writeln!(
        out,
        "Deleted {} stored subscription(s); they are permanently invalid.",
        outcome.subscriptions_deleted
    )?;
    writeln!(
        out,
        "All server replicas were invalidated through shared rotation epoch {}.",
        outcome.rotation_epoch
    )?;
    writeln!(
        out,
        "Users must create new browser subscriptions before push delivery resumes."
    )?;
    Ok(())
}

/// Map a rotation failure to an honest message. Every [`WebpushError`]
/// variant is already key-free by construction; this only adds the shared
/// prefix and the "nothing changed" guarantee.
fn honest_failure(error: &WebpushError) -> String {
    let detail = match error {
        WebpushError::Configured =>
            "the Web Push VAPID identity is supplied by deployment configuration, which takes \
             precedence over the stored identity; remove webpush.vapid_public_key and \
             webpush.vapid_private_key and restart the server to manage the identity as stored, \
             rotatable key material"
            .to_owned(),
        other => other.to_string(),
    };
    format!("Web Push VAPID rotation failed: {detail}; nothing was changed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use libredev_config::{SecretString, WebpushConfig};
    use libredev_server::webpush::crypto::VapidKeyPair;

    fn configured_deployment() -> (Deployment, String) {
        let pair = VapidKeyPair::generate().expect("test VAPID identity");
        let mut config = Deployment::default();
        let private = pair.private_key_encoded();
        config.webpush = Some(WebpushConfig {
            vapid_public_key: pair.public_key().to_owned(),
            vapid_private_key: SecretString::new(private.clone()),
            vapid_subject: None,
        });
        (config, private)
    }

    #[tokio::test]
    async fn configured_keys_refuse_before_touching_anything_and_never_leak() {
        let (config, private) = configured_deployment();
        let mut out = Vec::new();
        let error = rotate_vapid_keypair(
            &RotateVapidKeyPairArgs {
                confirm: Some(CONFIRM_PHRASE.to_owned()),
            },
            &config,
            &mut out,
        )
        .await
        .expect_err("configured identity must refuse rotation");
        let message = error.to_string();
        assert!(message.contains("webpush.vapid_public_key"), "{message}");
        assert!(message.contains("restart"), "{message}");
        assert!(message.contains("Nothing was changed"), "{message}");
        assert!(!message.contains(&private), "the refusal leaked the private key");
        assert!(out.is_empty(), "a refused rotation must not write any output");
    }

    #[test]
    fn wrong_confirmation_phrase_fails_loudly_and_exact_phrase_confirms() {
        let wrong = RotateVapidKeyPairArgs {
            confirm: Some("yes".to_owned()),
        };
        let error = confirmed_by_flag(&wrong).expect_err("wrong phrase must fail");
        assert!(error.to_string().contains("--confirm must be exactly `rotate`"));

        let exact = RotateVapidKeyPairArgs {
            confirm: Some(CONFIRM_PHRASE.to_owned()),
        };
        assert_eq!(confirmed_by_flag(&exact).expect("flag"), Some(true));

        let missing = RotateVapidKeyPairArgs::default();
        assert_eq!(
            confirmed_by_flag(&missing).expect("no flag"),
            None,
            "no flag defers to the interactive prompt (or the non-TTY refusal)"
        );
    }

    #[test]
    fn rendered_output_carries_public_material_only() {
        let outcome = VapidRotationOutcome {
            previous_public_key: Some("old-public-key".to_owned()),
            public_key: "new-public-key".to_owned(),
            subscriptions_deleted: 12,
            rotation_epoch: 4,
        };
        let mut out = Vec::new();
        render_rotation(&outcome, &mut out).expect("render");
        let rendered = String::from_utf8(out).expect("utf8");
        assert!(rendered.contains("new-public-key"));
        assert!(rendered.contains("old-public-key"));
        assert!(rendered.contains("12 stored subscription"));
        assert!(rendered.contains("epoch 4"));
        assert!(!rendered.to_lowercase().contains("private"));
    }

    #[test]
    fn failure_messages_are_honest_and_key_free() {
        let (config, private) = configured_deployment();
        let message = honest_failure(&WebpushError::Configured);
        assert!(message.contains("restart"));
        assert!(message.contains("nothing was changed"));
        assert!(!message.contains(&private));
        let database = honest_failure(&WebpushError::Database);
        assert!(database.contains("database"), "{database}");
        assert!(!database.to_lowercase().contains("private"));
        assert!(
            WebpushService::new(config, None).identity_is_config_supplied(),
            "the service-level refusal condition matches the CLI precondition"
        );
    }
}
