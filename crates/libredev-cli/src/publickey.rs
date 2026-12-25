//! `libredev publickey` (alias `pubkey`) — the Git SSH key a deployment
//! authenticates with on the user's behalf.
//!
//! Behavioral shape (the Coder `publickey` verb is reference only; this is
//! an independent implementation):
//!
//! - Every read goes through the typed SDK's `git_ssh_public_key`, whose
//!   `GitSshPublicKey` DTO carries only public material. The private half
//!   exists on a different, agent-only route and is not part of this type,
//!   so it cannot leak through this command's output, logs, or errors.
//! - `--reset` rotates the pair, which invalidates the key on every Git
//!   service it was registered with. That is a destructive, irreversible
//!   mutation, so it requires an explicit confirmation before any request
//!   leaves the process: a typed confirmation phrase at a terminal, or
//!   `--confirm rotate` for non-interactive use. A wrong phrase, an
//!   explicit cancellation, or a non-terminal with no `--confirm` all
//!   fail locally with zero `PUT` traffic.
//! - After a rotation the command re-reads the key with the same plain GET
//!   used without `--reset`, so the printed text always comes from the
//!   server's canonical read.

use std::io::{Read, Write};

use anyhow::{Context as _, Result, bail};

use crate::EXIT_OK;

/// The literal phrase that confirms a rotation, matching the vocabulary of
/// the other confirmed rotations in this CLI (`rotate`).
pub(crate) const CONFIRM_PHRASE: &str = "rotate";

/// Run `libredev publickey` / `libredev pubkey`.
pub(crate) async fn run(
    reset: bool,
    confirm: Option<&str>,
    client: &libredev_client::Client,
    input: &mut dyn Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    if reset {
        // Confirm first: a refusal must not cost a wire request.
        confirm_rotation(confirm, input, input_is_terminal, err)?;
        client.rotate_git_ssh_public_key("me").await?;
    }
    let key = client.git_ssh_public_key("me").await?;
    writeln!(
        out,
        "This is your public key for using git in LibreDev. SSH clones from your \
         workspaces authenticate with the matching private half automatically; it is \
         never shown here."
    )?;
    writeln!(out, "{}", key.public_key.trim())?;
    writeln!(out, "Register it with the Git services you clone from, for example:")?;
    writeln!(out, "> https://github.com/settings/keys/new")?;
    writeln!(out, "> https://gitlab.com/-/user_settings/ssh_keys")?;
    Ok(EXIT_OK)
}

/// Gate the destructive rotation on an exact confirmation phrase. The
/// answer is checked verbatim (a terminal line keeps only its trailing
/// newline stripped, `state.rs`-style); anything other than
/// [`CONFIRM_PHRASE`] — including an empty line, which is how a prompt is
/// cancelled — refuses before any request.
fn confirm_rotation(
    confirm: Option<&str>,
    input: &mut dyn Read,
    input_is_terminal: bool,
    err: &mut dyn Write,
) -> Result<()> {
    let answer = match confirm {
        Some(answer) => answer.to_owned(),
        None => {
            if !input_is_terminal {
                bail!(
                    "--reset requires confirmation and no interactive prompt is available: \
                     rerun with --confirm {CONFIRM_PHRASE}"
                );
            }
            write!(
                err,
                "Regenerate your Git SSH keypair? Every Git service registered with the \
                 current key will need updating, and this action cannot be reverted. Type \
                 `{CONFIRM_PHRASE}` to confirm: "
            )?;
            err.flush()?;
            read_line(input)?
        }
    };
    if answer != CONFIRM_PHRASE {
        bail!("confirmation did not match; the Git SSH keypair was not rotated");
    }
    Ok(())
}

/// Read one line of terminal input (CR-stripped, EOF-tolerant).
fn read_line(input: &mut dyn Read) -> Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = input
            .read(&mut byte)
            .context("cannot read the confirmation from stdin")?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).context("the confirmation is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrase_confirmation_gates_before_any_side_effect() {
        let mut err = Vec::new();
        // An explicit wrong phrase refuses.
        let error = confirm_rotation(
            Some("rotatte"),
            &mut std::io::empty(),
            false,
            &mut err,
        )
        .expect_err("a typo must not rotate");
        assert!(error.to_string().contains("was not rotated"), "{error}");
        // An explicit cancellation phrase (empty) refuses the same way.
        let error = confirm_rotation(Some(""), &mut std::io::empty(), false, &mut err)
            .expect_err("an empty phrase is a cancellation");
        assert!(error.to_string().contains("was not rotated"), "{error}");
        // The exact phrase passes.
        confirm_rotation(Some(CONFIRM_PHRASE), &mut std::io::empty(), false, &mut err)
            .expect("exact phrase confirms");
        assert!(err.is_empty(), "no prompt was rendered for --confirm");
    }

    #[test]
    fn non_terminal_without_confirmation_refuses_before_prompting() {
        let mut err = Vec::new();
        let error = confirm_rotation(None, &mut std::io::empty(), false, &mut err)
            .expect_err("a non-terminal cannot confirm silently");
        let message = error.to_string();
        assert!(message.contains("--confirm rotate"), "{message}");
        assert!(
            !String::from_utf8_lossy(&err).contains("Type `rotate`"),
            "a prompt must not be rendered to a non-terminal"
        );
    }

    #[test]
    fn terminal_prompt_reads_the_typed_phrase() {
        let mut err = Vec::new();
        let mut typed = std::io::Cursor::new(format!("{CONFIRM_PHRASE}\n"));
        confirm_rotation(None, &mut typed, true, &mut err).expect("typed phrase confirms");
        let prompt = String::from_utf8(err).expect("prompt is UTF-8");
        assert!(prompt.contains("cannot be reverted"), "{prompt}");
        assert!(prompt.contains("Type `rotate`"), "{prompt}");

        let mut cancelled = Vec::new();
        let mut typed = std::io::Cursor::new("\n");
        let error = confirm_rotation(None, &mut typed, true, &mut cancelled)
            .expect_err("pressing enter cancels");
        assert!(error.to_string().contains("was not rotated"), "{error}");
    }
}
