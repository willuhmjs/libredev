# Git SSH key regeneration confirmation — gate 113

Status: implemented in the write-only frontend lane. **No compilation, tests,
formatters, generators, migrations, commits, pushes, deploys, or live-system
access were run.** Compilation and the focused tests remain required.

## Evidence and independent implementation

LibreDev's `site/src/routes/(app)/@me/settings/ssh-keys/+page.svelte` called
`regenerateGitSshKey('me')` directly from the Regenerate key button. A browser
user could therefore invalidate the key used by existing workspace agents with
one click, without being warned to update Git providers or rebuild affected
workspaces.

Coder's `site/src/pages/UserSettingsPage/SSHKeysPage/SSHKeysPage.tsx:14-61`
was used only as a behavioral reference for requiring a confirmation dialog.
The Svelte implementation, state transitions, focus handling, and tests were
written independently; no proprietary reference implementation was copied.
No CLI/client, server `git_ssh.rs`, generated type, OpenAPI, authorization,
installation, boot, config, or migration file was changed.

## Exact dialog behavior

- The Regenerate key trigger only opens the confirmation. It does not call the
  PUT. The dialog shows the current public key already returned by the existing
  GET query, when one is available; it does not calculate or invent a
  fingerprint and never accepts or renders private key material.
- The dialog title is **Regenerate Git SSH key?** Its description explicitly
  says that regeneration invalidates the current key used by existing workspace
  agents, that Git providers must be updated with the new public key, and that
  affected workspaces may need to be rebuilt.
- **Cancel** and **Escape** close the dialog without calling the mutation. The
  native cancel event and the keydown handler both route through the guarded
  Escape transition. There is no browser `confirm()` substitute and no backdrop
  dismissal path.
- **Regenerate key** inside the dialog is a separate, explicit confirmation.
  The state helper refuses to run unless the dialog is open and not already
  pending. The confirm button is disabled/loading while pending, and the helper
  also guards against duplicate calls before the DOM can update.
- While pending, Cancel and Escape are inert and the dialog remains open. A
  polite live region announces `Regenerating Git SSH key…`; `aria-busy` is set
  on the dialog. A failed PUT leaves the dialog open, shows an assertive
  `role="alert"` error, and permits an honest retry. It does not show success.
- A successful PUT closes the dialog, updates the query cache with only the
  public metadata fields, clears the copied indicator, and announces success in
  both a polite page status region and the existing toast. The success text
  repeats the provider-update and possible-rebuild consequences.
- The dialog uses a native modal `<dialog>` with `showModal()`/`close()`, an
  explicit Tab/Shift+Tab focus wrap, and a safe initial focus on Cancel. Pending
  moves focus to the dialog while both actions are disabled; a failed request
  returns focus to Cancel for retry. Tab keeps focus on the dialog when no
  controls are enabled. Closing restores focus to the triggering Regenerate key
  button. The dialog
  has `aria-modal`, `aria-labelledby`, `aria-describedby` (including the error
  when applicable), and `aria-busy`.
- The existing public-key card, copy-public-key action, GET query options, and
  retrieval behavior are preserved. `publicGitSshKey` constructs a new object
  containing only `user_id`, `public_key`, `created_at`, and `updated_at` before
  the successful result is cached.

## Gate 114 installation-help handoff

The appropriate destination for the deployment-local installation help link is
the regeneration dialog's help area, immediately after the provider-update and
possible-rebuild consequence paragraph and before the current-public-key
block in `git-ssh-key-regeneration-dialog.svelte`. Gate 114 should supply the
link only after its verified public installation page/route exists.

This lane deliberately adds **no installation file edit, `href`, download URL,
or fabricated availability claim**. The link remains a separate handoff for the
installation workflow/gate-114 integrator; it is not required for the confirmation
safety behavior implemented here.

## Tests written (not compiled or executed)

`git-ssh-key-regeneration.test.ts` covers:

- Cancel and Escape each close without any PUT, including an attempted confirm
  after dismissal.
- Explicit confirmation performs exactly one PUT and closes only on success.
- A deferred pending request rejects duplicate confirmation calls.
- Failed PUTs remain open with an honest error and no success result.
- Closed/pending states cannot submit.
- Private and unknown fields are removed from cached/public output.
- The rendered dialog has accessible name/description relationships,
  consequence text, public-key-only content, pending/error live regions, and
  keyboard-operable controls.
- Tab and Shift+Tab focus-wrap decisions, outside-focus containment, and the
  no-enabled-controls case.

`route.test.ts` covers the actual page render with a private-key canary and
pins the trigger/confirm wiring, public-key-only prop/cache flow, Escape and
native-cancel handling, modal/focus-return calls, accessible live regions, and
the documented installation-help handoff without a fabricated link. The existing
`site/src/lib/api/ssh-keys.test.ts` pins `regenerateGitSshKey` to PUT; the new
state tests mock that boundary to count calls. These are Node/SSR and
source-contract tests; a real browser keyboard and screen-reader review is still
part of final validation.

## Files changed

- `site/src/routes/(app)/@me/settings/ssh-keys/+page.svelte`
- `site/src/routes/(app)/@me/settings/ssh-keys/git-ssh-key-regeneration-dialog.svelte` (new)
- `site/src/routes/(app)/@me/settings/ssh-keys/git-ssh-key-regeneration.ts` (new)
- `site/src/routes/(app)/@me/settings/ssh-keys/git-ssh-key-regeneration.test.ts` (new)
- `site/src/routes/(app)/@me/settings/ssh-keys/route.test.ts` (new)
- `reports/git-ssh-key-regeneration-confirmation.md` (new)

## Required later validation

Run, without treating this write-only lane as validation:

```sh
pnpm --dir site check
pnpm --dir site test -- "src/routes/(app)/@me/settings/ssh-keys"
pnpm --dir site lint
pnpm --dir site format:check
```

Also perform the accessible dialog contract review: keyboard-only open,
Cancel, Escape, Tab/Shift+Tab wrapping, focus return, pending duplicate clicks,
failed PUT retry, success announcement, screen-reader name/description/error
announcements, and inspection that no private key appears in the DOM, cache, or
network-facing UI output.
