# Verified email change and credential revocation

Date: 2026-12-23
Lane: write-only implementation; no build, test, deployment, or live-system access

## Security decision

The ordinary profile surfaces no longer accept an email replacement. The legacy
`email` JSON member remains decodable so existing clients receive an honest
`VALIDATION_FAILED` response instead of a silently ignored field or an
unverified write. This applies to both `PATCH /users/me` and
`PATCH /users/{user}`; other profile fields retain their existing behavior.

The replacement is an independent Rust workflow, informed by the behavioral
owner-only email-change and profile-update flow in `/home/will/git/coder`, but
not a port of that implementation. The repository remains under
`AGPL-3.0-only` (`LICENSE`).

## Source HTTP surface and DTOs

These are source routes mounted in `crates/libredev-server/src/users/mod.rs`;
no generated OpenAPI, inventory, client, or Svelte file was changed.

| Method and path (under `/api/v1`) | Purpose | Body |
| --- | --- | --- |
| `PUT /users/{user}/email-change` | Start or replace a pending change | `{"email":"new@example.com"}` |
| `POST /users/{user}/email-change` | Verify and commit | `{"challenge_id":"uuid","challenge":"secret"}` |
| `POST /users/{user}/email-change/resend` | Rotate and resend a pending challenge | `{"challenge_id":"uuid"}` |

`{user}` may be `me`, an id, or a username. Start/resend return `202` with only
`challenge_id` and `expires_at`; the plaintext challenge is sent only in the
email. Confirmation returns `204`. Request `Debug` output redacts the challenge.
The surface owner should handle any generated OpenAPI/client/UI follow-up
separately.

## Authority and recent proof

* **Self:** the authenticated account owner needs the existing
  `update_personal` scope, the owner-attached `Action::UpdatePersonal` RBAC
  check, and a fresh LibreDev primary proof. The proof reuses
  `mfa::stepup::fresh_primary_proof`: password, OTP, WebAuthn/passkey, or OIDC
  proof no more than 600 seconds old. Token-only/PAT credentials do not satisfy
  it. A stale or token-only credential receives the existing-shaped `428`
  `email_change` challenge.
* **Another account:** the caller needs `user:manage`, the existing
  `Action::Update` authority on that user, **and** the site-scope `owner` role,
  plus the same fresh proof. An ordinary delegated user administrator therefore
  cannot redirect recovery. The challenge is bound to its initiating actor and
  authority is checked again on resend and confirmation.
* Service accounts and memory-only credential assemblies are refused honestly.
  The durable check recognizes the production rotation decorator through its
  existing `as_any` forwarding; no rotation file was edited.

## Challenge and delivery

* A 32-byte OS-random challenge is encoded once for delivery. The database stores
  only a domain-separated SHA-256 digest bound to challenge id, target id, and
  normalized new address. Plaintext is not logged, audited, or returned by the
  API.
* Addresses are trimmed and lowercased, with conservative dot-atom syntax,
  length, whitespace, and domain-label checks. Uniqueness is checked at start
  and again under the confirmation transaction; the existing live-user unique
  index remains the final race guard.
* Challenges expire after 15 minutes, have one unused row per target, and are
  single-use. Resend requires a 60-second interval and is capped at three total
  sends. Resend rotates the hash, so the previous plaintext fails.
* Delivery uses the existing `libredev-notify` SMTP transport and deployment
  SMTP configuration; boot was not changed. Missing configuration returns
  `503 UNAVAILABLE` before a challenge is inserted. Delivery failure drops the
  pending-transaction state and leaves `users.email` unchanged. The internal
  notification name avoids per-user notification preferences while retaining
  the deployment-wide delivery gate.
* If SMTP accepts a message but the subsequent database commit fails, the
  caller receives an error and must retry; no email address is changed. This
  distributed delivery/commit caveat is intentional rather than a false
  atomic-delivery claim.

## Atomic commit and recovery

Confirmation locks the target and challenge rows and, in one PostgreSQL
transaction:

1. rechecks actor, initiator, current old address, expiry, unused state, hash,
   normalized address, and uniqueness;
2. updates `users.email`;
3. revokes every unrevoked target `api_keys` row (sessions, PATs, provisioner
   and OAuth credentials);
4. marks outstanding `password_reset` OTPs and all unused email-change
   challenges used;
5. writes the user audit diff with `AuditRecorder::record_tx`, which also
   enqueues the audit export outbox row on the same connection.

The strict transactional audit API is deliberate: the compatibility fallback
that can record standalone is not used, because it could split the security
mutation from its audit record. Any failure rolls back the email, revocations,
challenge consumption, audit, and outbox together.

Recovery lookups now re-read the account by id and require the requested address
to still match. Durable OTP issuance and redemption use focused helpers in
`authn/account_credentials.rs`: the user row is locked, the current email and
OTP hash/user binding are checked, and password replacement plus credential
revocation commit together. Memory-only development assemblies retain their
existing store path with a second current-email check. Unchanged-email login,
OTP, passport/passkey step-up, RBAC, and PAT ceilings were not weakened. The
existing owner break-glass `PUT /users/{user}/password` path is unchanged.

## Migration and concurrency

`crates/libredev-db/migrations/0059_verified_email_change.sql` adds
`email_change_challenges`; it does not reuse `one_time_keys`, whose closed reason
set and password-reset hydration make a second challenge domain unsafe. The
migration header records the actual prefix claim and manual Down mirror.

A fresh audit before the claim found `0001`–`0058` contiguous. Gate 64 then
re-audited and claimed `0060_agent_token_expiry.sql`; its header records this
handoff. The observed final chain is 60 files, unique contiguous prefixes
`0001`–`0060`, with no duplicates or gaps. The next free prefix is `0061`; any
later migration lane must re-audit rather than relying on this report.
`reports/migration-coordination.md` records the claim and observed handoff.

No changes were made to `authn/rotation/**`, `boot.rs`, generated files,
OpenAPI/inventory, authorization core, agent credential files, or
`libredev-config`.

## Files changed

* `crates/libredev-server/src/backfill/users.rs`
* `crates/libredev-server/src/users/users_handlers.rs`
* `crates/libredev-server/src/users/model.rs`
* `crates/libredev-server/src/users/mod.rs`
* `crates/libredev-server/src/users/email_change.rs` (new)
* `crates/libredev-server/src/authn/handlers.rs`
* `crates/libredev-server/src/authn/mod.rs`
* `crates/libredev-server/src/authn/account_credentials.rs` (new)
* `crates/libredev-server/tests/verified_email_change.rs` (new)
* `crates/libredev-db/migrations/0059_verified_email_change.sql` (new)
* `reports/migration-coordination.md`
* `reports/verified-email-change-revocation.md` (this report)

## Tests written but NOT executed

Unit tests cover normalization, hash binding, redaction, delegated authority,
fresh/stale/token-only proofs, challenge expiry/actor/single-use context, and
resend bounds. The durable integration suite covers self/admin email refusal,
unconfigured delivery, owner/admin success, delegated-admin denial, stale
step-up, normalization/uniqueness, expiry, replay, resend interval/limit,
session/PAT revocation, old versus new recovery, break-glass reset, token
redaction, and forced-audit-failure rollback of email + revocation + audit +
outbox.

Required validation remains for the validation lane:

```text
cargo test -p libredev-server email_change
cargo test -p libredev-server --test verified_email_change
cargo test -p libredev-db
cargo check -p libredev-server
cargo clippy -p libredev-server --all-targets
cargo fmt --check
bash crates/libredev-db/migrations/validate.sh
```

No site check is required because this lane did not change UI files. The
surface owner should additionally run the repository's OpenAPI/inventory and
client checks if it adds generated surface changes.

## Handoffs

* No Gate 64 rotation edit is required for the implemented durable path. If a
  future assembly cannot expose the same PostgreSQL credential pool, the
  precise handoff is to add a transaction-aware credential-revocation primitive
  to the store/rotation design; do not substitute a post-commit
  `revoke_all_for_user` call, which would reintroduce the atomicity gap.
* No Gate 62 boot edit is required. A future dedicated security mailer, if
  desired, must be wired by the boot owner; this implementation deliberately
  reuses the existing SMTP transport and fails honestly when it is unavailable.
* Generated OpenAPI/inventory/client/Svelte updates are left to the surface
  owner as requested.
