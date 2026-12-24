# Passkey personal and step-up authorization lane

## Scope and shared-file coordination

- `crates/libredev-server/src/mfa/handlers.rs`: personal gates and the
  factor-removal step-up for `list_passkeys`, `mfa_status`, and
  `delete_passkey`. `list_passkeys` previously had no scope or RBAC check at
  all; `delete_passkey` accepted self or the coarse `Role::Owner` bit without
  `require_scope`, the engine, or a fresh primary proof.
- `crates/libredev-server/src/mfa/stepup.rs`: unchanged behavior; the pure
  `fresh_primary_proof` gate and the `428`/`410` builders are reused as-is
  (unit tests extended only where the window matrix already lived).
- `crates/libredev-server/src/authorization/resolve.rs`: no dedicated
  personal resource was needed — `resources::USER` was added to
  `PERSONAL_SELF_SERVICE_RESOURCES`, so `personal_self_service_floor()` (User
  level, `read_personal`/`update_personal`, owner-attached rows only) covers
  the MFA self-service surfaces exactly like the Git SSH and Web Push lanes.
  Engine/model core untouched.
- `crates/libredev-client/src/endpoints.rs` (MFA section): step-up-aware
  helpers and honest docs (below).
- `site/src/lib/api/mfa.ts`, the account-security page and its tests, and
  `crates/libredev-server/tests/mfa.rs`: retry parity and the authorization
  matrices.

## Server behavior after the fix

- Self-service reads (`GET /auth/mfa/status`, `GET /auth/webauthn/passkeys`):
  the `read_personal` credential literal (`AuthContext::require_scope`) and
  then `Action::ReadPersonal` through the engine against the caller's own
  owner-attached `user` row. Full sessions and `libredev:all` credentials
  pass the literal via the wildcard; the resolve-layer floor carries ordinary
  members through the engine.
- Self deletion (`DELETE /auth/webauthn/passkeys/{id}` where the row is the
  caller's): `update_personal` literal + `Action::UpdatePersonal` on the same
  owner-attached row, then the same fresh primary proof as `mfa_disable` and
  `admin_reset_factors`.
- Cross-user deletion: fetch-then-authorize with the concrete target row —
  `Action::Delete` on the `user` row through the engine (personal floor can
  never fire for a foreign owner), then the `user:manage` literal, then the
  fresh primary proof on the actor's own session. A refused RBAC decision
  answers the uniform `404` (identical message to an unknown id), so foreign
  and unknown rows stay indistinguishable.
- Ordering guarantee: every gate (scope literal, engine verdict, fresh proof)
  runs before `store.delete_passkey`; a refused attempt cannot change the
  row. The audit event carries `owner_user_id` and `cross_user` facts only —
  identity plus counts, never factor material.
- Pending-MFA actors keep the pre-existing restriction: status stays
  reachable (the signup gate polls its own factor state), while the passkey
  listing and deletion stay `AuthContext` (full-session) routes and answer
  `401` to a pending cookie; the pending path never widens through the new
  personal gate.

## Credential matrix (pinned by `crates/libredev-server/tests/mfa.rs`)

`passkey_surface_gates_on_the_personal_credential_tiers`:

| PAT scope          | list/status | self delete |
| ------------------ | ----------- | ----------- |
| empty              | 403         | —           |
| `read`             | 403         | —           |
| `update_personal`  | 403         | 428 (passes scopes, no primary `amr`) |
| `read_personal`    | 200         | 403, row unchanged |
| `libredev:all`     | 200         | 428 (no primary `amr`) |
| `read_personal` + `resource:<other-uuid>` | 403 (engine pin fails closed) | — |

`self_passkey_deletion_demands_a_fresh_primary_proof` (owner A / member
session arms) and `cross_user_passkey_deletion_requires_admin_rbac_and_a_fresh_proof`
(owner A's key, owner B acting):

- Stale session (module clock past the 600s window) answers `428` with
  `challenge.reason = "factor_removal"` and the key survives; a replay on the
  same session inside the window completes with `204` (clock reset stands in
  for a fresh first factor).
- Owner B's full-scope, `user:manage`, and `user:manage` + foreign
  `resource:` allow-list PATs: the first two get the `428` (never a bypass);
  the allow-listed one cannot address owner A's row and gets the uniform
  `404`. All three leave the row in place.
- A member without cross-user authority gets the byte-identical `404`
  envelope for A's key and for a random uuid.

`pending_sessions_keep_their_mfa_only_reach_on_the_passkey_surface` pins the
pending arms (200 status / 401 list / 401 delete, row unchanged).

## Client retry contract (same step-up as enrollment/TOTP disable)

- Rust SDK (`crates/libredev-client/src/endpoints.rs`, MFA section): new
  `requires_step_up(&Error)` detector (`Error::Api` with status 428 — the
  typed `libredev-types` envelope has no `challenge` field and
  `PRECONDITION_REQUIRED` decodes to `ErrorCode::Unknown`, so the status is
  the stable detector) and `with_step_up_retry(action, prove)`, the Rust
  mirror of the site's `withStepUpRetry`: on `428`, run `prove` once (any
  fresh-first-factor mint, e.g. re-`login`), replay `action` once, never
  loop. Safe to replay because the gate precedes any mutation.
  `delete_passkey` now documents the gate (personal scope, cross-user
  `user:manage` + RBAC, uniform `404`) alongside `mfa_enroll`, `mfa_disable`,
  and `admin_reset_mfa_factors`.
- Site: the account-security page (`site/src/routes/(app)/@me/settings/security/+page.svelte`)
  wraps `deletePasskey` in `withStepUpRetry`, matching the existing
  enrollment and `disableTotp` call sites; `site/src/lib/api/mfa.ts`
  documents the challenge contract. `mfa.test.ts` pins that a stale-session
  delete rejects with the 428 envelope including the parsed `challenge`
  (shape `withStepUpRetry` keys on); `route.test.ts` pins the page-level
  parity across delete/enroll/disable.

## Files changed in this pass

- `crates/libredev-client/src/endpoints.rs` — MFA section:
  `requires_step_up`, `with_step_up_retry`, `delete_passkey` /
  `list_passkeys` / `admin_reset_mfa_factors` documentation; the impl block
  was split around the two free functions (they must not live inside
  `impl Client`).
- `site/src/routes/(app)/@me/settings/security/+page.svelte` — deletion
  replays through `withStepUpRetry`.
- `site/src/lib/api/mfa.ts` — step-up contract documented on `deletePasskey`.
- `site/src/lib/api/mfa.test.ts` — 428-challenge propagation test for the
  delete.
- `site/src/routes/(app)/@me/settings/security/route.test.ts` — passkey
  step-up parity tests (source-scan style, matching the file's existing
  pattern).
- This report.

Server-side gate code (`mfa/handlers.rs`, the `resolve.rs` floor entry, and
the `tests/mfa.rs` matrices) was already in the tree at the start of this
pass; it was audited symbol-by-symbol against `authn` (`SCOPE_*` literals,
`require_scope`, `AuthMethod::None`), `authorization` (`Action::ReadPersonal`
/ `UpdatePersonal`, `Authorizer::from_context` / `decision` / `require`,
`Decision::is_deny`, `Resource` builder, the attached floor) and the `mfa`
module (`step_up_window`, store surface, budgets) with no mismatches found.
The compile errors the earlier pass targeted (the non-exhaustive
`step_up_methods` match, the probe `Option<Uuid>` fact reads, the unused
`primary_outcome` parameter) are already corrected in the tree.

## Validation status

Not executed (write-only pass): no `cargo check`/`cargo test`, no `vitest`,
no site build. Structural checks were limited to symbol audits and brace
balance on the touched files. Required before merge: `cargo check` +
`cargo test -p libredev-server --test mfa --no-run` (then the matrix run
against the in-memory harness), `cargo test -p libredev-client`, the SDK
doc-test for `with_step_up_retry`, and `pnpm -C site test` (mfa, security
route) plus the Svelte check pass.
