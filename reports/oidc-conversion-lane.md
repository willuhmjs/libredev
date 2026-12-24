# OIDC account conversion lane

## Audit result and design

The OIDC callback intentionally refused email fallback linking, but the
referenced bind primitive had no mounted route. This lane adds a Coder-style
short-lived signed conversion flow rather than enabling email fallback.

Two initiation modes share `POST /api/v1/users/{user}/oidc/convert`:

- **Self-service:** the caller must use a session for their own account and
  prove the current password. Password attempts use the existing login rate
  limiter.
- **Owner recovery:** another user requires both the durable site-`owner`
  assignment and the normal `update` decision on that user (including token
  scope intersection). The owner does not need the target's password.

Both modes return a five-minute, HMAC-SHA256-signed, HttpOnly `__Host-`
conversion cookie and a same-origin login handoff. The signed state binds the
random OIDC state, target user, expected email, issuer, deployment redirect,
initiator, and admin/self marker. It contains no password or IdP token.

The callback still verifies the authorization code, ID token, nonce, claims,
email policy, and group gate. It then requires an exact target-user/email
match and performs the existing atomic `bind_identity` operation. An existing
subject or user-side link refuses the conversion, which also makes a replayed
successful callback fail closed. Conversion cookies are cleared on conversion
callback outcomes, including malformed/missing query state.

Successful conversion revokes old interactive sessions only (not PATs or
daemon tokens), records initiation and verified completion audits, runs the
existing returning-user reconciliation step, and issues the normal OIDC or
pending-MFA credential. Dormant targets are reactivated only after a successful
bind.

## Owned files

- `crates/libredev-server/src/oidc/conversion.rs` (new): signed state, cookie,
  initiation handler, self-password and owner-RBAC checks, crypto unit tests.
- `crates/libredev-server/src/oidc/handlers.rs`: conditional conversion route,
  login `convert` parameter, callback validation/bind/audit/session integration.
- `crates/libredev-server/src/oidc/mod.rs`: module declaration and route docs.
- `crates/libredev-server/src/oidc/store.rs`: user-side conflict check and a
  per-user Postgres advisory lock so two different subjects cannot be linked
  concurrently to one account.
- `crates/libredev-server/tests/oidc.rs`: wrong password, unauthenticated and
  cross-user routes, owner RBAC, invalid/missing/expired/replayed state,
  email collision/unknown email, self and owner callbacks, audit, and session
  assertions.
- `site/src/lib/api/authn.ts` and `site/src/lib/api/authn.test.ts`: typed API
  handoff and request test; the pre-existing password/OTP tests are retained.
- `site/src/routes/(app)/@me/settings/security/+page.svelte` and
  `route.test.ts`: current-password self-service UI and source contract tests.

## Coordination / non-goals

- No generated files (`openapi.json`, `types.gen.ts`, migrations) were edited.
- No shared `authn` implementation or continuous IdP reconciliation logic was
  changed. Existing concurrent MFA/reconciliation edits in the OIDC files were
  preserved. The conversion only invokes the existing reconciliation step.
- `oidc_routes` remains conditionally mounted and `Mount::Excluded` in the
  OpenAPI inventory, so no snapshot row is required while OIDC is unconfigured.
- No CLI command was added: the signed authorization is deliberately an
  HttpOnly browser cookie and the verified callback is a browser redirect. The
  API response exposes `state` and `login_url` for a future cookie-aware CLI,
  but a bearer-only CLI cannot honestly complete this flow by itself.
- UI verification is green: full site Vitest (114 files / 1199 tests) and
  `svelte-check` (0 errors).
- Backend verification is green in the working tree: `cargo check
  -p libredev-server`, `cargo test -p libredev-server --test oidc`
  (34 passed, 1 ignored), and `cargo test -p libredev-server --lib
  oidc::conversion` (2 passed).
- `cargo test -p libredev-server --test openapi_inventory` still has one
  unrelated failure: `agents/detail.rs::agent_detail_routes` is not classified
  in the shared inventory manifest. This lane did not change that route or
  the manifest/generated snapshot.
