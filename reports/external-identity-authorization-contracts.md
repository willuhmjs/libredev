# External Identity Routes and Wire Contracts (authorization hardening lane)

Lane: general-user external-Git identity routes
(`crates/libredev-server/src/external_auth/`), the external-agent identity
wire contract (`crates/libredev-types/src/jobs.rs`), and the typed client for
the mounted external-agent credentials route
(`crates/libredev-client/src/external_agent.rs`).

Nothing is committed; changes are staged in the working tree only. No build,
test, or lint command was executed for this lane (see Validation).

## Route authorization model

Every general-user external-Git route is evaluated against an **owner-scoped
user/external-link resource**: `Resource::new(resources::USER).with_id(owner)
.with_owner(owner).in_any_org()`, addressed by the caller's own user id
(self-addressed by construction — every route acts on `auth.user.id`). The
engine actor carries `auth.authorization_scope()`, so the role floor is
always intersected with the credential's derived scope. The scope **name**
alone is never the decision: an empty or generic scope denies, and an
allow-list-pinned credential must name the owner's user id to reach the link
(an unrelated workspace- or template-pinned PAT fails closed at the scope
intersection, even when it also carries `libredev:all`).

Two gates per route (`handlers.rs` / `device.rs`):

| Route | Credential literal gate | Engine decision |
| --- | --- | --- |
| `GET /external-auth` (list) | `read_personal` | `Action::ReadPersonal` on the owner resource |
| `GET /external-auth/{provider}` (status) | `read_personal` | `Action::ReadPersonal` |
| `GET /external-auth/{provider}/authorize` | `update_personal` | `Action::UpdatePersonal` |
| `GET /external-auth/{provider}/callback` | `update_personal` | `Action::UpdatePersonal` |
| `GET /external-auth/{provider}/device` (begin) | `update_personal` | `Action::UpdatePersonal` |
| `POST /external-auth/{provider}/device` (exchange) | `update_personal` | `Action::UpdatePersonal` |
| `DELETE /external-auth/{provider}` (unlink) | `update_personal` (was `connection:use`) | `Action::UpdatePersonal` |
| `GET /external-auth/{provider}/access-token` | `connection:use` retained (raw token release only) | additionally `Action::ReadPersonal` on the owner resource — the resource ceiling |

`connection:use` alone, `read_personal` alone, a generic `read` PAT, and a
`libredev:all` PAT pinned to any resource other than the owner's user id all
retrieve nothing from the access-token route (403, no link material in the
body). The callback gate precedes the OAuth-state check (personal-read PAT →
403, authorized caller with forged state → 401), so read-only credentials
never learn whether a state was valid.

Not changed (by design): `POST /agent/external-auth/{provider}` remains
`AuthenticatedAgent`-only with the full agent/build/workspace/owner/
organization chain in SQL — no request field can select a different owner or
build — and the template-status lane keeps its template-scoped read +
organization-membership + PAT-resource check.

## Tests written (NOT executed)

All in `crates/libredev-server/src/external_auth/`:

- `tests.rs::general_user_routes_enforce_personal_authorization_ceilings` —
  the full matrix: generic-`read` PAT (403 everywhere personal authority is
  required), `read_personal` PAT, `update_personal` PAT, full browser session
  (`libredev:all`, derived scope `None`, role authority alone), and a
  `libredev:all` + unrelated-`resource:<uuid>` **workspace-pinned PAT** on
  list/status, authorize, callback, device begin/exchange, unlink, and raw
  token release. Includes the headline proof: the workspace-pinned PAT gets
  403 on `access-token` with no link material in the body, while
  `connection:use`+`read_personal`, `connection:use`+`resource:<owner-user>`,
  and the session release only the caller's own token.
- `tests.rs::routes_enforce_auth_isolation_and_redaction` — cross-user link
  isolation, host policy before link lookup, no-store posture, no credential
  bytes in projections.
- `tests/agent_credential_tests.rs::pg_agent_external_auth_is_build_owner_and_host_bound`
  (pg) — the authenticated-agent lane stays build/owner/host-bound.
- `device.rs` in-module tests — flow-state binding, digest-only persistence,
  interval gating (route authority for begin/exchange is covered by the
  ceilings test above).

## External-agent identity wire contract (`libredev-types/src/jobs.rs`)

`ExternalAgentCredentials` now mirrors the mounted credentials route exactly
(as already published in the OpenAPI surface: `command` required, everything
else optional):

- `agent_token: Option<String>` with `skip_serializing_if` — **omitted when
  absent**, so an instance-identity answer carries no `agent_token` key, not
  even `null`; `#[serde(default)]` decodes each shape without the other's key.
- New `identity_provider: Option<String>`, same omission rules.
- `Debug` redaction preserved: `command` is always `<redacted>`,
  `agent_token` renders `<redacted>`/`None` (never the secret);
  `identity_provider` is non-secret and renders normally.

Types tests (`tests/credential_redaction.rs`, updated for the new shape, not
executed): legacy `{command, agent_token}` round-trips with both secrets
redacted in Debug; identity serialization produces exactly
`{command, identity_provider}`; legacy serialization produces exactly
`{agent_token, command}`; a bare `{command}` decodes to both fields `None`.

## Typed client for the mounted credentials route (new)

`crates/libredev-client/src/external_agent.rs` (registered as
`pub mod external_agent;` in `libredev-client/src/lib.rs`):

- `Client::external_agent_credentials(workspace_id, agent_name)` →
  `GET /workspaces/{workspaceId}/external-agent/{agentName}/credentials`,
  decoding `types::jobs::ExternalAgentCredentials`.
- Wiremock tests (not executed): legacy answer asserts the exact
  `{command, agent_token}` key set and round-trip equality; identity answer
  asserts the exact `{command, identity_provider}` key set with **no token
  key** on the wire or after client re-serialization; Debug/output canaries
  assert `format!("{credentials:?}")` contains `<redacted>` and never the
  token or command text.

## Files owned / changed by this lane

- `crates/libredev-server/src/external_auth/handlers.rs` — route gates +
  `external_link_resource` / `authorize_external_link` engine ceiling.
- `crates/libredev-server/src/external_auth/device.rs` — begin/exchange carry
  the personal-update gate + ceiling.
- `crates/libredev-server/src/external_auth/tests.rs` (+ `tests/` submodule) —
  authorization ceiling matrix and isolation tests.
- `crates/libredev-types/src/jobs.rs` — two-shape `ExternalAgentCredentials`.
- `crates/libredev-types/tests/credential_redaction.rs` — construction updated
  for the new fields (compile-required) plus the two-shape/no-token-key test.
- `crates/libredev-client/src/external_agent.rs` (new),
  `crates/libredev-client/src/lib.rs` (one `pub mod` line).
- `reports/external-identity-authorization-contracts.md` (this file).

Deliberately untouched: authenticated-agent runtime/API credential files,
`workspaces/external_agent.rs` (its `ExternalAgentCredentialsView` already
matches the verified projection — no defect reported), the authorization core
(`authorization/`, `authn/`), the OpenAPI surface/inventory, and generated
files.

## Validation still required (not run in this lane)

- `cargo test -p libredev-server` — external_auth module tests (unit) and the
  `pg_`-prefixed tests under `LIBREDEV_TEST_DATABASE_URL`.
- `cargo test -p libredev-types --test credential_redaction`
- `cargo test -p libredev-client` (client module tests + contract suites)
- `cargo clippy` on the touched crates; confirm the security grep gates and
  `security_secret_inventory` still pass with the new `Option` token field.
