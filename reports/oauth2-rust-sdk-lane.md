# OAuth2 Rust SDK lane

## Scope and files

Implemented the Rust SDK module only. This lane added:

- `crates/libredev-types/src/oauth2.rs`: shared OAuth2 administration DTOs.
- `crates/libredev-client/src/oauth2.rs`: typed async client methods.
- `crates/libredev-client/tests/oauth2_contracts.rs`: wiremock contract tests.
- Minimal `pub mod oauth2` / `pub use oauth2::*` registrations in the two crate
  roots.
- This report.

No CLI, server, `endpoints.rs`, OpenAPI surface/inventory, `openapi.rs`, or
generated file was edited.

## Mounted routes and exact client methods

All paths below are under the client's `/api/v1` prefix. Client routes require
the `organization_id` query parameter; grant revocation routes deliberately do
not accept a subject parameter.

| Mounted route | Rust client method | Result DTO |
| --- | --- | --- |
| `GET /oauth2/settings` | `get_oauth2_provider_settings()` | `OAuth2ProviderSettings` |
| `PUT /oauth2/settings` | `update_oauth2_provider_settings(&OAuth2ProviderSettings)` | `OAuth2ProviderSettings` |
| `GET /oauth2/clients?organization_id=...` | `list_oauth2_clients(organization_id)` | `Vec<OAuth2Client>` (decodes `OAuth2ClientsResponse`) |
| `POST /oauth2/clients?organization_id=...` | `create_oauth2_client(organization_id, &CreateOAuth2ClientRequest)` | `CreatedOAuth2Client` |
| `GET /oauth2/clients/{client_id}?organization_id=...` | `get_oauth2_client(organization_id, client_id)` | `OAuth2Client` |
| `PATCH /oauth2/clients/{client_id}?organization_id=...` | `update_oauth2_client(organization_id, client_id, &UpdateOAuth2ClientRequest)` | `OAuth2Client` |
| `DELETE /oauth2/clients/{client_id}?organization_id=...` | `delete_oauth2_client(organization_id, client_id)` | `()` (204) |
| `POST /oauth2/clients/{client_id}/secret?organization_id=...` | `rotate_oauth2_client_secret(organization_id, client_id)` | `OAuth2ClientSecretRotation` |
| `GET /oauth2/grants[?user_id=...]` | `list_oauth2_grants(user_id)` | `Vec<OAuth2Grant>` (decodes `OAuth2GrantsResponse`) |
| `DELETE /oauth2/grants/{client_id}` | `revoke_oauth2_grants(client_id)` | `OAuth2RevocationSummary` |
| `DELETE /oauth2/grants` | `revoke_all_oauth2_grants()` | `OAuth2RevocationSummary` |

`None` and `Some("me")` select the calling subject for grant listing. A user id
or exact username is forwarded for the server's site-owner check. Per-app and
all-app revocation always act on the authenticated caller.

The create body is exactly `name`, `icon`, `client_type`, `redirect_uris`, and
`scopes`; the mounted create handler does not accept a `grant_types` body field.
Updates use `PATCH` and include `grant_types`. Settings updates replace both
`enable` and `allow_dynamic_registration` in one document.

## Shared DTOs

`libredev_types::oauth2` (also re-exported at the crate root) contains:

- `OAuth2ProviderSettings`
- `OAuth2Client`
- `CreateOAuth2ClientRequest`
- `UpdateOAuth2ClientRequest`
- `OAuth2ClientSecret`
- `CreatedOAuth2Client`
- `OAuth2ClientSecretRotation`
- `OAuth2ClientsResponse`
- `OAuth2Grant`
- `OAuth2GrantsResponse`
- `OAuth2RevocationSummary`

`OAuth2Client` is the list/get/update metadata shape and carries `has_secret`.
The actual create handler response does not contain `has_secret`; it contains
the create metadata plus optional `client_secret` for confidential clients.
Public creates omit the secret. Rotation returns a separate secret-only DTO.

`OAuth2ClientSecret` preserves JSON wire round-trips but redacts both `Debug`
and `Display`; the create and rotation response `Display` implementations are
redacted as well. No SDK code logs secrets or accepts them through command
arguments or shell history. Callers must keep the value obtained through
`as_str`/`into_string` out of those channels.

The existing client response path remains the source of API error envelopes.
The module documents and tests the server-side `oauth2_app:manage`,
`deployment:update`, organization RBAC, and subject-scoping behavior rather
than bypassing it.

## Tests and checks

- `cargo test -p libredev-types -p libredev-client` — passed, including all
  existing suites and doc-tests.
- `cargo test -p libredev-client --test oauth2_contracts` — 6 passed.
- `cargo test -p libredev-types oauth2 --lib` — 4 passed.
- Wiremock coverage includes settings reads/updates, client CRUD and request
  bodies, validation, create/rotate secret presence and metadata absence,
  grant subject selection/revocation and subject 403/404 errors, plus general
  400/403/404 envelopes.
- `rustfmt --edition 2024` on the new Rust files and focused rustfmt checks.
- `git diff --check` on the owned paths.
- `cargo clippy -p libredev-types -p libredev-client --lib --test
  oauth2_contracts` completed with only pre-existing warnings in
  `libredev-types/src/apps.rs`, `libredev-types/src/builds.rs`, and
  `libredev-client/src/workspace_proxy.rs`. The strict `-D warnings` variant is
  therefore blocked by the first two pre-existing warnings; no shared files
  were changed to suppress them.

## Remaining handoffs

### CLI lane

Add the later CLI dispatch/parser and output work for settings get/update,
client list/create/get/update/delete/rotate, grant list/revoke/revoke-all. Use
the methods and DTOs above. The CLI must not accept a client secret as an
argument, put it in shell history, or log it; one-time output must be limited
to the explicit successful create/rotate response with a shown-once warning.
Shared CLI files remain owned by the scope-discovery/CLI lane.

### OpenAPI/schema lane

Register the mounted routes and the DTOs listed above in
`libredev-types/src/openapi.rs` and the route inventory, then regenerate the
OpenAPI snapshot and generated clients through the surface owner's normal
workflow. This lane intentionally left schema registration and generated
files untouched.
