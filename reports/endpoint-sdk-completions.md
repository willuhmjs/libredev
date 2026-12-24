# Mounted endpoint SDK completions (3C–3E)

Date: 2026-12-23

## Scope and files changed

This lane completed the typed Rust SDK families for the already-mounted
organization-member, fleet-token, scheduling, operational metadata, and health
settings routes. It did not add or change any server route.

Files edited or added by this lane:

- `crates/libredev-client/src/endpoints.rs`
  - Added `FleetTokensQuery` and filtered self/fleet token listing methods.
  - Added fleet create, delete-one, and delete-all methods.
  - Added typed organization-member role replacement.
  - Added user quiet-hours, user default workspace schedule, and deployment
    quiet-hours GET/PUT methods.
  - Added region, secret-safe deployment-config, and health-settings methods.
  - Added no-store request handling for the operational metadata and health
    settings calls.
- `crates/libredev-types/src/users.rs`
  - Added `UpdateMemberRolesRequest` and `UpdateMemberRolesResponse`.
- `crates/libredev-types/src/workspaces.rs`
  - Added `QuietHoursView`, `UpdateQuietHoursRequest`, `UserDefaultSchedule`,
    `DeploymentQuietHoursView`, and `UpdateDeploymentQuietHoursRequest`.
- `crates/libredev-types/src/deployment.rs`
  - Added independent `RegionHealthStatus`, `RegionHealth`, `Region`,
    `RegionsResponse`, `DeploymentOption`, and `DeploymentConfig` DTOs.
  - Kept these projections separate from the server's full deployment
    configuration. Debug output redacts configuration values.
- `crates/libredev-client/tests/mounted_endpoint_contracts.rs`
  - Added comprehensive wiremock contracts (written, not executed).
- `reports/endpoint-sdk-completions.md`
  - This report.

No crate-root `lib.rs`, server, generated file, OpenAPI surface/inventory,
Svelte, or CLI file was edited. Pre-existing concurrent changes in other files,
including `auth.rs` and `health.rs`, were left intact. `FleetTokensQuery` is
intentionally addressed as `libredev_client::endpoints::FleetTokensQuery`; any
crate-root re-export remains with the domain-module lane.

## Route and method map

### 3C — organization members and fleet tokens

| Mounted route | Client method | Result |
| --- | --- | --- |
| `PUT /organizations/{organization}/members/{user}/roles` | `replace_organization_member_roles` / `update_organization_member_roles` | `UpdateMemberRolesResponse` |
| `GET /users/me/tokens` with filters | `list_tokens_with_query` | `Vec<AuthToken>` |
| `GET /users/{user}/tokens` with filters | `list_user_tokens`, `fleet_tokens`, `list_fleet_tokens` | `Vec<AuthToken>` |
| `POST /users/{user}/tokens` | `create_fleet_token` / `create_user_token` | `CreateTokenResponse` |
| `DELETE /users/{user}/tokens/{token}` | `delete_fleet_token` / `delete_user_token` | `()` (204) |
| `DELETE /users/{user}/tokens` | `delete_all_fleet_tokens` / `delete_all_user_tokens` | `()` (204) |

`FleetTokensQuery` carries `include_all`, `include_expired`, `include_revoked`,
and `kind`. Omitted options are omitted from the query string, preserving the
server defaults. The original unfiltered `list_tokens` signature remains
available for compatibility.

Role replacement is a complete organization-scoped set replacement. The server
still checks membership, `assign` for additions, `unassign` for removals, role
existence/scope, and custom-role delegation. Fleet methods retain the server's
`token:manage` and fleet RBAC checks. Creation uses the existing
`CreateTokenRequest`, so scope/resource inheritance and intersection, the
deployment maximum lifetime, and the parent credential's remaining lifetime
remain enforced server-side. The one-time secret is returned only in
`CreateTokenResponse`; its existing `Debug` implementation redacts the token,
and token list rows contain metadata only.

### 3D — quiet hours and default schedules

| Mounted route | Client methods | Result |
| --- | --- | --- |
| `GET|PUT /users/{user}/quiet-hours` | `user_quiet_hours`, `put_user_quiet_hours` | `QuietHoursView` |
| `GET|PUT /users/{user}/workspace-schedule` | `user_default_schedule`, `put_user_default_schedule` (plus `user_workspace_schedule` / `put_user_workspace_schedule` aliases) | `UserDefaultSchedule` |
| `GET|PUT /deployment/quiet-hours` | `deployment_quiet_hours`, `put_deployment_quiet_hours` | `DeploymentQuietHoursView` |

Schedule strings are passed through verbatim. The SDK does not approximate cron
parsing, timezone handling, or DST behavior: the server retains `CRON_TZ`,
IANA timezone validation, normalization, spring-gap skipping, and first
occurrence selection during autumn overlap. `QuietHoursView.next` remains an
optional UTC timestamp and `timezone` remains the resolved IANA name.

`UserDefaultSchedule` preserves the mounted optional-field behavior:
`autostart_schedule` is always present, `ttl_ms: null`/omission means inherit
the template TTL, zero means autostop disabled, false/empty bulk fields are
omitted on serialization, and exclusions are UUIDs. When
`apply_to_existing_workspaces` is true, the SDK sends one PUT containing both
`apply_to_existing_workspaces` and `excluded_workspace_ids`; it never fans out
into per-workspace requests. The server transaction saves the default and all
included workspace updates together, skips only explicit exclusions, and rolls
back the default and earlier workspace writes on authorization, policy, or
database failure. Deployment quiet-hours PUT likewise retains the server's
single transaction for the schedule and `allow_custom` settings and its
`deployment:update` plus deployment-resource RBAC checks.

### 3E — regions, deployment config, and health settings

| Mounted route | Client methods | Result |
| --- | --- | --- |
| `GET /regions` | `regions` | `RegionsResponse` |
| `GET /deployment/config` | `deployment_config` | `DeploymentConfig` |
| `GET /debug/health/settings` | `health_settings` | `HealthSettings` |
| `PUT /debug/health/settings` | `put_health_settings` | `HealthSettings` |

The region DTO contains only public region/app coordinates and stable health
codes. Unsafe or unavailable credential-bearing app URLs remain empty/null as
projected by the server; arbitrary probe detail is not serialized.

`DeploymentConfig` contains only the server's explicit option allow-list and
its `read_only` flag. It is not a serialized full deployment configuration.
Redacted options have null values and `redacted: true`; Debug output redacts
configuration values as an additional safeguard. Region and deployment-config
requests carry `Cache-Control: no-store`, and the server also emits that
header on those responses. Health-settings GET/PUT requests carry no-store as
well. Health settings remain a full replacement list: omission unmutes a
section, while unknown sections and duplicates are rejected by the server
before storage and surface through the standard API error envelope.

## Contracts written (not executed)

`mounted_endpoint_contracts.rs` covers:

- exact organization-member role replacement paths, bodies, typed receipts,
  empty-set replacement, and 403 delegation envelopes;
- every fleet filter, filtered self-listing, exact create body, PAT lifetime
  validation envelope, one-time secret Debug redaction, and both delete routes;
- quiet-hours GET/PUT bodies, empty-schedule clearing, and spring/autumn
  `Europe/Amsterdam` DST results;
- default-schedule GET/PUT bodies with apply-to-existing and explicit
  exclusions, plus a bulk denial proving one request rather than fan-out and a
  standard 404 envelope;
- deployment quiet-hours `allow_custom` roundtrip and 403 envelope;
- region/config exact paths, no-store request headers, safe projections,
  ignored non-projection fields, null redactions, and Debug redaction;
- health-settings full replacement, no-store requests, unknown-section and
  duplicate-section 400 envelopes.

## Validation still required

This was a write-only lane. No build, compile, test, lint, live-system, or
deployment command was run, and the new tests have not been compiled or
executed. Before merging, run at least:

- `cargo test -p libredev-types`
- `cargo test -p libredev-client --test mounted_endpoint_contracts`
- `cargo test -p libredev-client --all-targets`
- `cargo clippy -p libredev-types -p libredev-client --all-targets`

A live-server smoke pass is also required to confirm the code-reading-derived
assumptions about response headers and the mounted handlers' current wire
behavior. Any resulting fixes must remain outside the files owned by the
domain-module lane, including crate-root `lib.rs` files.
