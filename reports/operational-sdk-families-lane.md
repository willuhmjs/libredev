# Operational SDK families lane

Scope: typed Rust SDK coverage for the five operational surface families
the server lanes mounted outside the frozen OpenAPI snapshot — the six
`/insights/*` report routes, account/personal administration (self
profile, password change/reset, administration profile, site-role catalog
and replacement, user organizations, self-service appearance, Git SSH
public key), notification administration (unread badge, deployment pause,
template catalogs, dispatch methods, test/custom delivery, per-user
preferences, template-method routing), the connection log, and the
organization workspace-sharing policy. No CLI, Svelte, server implementation,
`endpoints.rs`, `openapi.rs`/`openapi.json`, OpenAPI inventory, or
generated file was touched. `reports/operational-sdk-families-lane.md`
is this file.

## Files owned by this lane

- `crates/libredev-types/src/insights.rs` (new) — shared wire DTOs for
  all six report routes: `InsightsSummary`, `DausResponse`/`DauEntry`,
  `UserActivityResponse`/`UserActivityReport`/`UserActivity`,
  `UserLatencyResponse`/`UserLatencyReport`/`UserLatency`/
  `ConnectionLatency`, `TemplateInsightsResponse`/`TemplateInsightsReport`/
  `TemplateInsightsIntervalReport`/`TemplateAppUsage`/
  `TemplateParameterUsage`/`TemplateParameterValue`,
  `UserStatusCountsResponse`/`UserStatusChangeCount`, plus the
  `InsightsInterval` and `ReportSection` wire enums. Pinned against
  `backfill/insights.rs`, `backfill/insights/reports.rs`, and the frontend
  mirror `site/src/lib/api/insights.ts`.
- `crates/libredev-types/src/account.rs` (new) — `SelfProfileUpdate`
  (`PATCH /users/me`), `UserProfileUpdate` (`PUT /users/{user}/profile`),
  `OwnPasswordChange` (`PUT /users/me/password`, redacting `Debug`),
  `AdminPasswordReset` (`PUT /users/{user}/password`, old-password absent
  for resets), `SiteRole`/`SiteRoleGrant`/`SiteRoleCatalog`/
  `SiteRolesUpdate`, `UserOrganizationMemberships`, `AppearanceSettings`/
  `AppearanceUpdate` with the `THEME_OPTIONS`/`TERMINAL_FONTS`
  vocabularies, and `GitSshPublicKey` — a type that structurally cannot
  carry private key material.
- `crates/libredev-types/src/notifications.rs` (extended, same lane) —
  admin DTOs appended to the existing inbox file: `NotificationUnreadCount`,
  `NotificationSettings`, `NotificationMethod`, `NotificationTemplateView`,
  `NotificationTemplateMethodUpdate`, `NotificationPreferenceRow`,
  `NotificationPreferencesPatch` (both accepted spellings),
  `TestNotificationRequest`, `CustomNotificationRequest`/
  `CustomNotificationContent`, `DispatchMethodsResponse` (`default` key
  renamed to `default_method` locally).
- `crates/libredev-types/src/connectionlog.rs` (new; extended by the
  connection-audit mirror-DTO handoff) — `ConnectionLogView` (every joined
  name `Option`al: rows outlive hard deletes; `user_id` is optional for an
  unknown end user and `destination` is optional), `ConnectionLogPage`
  (`items`/`next_cursor`/`total`/`count_cap`), the
  `ConnectionMethod`/`ConnectionStatus` wire enums, and the
  `CONNECTION_METHODS`/`CONNECTION_STATUSES` vocabulary constants.
- `crates/libredev-types/src/sharing_policy.rs` (new) —
  `ShareableWorkspaceOwners` (`none`/`everyone`/`service_accounts`, tolerant
  fallback), `WorkspaceSharingSettings` (mode + derived flag), and
  `UpdateWorkspaceSharingSettingsRequest` with builders for both the
  canonical mode and the deprecated boolean spelling plus a
  `resolved_mode()` mirror of the server's precedence rule.
- `crates/libredev-types/src/lib.rs` — registration only: four
  `pub mod` lines (notifications was already registered). Deliberately no
  root re-export of the new modules, matching how the lane's DTOs are
  addressed through module paths.
- `crates/libredev-client/src/insights.rs` (new) — `impl Client` methods
  for the six routes plus typed query builders (`UsageQuery`, `DausQuery`,
  `InsightsWindow`, `TemplatesQuery`, `UserStatusQuery`) replicating the
  frontend parameter grammar (comma-separated multi-values, open windows
  that send no bounds, sections never omitted).
- `crates/libredev-client/src/account.rs` (new) — `update_self_profile`,
  `change_own_password` (204), `update_user_profile`,
  `reset_user_password`, `list_site_roles`, `replace_user_site_roles`,
  `user_organizations`, `appearance`, `update_appearance`,
  `git_ssh_public_key`, `rotate_git_ssh_public_key` (bodyless PUT).
- `crates/libredev-client/src/notifications.rs` (new) —
  `unread_notification_count`, `notification_settings`,
  `update_notification_settings`, `notification_templates`,
  `system_notification_templates`, `notification_dispatch_methods`,
  `send_test_notification` (204), `send_custom_notification` (204),
  `user_notification_preferences`, `update_user_notification_preferences`,
  and `update_notification_template_method` returning
  `Result<Option<NotificationTemplateView>>` with the 304-as-success
  pattern copied from `workspace_operations.rs`.
- `crates/libredev-client/src/connectionlog.rs` (new; extended by the
  connection-audit mirror-DTO handoff) — `connection_log` with the full
  `ConnectionLogQuery` filter set (`q`, direct overrides, `me` keywords,
  keyset cursor, capped-total semantics documented), plus nullable-user and
  optional-destination response coverage.
- `crates/libredev-client/src/sharing_policy.rs` (new) —
  `organization_workspace_sharing` and
  `update_organization_workspace_sharing`.
- `crates/libredev-client/src/lib.rs` — registration only: five `pub mod`
  lines.

## Route/method map

| Route | Client method | Response |
| --- | --- | --- |
| `GET /insights/usage` | `insights_usage(&UsageQuery)` | `InsightsSummary` |
| `GET /insights/daus` | `insights_daus(&DausQuery)` | `DausResponse` |
| `GET /insights/user-activity` | `insights_user_activity(&InsightsWindow)` | `UserActivityResponse` |
| `GET /insights/user-latency` | `insights_user_latency(&InsightsWindow)` | `UserLatencyResponse` |
| `GET /insights/templates` | `insights_templates(&TemplatesQuery)` | `TemplateInsightsResponse` |
| `GET /insights/user-status-counts` | `insights_user_status_counts(&UserStatusQuery)` | `UserStatusCountsResponse` |
| `PATCH /users/me` | `update_self_profile(&SelfProfileUpdate)` | `User` |
| `PUT /users/me/password` | `change_own_password(&OwnPasswordChange)` | `()` (204; sessions revoked) |
| `PUT /users/{user}/profile` | `update_user_profile(user, &UserProfileUpdate)` | `User` |
| `PUT /users/{user}/password` | `reset_user_password(user, &AdminPasswordReset)` | `User` |
| `GET /users/roles` | `list_site_roles()` | `SiteRoleCatalog` |
| `PUT /users/{user}/roles` | `replace_user_site_roles(user, &SiteRolesUpdate)` | `User` |
| `GET /users/{user}/organizations` | `user_organizations(user)` | `UserOrganizationMemberships` |
| `GET /users/me/appearance` | `appearance()` | `AppearanceSettings` |
| `PUT /users/me/appearance` | `update_appearance(&AppearanceUpdate)` | `AppearanceSettings` |
| `GET /users/{user}/gitsshkey` | `git_ssh_public_key(user)` | `GitSshPublicKey` |
| `PUT /users/{user}/gitsshkey` | `rotate_git_ssh_public_key(user)` (no body) | `GitSshPublicKey` |
| `GET /notifications/unread` | `unread_notification_count()` | `i64` (unwrapped `count`) |
| `GET/PUT /notifications/settings` | `notification_settings()` / `update_notification_settings(&NotificationSettings)` | `NotificationSettings` |
| `GET /notifications/templates` | `notification_templates()` | `Vec<NotificationTemplateView>` |
| `GET /notifications/templates/system` | `system_notification_templates()` | `Vec<NotificationTemplateView>` |
| `GET /notifications/dispatch-methods` | `notification_dispatch_methods()` | `DispatchMethodsResponse` |
| `POST /notifications/test` | `send_test_notification(Option<&str>)` | `()` (204) |
| `POST /notifications/custom` | `send_custom_notification(&CustomNotificationRequest)` | `()` (204) |
| `GET/PUT /users/{user}/notifications/preferences` | `user_notification_preferences(user)` / `update_user_notification_preferences(user, &NotificationPreferencesPatch)` | `Vec<NotificationPreferenceRow>` |
| `PUT /notifications/templates/{id}/method` | `update_notification_template_method(id, method)` | `Option<NotificationTemplateView>` (`None` on 304) |
| `GET /connectionlog` | `connection_log(&ConnectionLogQuery)` | `ConnectionLogPage` |
| `GET/PATCH /organizations/{organization}/settings/workspace-sharing` | `organization_workspace_sharing(org)` / `update_organization_workspace_sharing(org, &UpdateWorkspaceSharingSettingsRequest)` | `WorkspaceSharingSettings` |

## Contract decisions pinned by the SDK

- **Insights report honesty over the wire.** Template sections decode as
  present-when-requested (`report` optional, `interval_reports`
  skip-empty), `seconds_is_upper_bound` skips when false and `options`
  skips when empty exactly like the server serializers, the latency `-1`
  sentinel survives as data rather than an error, and empty reports
  decode with their window/filter ids intact. The `templates` client
  always sends `sections` (omitting it server-side means *no* sections)
  with the frontend default `report,interval_reports` when unspecified,
  and omits `interval` so the server default (`day`) stays visible.
  Open windows (`daus`, `user-status-counts`) send no bound at all
  rather than a synthesized default.
- **304 template-method no-op is a success.** `PUT
  /notifications/templates/{id}/method` answers 304 without writing a row
  or audit event when the singleton method is unchanged; the client
  re-reads that status (via the same `STATUS_NOT_MODIFIED` funnel as the
  dormancy lane) and returns `Ok(None)`. A real change answers 200 with
  the refreshed `NotificationTemplateView`; `group_name`/`methods`
  projections round-trip untouched. `slack` stays a decodable method but
  the route's refusal of unimplemented transports surfaces as the
  validation envelope naming `method`.
- **Private key material has no type.** `GitSshPublicKey` has no private
  field: a response that (rogue or future) carries `private_key` decodes
  by ignoring it and cannot re-serialize it. Rotation is a bodyless PUT.
  Password request bodies redact in `Debug` exactly like the server's.
  Self-service routes address `/users/me/…` literals only; appearance has
  no caller-supplied id, matching the server's owner-scoping.
- **Connection log preserves the cap and attribution contracts.** `total` is
  returned as the server computed it (saturating at `count_cap`), `next_cursor`
  is an opaque string fed back through `after`, every joined name is optional
  so rows whose workspace/user rows were hard-deleted still decode, and direct
  filter parameters override `q` terms exactly as the server's precedence says
  (the client sends both without pre-resolving). `user_id: null` means an
  unknown end user, never a workspace-owner fallback; an uncorrelated NULL row
  with no attribution grant stays unknown, while pre-existing non-null legacy
  attribution is preserved verbatim. `destination` is optional and mirrors the
  server's URL-credential-stripped, 256-byte-capped projection. The row/page
  envelopes and all filter/cursor query fields are unchanged.
- **Sharing policy keeps the legacy door open, explicitly.** The PATCH
  DTO serializes exactly the spelling the caller chose;
  `resolved_mode()` mirrors the server precedence (explicit mode wins,
  `sharing_disabled` true→`none`/false→`everyone`, neither is refused) so
  callers can pre-check before sending; unknown modes from a newer server
  decode to `Unknown` and fail closed in `blocks_grant`.
- **Validation envelopes stay named.** Window inversions, unknown
  appearance/insights vocabulary, bad cursors, and empty sharing bodies
  all surface through `Error::Api` with `validations[].field` naming the
  offending parameter (spec-17), never stringly-sniffed client-side.

## Tests written (not executed — this lane is write-only)

- Types-crate `#[cfg(test)]` modules in each new/extended file: verbatim
  server-shape round-trips with key-order-exact `to_string` equality,
  optional-member skip rules, tolerant enum fallback, password-debug
  redaction, private-key-ignoring decode, page cap/capped-total and
  null-name rows, sharing mode/boolean precedence and the grant-block
  matrix, both preference patch spellings, and dispatch `default`
  renaming.
- Client inline `#[cfg(test)]` wiremock suites per module:
  - `insights.rs`: exact query grammar per route (comma-joined ids,
    open windows send no query string, default/section-only selection,
    omitted `interval`), window/filter round-trips, empty and
    sentinel-bearing report decoding, and the inverted-window validation
    envelope.
  - `account.rs`: merge bodies that carry only named fields, 204
    password change, admin reset body without `old_password`,
    username-addressed profile write, role catalog/whole-set
    replacement (including explicit `{"roles": []}`), membership
    envelope, appearance read + merge update + vocabulary refusal,
    bodyless key rotation, and public-key-only decode even against a
    rogue response carrying `private_key`.
  - `notifications.rs`: count-envelope unwrap, pause round-trip,
    empty-scope 403 envelope, catalog group/method preservation,
    200-change vs 304-no-op on the method route, slack refusal,
    dispatch rename, `{}` and method-selected test bodies, custom
    content body, and Coder-preference row round-trip with the
    `template_disabled_map` spelling.
  - `connectionlog.rs`: default query sends no parameters, every direct
    filter parameter name on the wire, capped-total and exact cursor/page
    round-trip, `q` search string pass-through with cursor feedback,
    null-name ongoing rows, unknown-user explicit-null decode/encode without
    owner fallback, optional destination, legacy payload compatibility, and
    the method vocabulary refusal.
  - `sharing_policy.rs`: settings read, canonical-mode body only, legacy
    boolean body, both-keys mode precedence, empty-body refusal on the
    mode field (with the DTO's own resolver agreeing), and unknown-mode
    forward compatibility failing closed.

## Validation still required

The lane ran no build, test, or check command (write-only mandate). The
following are still required before merging:

- `cargo test -p libredev-types -p libredev-client` (unit + inline
  wiremock tests above have never been compiled or executed).
- `cargo clippy --workspace` — the modules were written against the
  workspace's pedantic lint set but never linted.
- A live-server smoke pass for the assumptions pinned from code reading
  rather than recorded traffic: that wiremock request inspection matches
  `reqwest`'s empty-query clearing (`set_query(None)` behavior in
  reqwest 0.12.28), and that the server keeps serializing the six
  insights routes exactly as `backfill/insights/reports.rs` does today.

## Addendum — NULL end-user attribution in the insights DTOs (write-only)

Migration `0054_connection_audit_lifecycle` made `connection_logs.user_id`
nullable ("unknown end user", never an owner stand-in), so this lane's
insights wire definitions were widened to stay honest when the reports
start surfacing those rows:

- `UserActivity.user_id` / `UserLatency.user_id` are now `Option<Id>` with
  nullable `username`/`avatar_url`; all three carry `#[serde(default)]` so
  a row that omits the attribution keys entirely decodes as the same
  unknown state (legacy/tolerant decode) instead of failing. Serialization
  keeps explicit JSON `null`s, preserving the verbatim round-trip pin.
  Named rows are wire-identical to before.
- Both rows gained `is_unknown_user()` so consumers branch on the honest
  state; no decoder, builder, or helper substitutes the workspace owner
  (or any nearby id).
- Unknown rows are auditor/site-scope-only at the read boundary; this
  mirror neither grants nor infers visibility, and request DTOs are
  unchanged — attribution is response-side only, so no query parameter or
  query shape moves.
- New tests written (NOT executed): types-crate mixed named/unknown
  activity and latency round-trips (unknown bucket keeps its server
  seconds), key-absent decode, and client wiremock suites decoding
  `user_id: null` and key-less rows as unknown with an assertion that the
  request query stays exactly `start_time`/`end_time` (no invented
  attribution filter). This supersedes the "server keeps serializing
  exactly as today" assumption above for the two per-user routes: the
  mirror now decodes both the current (all-named) and the post-0054
  (nullable) shape.

`cargo test -p libredev-types -p libredev-client` and the workspace clippy
pass remain outstanding for these additions (lane stayed write-only).

## Connection-audit mirror-DTO handoff addendum (2026-12-23)

- Completed the previously deferred handoff in
  `crates/libredev-types/src/connectionlog.rs` and
  `crates/libredev-client/src/connectionlog.rs`: nullable
  `user_id: Option<uuid::Uuid>` with explicit JSON `null` encoding and optional
  `destination`, while preserving every query, cursor, row/page envelope,
  `total`, and `count_cap` field. Unknown users and uncorrelated NULL rows are
  never inferred from `workspace_owner`; stored non-null legacy attribution is
  left untouched.
- Added the corresponding types unit tests and client wiremock tests. The
  directly related handwritten `site/src/lib/api/connection-log.ts` mirror and
  API test now also allow `user_id: string | null` and optional
  `destination?: string | null`; its query and page envelopes are unchanged,
  and the pager/Svelte files were not edited.
- The directly related `crates/libredev-server/tests/connectionlog_pg.rs` coverage
  now also pins auditor-only unknown visibility, owner/cross-tenant
  invisibility, destination credential redaction and the 256-byte cap, legacy
  rows without attribution, and exact first/exhausted page cursors.
- No generated files, OpenAPI surface/inventory, migrations, server store or
  writer/terminal modules, insights modules, or Svelte files were edited.
- **Validation remains unexecuted and required:** run
  `cargo test -p libredev-types -p libredev-client` and
  `cargo test -p libredev-server --test connectionlog_pg`, the site
  connection-log API Vitest test, then the workspace formatting/lint checks.
  This addendum was written under the write-only
  restriction; no build, test, lint, or formatting command was run.

## Insights server-aggregation handoff addendum (2026-12-23)

The aggregation lane this family's DTOs were waiting on has now landed
(see `reports/insights-null-aggregation.md`), completing the mirror
contract end to end:

- `backfill/insights/reports.rs` switched its per-user projections to
  NULL-tolerant grouping (`LEFT JOIN users`), so the server now actually
  emits `user_id: null` / `username: null` / `avatar_url: null` rows for
  0054 unknown end users — matching this lane's `UserActivity`/
  `UserLatency` mirror exactly (same field order, explicit nulls, no
  skip-serializing, `#[serde(default)]` tolerance now exercised by a real
  producer). Named rows remain wire-identical to this lane's pins.
- The auditor/site-only read-boundary claim those DTOs document is now
  enforced server-side by an `audit_log/read` gate (site-wide, or
  org-scoped for org-pinned reports), the same posture as the
  connection-log resolver; callers without it receive exactly the
  pre-0054 named-row set.
- No module in this family (`libredev-types`/`libredev-client` insights
  DTOs and client, request shapes, OpenAPI surface/inventory) was touched
  by that lane; the client wiremock expectations for mixed named/unknown
  reports should now round-trip against the real server, though the
  server emits one unknown bucket per report rather than several.
- Validation for the aggregation itself is tracked in
  `reports/insights-null-aggregation.md` (write-only there as well); this
  lane's own unexecuted validation list above is unchanged.
