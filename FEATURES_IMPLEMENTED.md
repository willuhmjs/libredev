# FEATURES_IMPLEMENTED.md — feature-finder blacklist

> **Current wrap-up:** 2026-12-24, through surface gate 121. Earlier sections retain the gate-77 snapshot for history; use the final **Laptop handoff wrap-up** section for the current blacklist and session state. Inclusion means code and/or a report exists; it does **not** prove that the full integrated validation matrix has passed. Active subagent sessions were stopped at the user’s request: gate 120 was cancelled and gate 121 completed before the stop. Re-check current code, reports, sessions, and git state before acting. The authoritative detailed map is `reports/openapi-surface-integration.md`; migration claims are in `reports/migration-coordination.md`.

## How to use this blacklist

- Exclude the implemented, active, queued, and intentionally excluded work below from “missing feature” findings.
- Read the full surface ledger and every current file in `reports/`; this document is a navigation aid, not a replacement for them.
- Verify actual mounted routes, workers, RBAC, Rust SDK/CLI/agent behavior, and accessible Svelte workflows.
- Use `/home/will/git/coder` only as behavioral reference. Read and respect `LICENSE.enterprise`; do not copy Enterprise source.
- Report only new, well-evidenced gaps with exact current file/line references and an independent implementation direction. If none exist, report exactly `No new gaps found`.

## Implemented feature blacklist

### Core platform and earlier gates 1–41

The following families have implementation and reports. See the ledger’s gates 1–41 and associated reports for exact contracts and validation status.

- Workspace/template/build RBAC, non-admin version pins, terminal readiness, workspace/build authorization, strict resource addressing, shared PAT/personal authorization, and PAT resource allowlists/ceilings.
- OIDC, MFA/TOTP/WebAuthn/passkeys and step-up, SCIM 2.0 provisioning/deprovisioning, returning-user group/role/org reconciliation, service accounts, GitHub sign-in/account conversion, initial-setup status, and self-service OIDC claims.
- Mesh grants and replay protection, provisioner tag isolation and scoped keys, template-file creator authorization/deduplication, and token-handler allowlists.
- Template variables/source editing/lifecycle, presets and versioned enumeration, dynamic parameter evaluation, duplicate-diagnostic deduplication, creation-time parameter UI, scheduling/quiet hours/defaults, automatic updates, favorites, deadline extension, manual dormancy, build timings/resources, activity tracking, and build secrets.
- User/build secrets with verified agent delivery; external Git auth for GitHub/GitLab/Gitea; OAuth device flow; warm-prebuild token isolation and claimant-only credential resolution.
- Provisioner inventory/jobs/cancellation/CLI, external agents/install UI, cloud instance-identity exchanges, and template-method administration.
- Workspace proxies with scoped credentials/registration/heartbeat/region failover/edge daemon/admin UI, update and token rotation.
- HA shared coordinator, leader election, relay, dial-signing keys, JWKS, replay state, role-cache invalidation, shared listening-port registry, and cross-platform scanners/watch UI.
- Generic additive credit quotas/day with latest-build consumption and zero consumption for stopped workspaces; group CRUD; detailed insights/rollups; deployment statistics/SSH configuration.
- Notification preferences/pause/test/custom delivery, SMTP STARTTLS, webhooks, system-notification catalog, lifecycle reminders, weekly reports, audit outbox/retention, transactional template/user/workspace events, and webhook exporters.
- Regions/deployment-config APIs, initial setup and public scope discovery, organization default roles, and self-service administration APIs.
- TCP-only port forwarding (UDP intentionally removed), real Linux/Windows/macOS scanning, `ports list`, Ports UI with authorized watch/reconnect states, connection-log search/UI, and firewall session drill-down.
- Mobile navigation, animated skeletons, reduced-motion support, accessible dialogs/navigation, clear loading/error/empty states, delete confirmations, search/filtering, relative timestamps, starter-catalog relocation, bulk actions, sharing/ACL UI, multi-org switching, and user administration.
- Appearance settings/accessibility, Web Push, Template Builder, custom roles, version-resource catalogs/comparison/cleanup, and OAuth2 settings/consent/grant administration.
- Centralized OpenAPI regeneration and SDK generation with `allOf`, compatibility exports/aliases, and import self-check; migration normalization with checksum-pinned legacy aliases.
- CI publish gates requiring full CI before publication, no mid-release cancellation, immutable SHA tags for control-plane/provisionerd/workspace images, verification before `latest` promotion, and pinned workspace images.
- PostgreSQL cutover/runbook assets and external-PostgreSQL Helm contract tests.
- Gate 30: provisioner job timeout/reaper configuration and boot mapping (`reports/provisioner-job-timeout-reaper.md`); operator docs/generated usage text remain a handoff.
- Gate 31: connection-log unknown/deleted-user labels and NULL-tolerant insights aggregation (`reports/connection-audit-lifecycle.md`, `reports/insights-null-aggregation.md`).
- Gates 37–38: deployment-policy config root and enforcement for password auth and user-secret file paths (`reports/deployment-policy-config-root.md`, `reports/deployment-policy-enforcement.md`).
- Gate 39: autostart parameter preflight (`reports/autostart-parameter-preflight.md`).
- Gate 40: template-ACL principal discovery (`reports/template-acl-principal-discovery.md`).
- Gate 41: single organization-member read (`reports/organization-member-read.md`).

### Integration, transport, and security lanes gates 42–51

All entries below have filed reports and remain validation-pending unless their report explicitly records executed validation.

| Gate | Implemented/assigned capability | Primary report |
|---|---|---|
| 42 | Fleet-wide build-update SSE/WebSocket stream, typed client, loadtest consumer, admin monitor | `reports/fleet-build-update-stream.md` |
| 43 | Runtime CPU/wall/heap/alloc profiling with bounded single-flight collection and archives | `reports/runtime-profile-collection.md` |
| 44 | Shared trusted-proxy header resolution for real IP, rate limits, and app guards | `reports/proxy-trusted-headers.md` |
| 45 | TLS minimum-version acceptor enforcement with certificate/ALPN preservation | `reports/transport-pool-config.md` |
| 46 | PostgreSQL maximum-idle bound via validated bounded idle reaper | `reports/transport-pool-config.md` |
| 47 | Conditional HSTS projection with transport proof and downstream stripping | `reports/hsts-projection.md` |
| 48 | Opt-in DB/agent/workspace metrics collectors with bounded labels/cadence | `reports/metrics-collection-switches.md` |
| 49 | First-party app-status DTO, agent forwarding, bounded local intake and reporter | `reports/first-party-app-status-producer.md` |
| 50 | External-provider adapters and GitHub App installation discovery/UI | `reports/external-provider-compatibility-installations.md` |
| 51 | Transactional active-version bulk preset invalidation with audit/outbox | `reports/active-version-preset-invalidation.md` |

**Gate 48 caveat:** collectors are library-complete but the `serve()` attachment and config-documentation handoffs remain open; do not report the known boot attachment as a newly discovered feature.

### Delivered lanes gates 52–74

All entries below have filed reports. “Implemented” here does not mean jointly reviewed or validated.

| Gate | Implemented capability | Primary report |
|---|---|---|
| 52 | Tenant-scoped agent CPU/memory samples, 24 h retention, existing-detail projection, last-good metadata and sanitized errors | `reports/resource-statistics-pipeline.md` |
| 53 | HA-elected offline provisioner-daemon retention, batching, incomplete-job protection and inventory timestamps | `reports/provisioner-daemon-retention.md` |
| 54 | HA-elected weekly failed-build digest with durable cadence, RBAC recipients, preferences and UI | `reports/weekly-failed-build-digest.md` |
| 55 | CLI `stat` scalar/JSON sampling and safe dotfiles clone/pull/install/symlink/`.bak` lifecycle | `reports/cli-stat-dotfiles.md` |
| 56 | Owner-scoped dotfiles GET/PUT, personal RBAC/PAT ceilings, shared DTOs/client and migration 0058 | `reports/dotfiles-server-route.md` |
| 57 | Rotating agent debug logs, bounded local reader, exclusive cursor, markers and permissions | `reports/agent-runtime-debug-logs.md` |
| 58 | Support-bundle agent-detail manifest fix, debug-log proxy, Rust client and redacted `agent/logs.txt` | `reports/support-bundle-agent-diagnostics.md` |
| 59 | Authenticated-agent dotfiles lifecycle ingestion at `POST /agent/dotfiles-state` | `reports/dotfiles-lifecycle-ingestion.md` |
| 60 | Build-path `allow_user_cancel_jobs` enforcement with pending exception and fail-closed behavior | `reports/workspace-cancel-policy-enforcement.md` |
| 61 | Management DTOs/client/Svelte for cancellation flag and four lifecycle timing policies | `reports/template-lifecycle-policy-management.md` |
| 62 | Production `agent-local.v1` server/mesh dial, workspace-read grants, HA/boot provider | `reports/support-bundle-dial-wiring.md` |
| 63 | Generic provisioner-job cancellation policy at shared store boundary; owner-role-only override | `reports/workspace-cancel-policy-store-enforcement.md` |
| 64 | Durable agent keyring, agent-aware rotation counts, token TTL and disconnect grace; migration 0060 | `reports/agent-credential-lifecycle.md` |
| 65 | Access-URL canonicalization, redirect-only HTTP listener and HTTP read/write/idle deadlines | `reports/http-canonicalization-timeouts.md` |
| 66 | Verified email-change challenges, recent proof, atomic credential revocation/recovery/audit; migration 0059 | `reports/verified-email-change-revocation.md` |
| 67 | Agent-side `agent-local.v1` handler and bounded mesh-to-Unix-socket debug-log bridge | `reports/agent-local-debug-log-bridge.md` |
| 68 | Generic cancellation requires both provisioner-job and parent-workspace update ceilings | `reports/workspace-cancel-generic-ceiling.md` |
| 69 | Suspended-owner immediate autostop and shared autostart-aware deadline calculation | `reports/scheduler-suspension-autostart-ttl.md` |
| 70 | `config-ssh` nested workspace/agent payload parsing and bounded successful-start fallback | `reports/configssh-workspace-shape.md` |
| 71 | Shared root+child resolver, child SSH/TCP targets and accessible Svelte child controls | `reports/devcontainer-child-agent-workflows.md` |
| 72 | Devcontainer SSE reauthorization every poll/emission with lineage pinning and resync | `reports/devcontainer-watch-reauthorization.md` |
| 73 | Agent retirement sequence-versus-secret reconciliation and unmigrated-credential boundary proof | `reports/agent-credential-lifecycle.md` |
| 74 | Child visibility in diagnostics and support bundles with preserved defaults/redaction/denial behavior | `reports/diagnostics-support-bundle-child-agents.md` |

## Historical ACTIVE assignments at the gate-77 snapshot — do not rediscover

Re-check for final reports before treating these as incomplete.

| Gate | Active capability | Expected report |
|---|---|---|
| 75 | Organization-safe CLI template and workspace resolution, including support bundles and bounded UUID/name fallback | `reports/cli-organization-safe-resolution.md` |
| 76 | Organization identity in Svelte template routes, links, mutations and every dependent query key | `reports/svelte-template-organization-identity.md` |
| 77 | Organization-aware server `available-owners` name resolution and Rust SDK compatibility | `reports/available-owners-organization-resolution.md` |

- Gate 75 combines both CLI findings to avoid concurrent `cli/lib.rs` edits. It covers configured-org template lookup, create/409 reconciliation, `owner=me` workspace lookup, `limit=2`, and UUID-shaped ID→name retry only on 404.
- Gate 76 must preserve organization identity through template/workspace/version/settings/prebuild/permission/workspace-creation navigation and cache keys; ID routes remain unchanged.
- Gate 77 preserves the UUID fast path and delegated-create owner-list scope. Its exact existing-query versus new-route delta is undecided until actual handler and machine drift review.
- A broad cumulative read-only audit was active at this snapshot. Do not mine its transient mid-edit state as new findings.

## Known open handoffs — not missing features

- Gates 64/73: main review of retirement proof gaps and full validation—harness time-travel, no live stranded-agent re-mint post-deadline test, deliberately unfabricated unreachable state, HA/rotation suites, and the unexecuted 0060 Down mirror.
- Gate 65: HTTP trailers are not propagated while the body-deadline wrapper is active; requires trailer-preserving code or explicit main-agent acceptance. This is **not accepted** and blocks clearance.
- Gate 66: email-change OpenAPI/inventory/client/Svelte integration and validation.
- Gates 57/58/62/67: joint support-debug contract review and real mesh/socket validation.
- Gates 60/61/63/68: joint cancellation diff review and test-count reconciliation (+4 functions versus five listed additions; the 409 assertion rides an existing test).
- Gate 69: joint review with gate 61’s live template-policy propagation.
- Gates 70/71/74: joint CLI/Svelte contract review and all tests.
- Gate 72: actual resync/byte-budget frame diff and authorized-child-read review.
- Metrics collector `serve()` attachment/config docs; runtime-profiling real-backend boot/OpenAPI; HSTS `meta.rs` allowlist/OpenAPI review.
- Owed OpenAPI rows for fleet, bulk invalidation, dotfiles, agent dotfiles, and email change; external-provider `token_uses_basic_auth` and site fixture; resource-stat generated types.
- Daemon-retention deployment config/boot/spawn/metrics wiring; GitHub-conversion and agent-external-auth compiler reruns; `tests/notify_pg.rs` lifecycle `.execute(pool)` errors; token-rotation inventory tests.
- Custom-tag store/CLI, port-share surface/schema, provisioner-job query parameters, OAuth2 secret backfill/index stewardship.
- Remaining runtime IdP-sync slices in `reports/runtime-idp-sync-plan.md`; prebuild reinit emission/stream/wait/gated spawn in `reports/prebuild-agent-reinit-plan.md`; scheduling/OAuth2/bulk-cleanup/initial-setup/external-Git/custom-tag CLI handoffs; later Coder Agents slices; all validation-only work.

## Intentional exclusions and accepted differences

Do not report these as new gaps:

- TCP-only forwarding; UDP removed. Workspace sharing controls visibility, while `connect` is required for every mesh dial.
- Documented dynamic/free-form OpenAPI rows and hosted-only Tallyman/Metronome/gateway/spend behavior.
- RFC 7592 client-configuration management declined at `oauth2/handlers.rs:1280-1285`; workspace usage ping is server-derived at `workspaces/usage.rs:66-76`.
- Deferred app-preview/local-workspace-file and Coder Agents-owned app previews/debug telemetry/chat preferences.
- CamelCase port-share response unless a separately reviewed atomic migration is approved.
- Old `agent_stats` retention policy left open at `0004_schema_inventory_reconcile.sql:288-290`; gate 52’s newer resource-sample table has explicit 24 h retention. App-status history retention also exists in Coder.
- Branding/pagination, intentionally unknown proxy health, control-plane-only proxy coordination, and deferred relay behavior.
- Real loadtest `AgentLog`/`JobLog` payloads lack `seq`; `log_payload_gaps` remains **BLOCKED** pending a product sequence/completeness decision.
- Completed app-status ingestion sanitization, deliberately deferred status-link UI, and intentionally removed `latest_app_status` field in `reports/sdk-wire-contract-lane.md:90-99`.
- Pending-job cancellation exception on build and generic surfaces; existing terminal 409, fail-closed 503-versus-500 and cancellation message wording; fail-closed 503 for pending orphans.
- Support proxy upstream local 400/405→sanitized 503 and intentional local-100 MiB/proxy-12 MiB truncation.
- Suspension overrides `lock_autostop` as a security measure; ordinary deadline stops/reminders remain locked.
- Support-bundle denial is fatal without ZIP/summary; non-denial failures remain best-effort.
- `vscode_display_app_url` root-count usage is a display heuristic, not a connect path.

**Not accepted:** gate-65 trailer loss remains an open blocker. The former workspace-owner cancellation override widening is not current; owner-role-only is the current rule.

## Historical integration and deployment state at the gate-77 snapshot

- Generated baseline: **246 paths / 330 operations / 169 schemas**, **200 TypeScript exports**. Centralized OpenAPI/SDK regeneration and the full integrated test matrix remain pending under the consolidated surface HOLD.
- Migrations: **60 unique contiguous files, 0001–0060**. Gate 66 claimed `0059_verified_email_change.sql`; gate 64 claimed `0060_agent_token_expiry.sql`. Next free is **0061 only after a fresh claim-time re-audit**.
- The duplicate-0056 collision HOLD was released; the consolidated OpenAPI/surface HOLD remains active.
- The working tree contains extensive modified/untracked work, generated artifacts, `.svelte-kit/`, `reports/`, and active edits. Do not clean, reset, or revert it.
- Deployment remains blocked pending a valid replacement kubeconfig and token rotation, proven off-cluster backup/restore, required credentials/inventory, explicit deployment go-ahead, atomic image tags, and a rollback plan.

## Fresh-agent checklist

1. Read this file, `continue.md`, the complete surface ledger, migration coordination, and every current report.
2. Inspect actual mounts/workers/RBAC plus Rust SDK, CLI, agent runtime and accessible Svelte workflows.
3. Exclude implemented, active, queued, known-handoff, and accepted-difference work above.
4. Report only new well-evidenced gaps with confidence, user impact, exact LibreDev/Coder file/line references, and an independent implementation direction.
5. If no new gaps exist, report exactly `No new gaps found` and list the surfaces audited.

## Laptop handoff wrap-up — 2026-12-24

### Session status

- The user selected **stop sessions + update docs**. No documents were deleted.
- Gate 120 (`ses_d5532f5c0ffe477JfAhJ6dP6vK`) was interrupted and **cancelled**. Live `AgentControl` is incomplete and `reports/loadtest-live-agent-control.md` does not exist.
- Gate 121 (`ses_d552fa23effe8apqT2f6tA15CQ`) had already completed before the stop. `reports/file-logging-sink.md` is filed.
- A session-database query for `idle_outcome IS NULL` returned no rows: **no active subagent sessions remain**. Gate 108 is queued and gate 109 is paused with existing `idle_reaper.rs` edits/report and no running commands.

### Current blacklist additions through gate 121

| Gate | Current status and capability to exclude | Primary report |
|---|---|---|
| 75 | Complete: organization-safe CLI template+workspace resolution and public client `workspace_resolution` | `reports/cli-organization-safe-resolution.md` |
| 76 | Complete: strict organization+ID identity across Svelte template routes, links, mutations and query keys | `reports/svelte-template-organization-identity.md` |
| 77 | Complete: optional `organization` query on existing available-owners route and org-aware SDK | `reports/available-owners-organization-resolution.md` |
| 78 | Complete: transactional group lock+final-set organization validation, `FOR SHARE` locks, atomic refusal and org-filtered legacy reads | `reports/group-membership-organization-validation.md` |
| 79 | Complete: canonical case-insensitive org-scoped group resolution; no `display_name` identity or first-match fallback | `reports/svelte-group-canonical-resolution.md` |
| 80 | Complete: OIDC issuer-migration discovery, analysis, dry-run and confirmed transactional recovery; sessions preserved and no email auto-link; registration completed by gate 85 | `reports/oidc-issuer-migration-recovery.md` |
| 81 | Complete: read-only migration preflight using `pg_locks` observation without acquiring the migration lock, table/replica impact and typed refusals; registration completed by gate 85 | `reports/migration-preflight-operator-workflow.md` |
| 82 | Complete: transactional VAPID rotation with encrypted identity, audit, generation caches and HA invalidation; registration completed by gate 85 | `reports/explicit-vapid-key-rotation.md` |
| 83 | Complete: administrator `GET /api/v1/debug/users/{user}/oidc-claims` with existing deployment RBAC, recursive redaction, `no-store`, typed client and admin Svelte card. Expected **+1 path/+1 GET** remains an owed surface row | `reports/administrator-oidc-claim-inspection.md` |
| 84 | Complete: closed default-enabled fleet build-update+notification experiment flags with effective state in buildinfo/deployment config/support bundles; registration completed by gate 85. No in-place reload loop—reload requires rebuilding serving state | `reports/static-experiments-effective-state.md` |
| 85 | Complete: operator CLI registration for gates 80/81/82/84 with zero blockers and **16 registration tests** written but uncompiled; `client/lib.rs` verified unchanged | `reports/operator-workflows-cli-integration.md` |
| 86 | Complete: default-false deployment/template `browser_only` and disable-owner-role-workspace-execution policies with enforcement, DTO/client/Svelte support and migration `0061_template_browser_only.sql` | `reports/deployment-connection-policies.md` |
| 87 | Complete: OIDC PKI/JWT RS256 client assertions with strict PEM parsing, key-cert pairing, x5t variants, bounded lifetime/unique `jti` and scripted verifying IdP; config/constructor registration completed by gate 95 | `reports/oidc-pki-jwt-client-assertions.md` |
| 88 | Complete: closed password/AWS-IAM-RDS modes, fresh signer per connection/reconnect, expiry refresh, redacted token types and refreshing connector seams; config/boot/SQLx adapter registration completed by gate 95 | `reports/aws-rds-iam-postgresql-authentication.md` |
| 89 | Complete: SMTP client-certificate domain with paired PEM/file types, secret-zeroizing key buffer, native/custom roots, hostname verification, STARTTLS enforcement and loopback mTLS fixtures; config/boot/verified-email registration completed by gate 95 | `reports/smtp-client-certificate-authentication.md` |
| 90 | Complete: additive CSP parser/composer with response-class scoping and baseline/report-uri/hash/wildcard/`'none'` protections; config/boot/router extension registration completed by gate 95 | `reports/additive-csp-policy-configuration.md` |
| 91 | Complete: `prebuilds`/`prebuild` alias pause/resume using existing `put_prebuild_reconciliation` and returned `ReconciliationView`; registration completed by gate 94 | `reports/prebuild-pause-resume-cli.md` |
| 92 | Complete: external-workspaces create/agent-instructions/list with gate-75 resolvers, root-only instructions, bounded 200-row/five-page keyset listing, truncation cursor and secret handling; registration completed by gate 94 | `reports/external-workspaces-cli.md` |
| 93 | Complete: organization-aware template embed route, manual/automatic modes, forced-manual Test, Markdown/clipboard fallback, credential filtering and `open-in-libredev.svg`; destination fix assigned to gate 97 | `reports/template-embed-open-button.md` |
| 94 | Complete: prebuild and external-workspaces root registration with zero blockers and **23 registration tests** written but uncompiled; `pub mod external_workspaces` visibility documented and client registration unchanged | `reports/workspace-operator-cli-integration.md` |
| 95 | Complete: all four security config/boot/pool/transport/middleware registrations (PKI, RDS IAM, SMTP mTLS, additive CSP). Preserve discrepancies: one `HttpConfig::default()` spread rather than two, and two standalone new test files rather than three plus in-module tests | `reports/deployment-security-config-integration.md` |
| 96 | Complete: confirmed test-only anyhow downcast bug fixed with outer `WorkspaceResolutionError` checks+ClientError matching through `error.chain()`; `SessionStore` import restored and all 14 `Context` fields verified; no production resolver change | `reports/resolution-error-downcast-tests.md` |
| 97 | Complete: confirmed static embed destination bug fixed—destination parses/validates/prefills `mode` and `param.*`, resets state on org/template changes, handles sensitive/duplicate/malformed params, and automatic creation requires explicit **Confirm and create** with no implicit mutation. Runtime behavior remains unvalidated | `reports/template-embed-destination-integration.md` |
| 98 | Complete with justified no-code-change: all 11 required security flags were already exposed through config inventory; static Args would duplicate registration. NEW `gate98_security_config_help.rs` and report. Dispatch mentioned 13 focused tests but file has **15 test attributes across 13 areas**; discrepancy remains pinned for compiler/test run | `reports/security-config-cli-help.md` |
| 99 | Complete: closed `SupportBundleMetadata` projection with available/unavailable shapes and full `server.json`/`manifest.json`/netcheck projections. Production wrappers honestly pass `None` because no runtime metadata source exists; no password/refresh default is fabricated | `reports/rds-support-bundle-diagnostics.md` |
| 100 | Complete: production RDS metadata source uses authenticated+RBAC-gated secret-safe `/api/v1/deployment/config`; unauthenticated `/buildinfo` rejected. No new route. AppState/boot/meta projection and bounded CLI resolver answer `None` on every failure without echoing. Wrapper-only gate-99 ownership exception documented; rustfmt was parse-only and ~20 tests remain unexecuted | `reports/rds-production-metadata-integration.md` |
| 101 | Complete syntax repair, validation pending: two missing parentheses added at `connection_policy.rs:92/:99` (parens 34/34). Earlier server check failed on out-of-scope pool delimiter and type schema errors; no connection_policy.rs diagnostic appeared. rustfmt showed formatting diffs only, no parse error, and formatting was not applied. Focused tests did not run because prerequisite check failed | `reports/connection-policy-parse-repair.md` |
| 102 | Complete: deployment boolean E0271 fixed with `.and_then(Value::as_bool).unwrap_or(false)`; original trigger has zero E0271 occurrences, no-default-features check passes and all 4 `deployment_options` tests pass. Default-feature check/test still fails on outside errors; client has 53 errors queued to gate 108 | `reports/deployment-boolean-option-compile-fix.md` |
| 103 | Complete: profiling doc warning fixed by moving the outer comment into `wire_enum!`’s accepted attribute position; targeted warning gone. Its check then failed outside the file on schema/other errors; test did not run because check failed. Later gate-106/107 passing results supersede the failure as dated history | `reports/profiling-doc-warning-fix.md` |
| 104 | Complete with validation limitations: Svelte live-inbox follower. Focused tests **11/11** and related stream tests **33/33** passed; targeted ESLint/Prettier passed. Full site check/test remains blocked by pre-existing reserved `external-auth/[provider]/+page.test.ts` and unrelated lint/format failures; no full-suite-green claim | `reports/svelte-live-inbox-watching.md` |
| 105 | Complete: pool test-module delimiter fixed with one `}` at `pool.rs:1565`, closing `mod tests` opened :826; full-file scan clean. Subsequent DB check failed only on `idle_reaper.rs:79` close receiver errors now paused under gate 109; pool test did not run because check failed | `reports/pool-test-delimiter-fix.md` |
| 106 | Complete with passing validation: Utoipa root cause was literal aliases such as `Id=uuid::Uuid` and `Timestamp=DateTime<Utc>` treated as objects by utoipa 6, not missing feature forwarding. Correct migration is field-level `schema(value_type = ...)` overrides. Lockfile resolution unchanged; only the investigation report changed by this lane. Types all-targets check PASS, **222 tests PASS**, no-default-features check PASS and additional no-default-features `--all-targets` check PASS | `reports/utoipa-schema-feature-resolution.md` |
| 107 | Complete with passing validation before stop: `dotfiles.rs` `json(...)`→`json!(...)`; `agents.rs` resource_stats now borrowed with `as_ref()`. All required checks/tests passed before stop. `deployment.rs` E0382 did not reproduce in current or fresh isolated-target checks, so it was NOT edited and gate 102’s changes remain intact | `reports/types-compile-repairs.md` |
| 108 | **QUEUED, NOT DISPATCHED:** client compile triage for 53 errors (E0277/E0282/E0283/E0432/E0521/E0728). Although gate 106/107 type checks pass, current restriction is NO compiling; do not dispatch client builds | Expected `reports/client-compile-triage.md` |
| 109 | **PAUSED, NOT COMPLETE:** idle-reaper connection-close work has existing edits in `crates/libredev-db/src/idle_reaper.rs` and `reports/idle-reaper-connection-close-fix.md`. Lane acknowledged no further compilation/tests/builds/generators/formatters/migrations/validation and no running commands | `reports/idle-reaper-connection-close-fix.md` |
| 110 | Complete/validation-pending: mounted `GET /api/v1/debug/coordinator` with existing deployment `Action::Read`+scope intersection, 401/403 before mesh existence checks, honest 503 for disabled/unwired mesh, 200 empty snapshot for available empty mesh, `no-store` on success+errors, sanitized node/endpoint/tunnel snapshots excluding nonces/keys/tokens/credentials, closed DTOs+`Client::coordinator_debug_snapshot()` and read-only Monitoring view. Expected **+1 path/+1 GET** with possible view-schema content; tests written but unexecuted and drift review open | `reports/mesh-coordinator-debug-view.md` |
| 111 | Complete/validation-pending: default-schedule bulk-scope preservation. Server sparse merge with `present_*` semantics, transactional exclusion ownership validation and rollback; Svelte complete-GET state, accessible apply-to-existing/exclusion controls and ONE atomic PUT with no per-workspace fan-out. Rust client explicit-clearing handoff assigned to gate 116 | `reports/default-schedule-bulk-scope-preservation.md` |
| 112 | Complete/validation-pending: CLI identity/global flags. `publickey`/`pubkey` with exact `rotate` confirmation and zero PUT on wrong phrase/cancel/non-TTY; SELF-only `users oidc-claims` with sorted table+flattened JSON/redaction; shared rustls config for HTTP+all three WebSocket dial sites, forced TTY and redacted verbose diagnostics with flag>env+`CODER_*` aliases. Dispatch claimed 17 integration tests but ledger counts **16 test attributes**; discrepancy pinned. Handoffs assigned to gates 117/118 | `reports/cli-identity-and-global-flags.md` |
| 113 | Complete/validation-pending: accessible Git SSH regeneration confirmation. Cancel/Escape=>**zero PUT**; explicit confirmation=>**one guarded PUT**; pending duplicates blocked; focus trap/Escape/focus return and pending/error/success announcements. Dialog/cache expose public metadata only; existing display/copy/retrieval preserved. Zero installation references; gate-114 help remains a handoff with no invented URL | `reports/git-ssh-key-regeneration-confirmation.md` |
| 114 | Source complete/validation-pending: deployment-local CLI installation with **4 paths/4 GET operations** (`/install`, `/api/v1/cli-install`, `/install.sh`, `/cli/{*path}`), six-platform artifacts with SHA-256 sidecars+version/commit manifests, full CI gate/immutable tags/latest-promotion verification preserved, canonical origin/trusted-proxy handling, hostile-header refusal, path/hash validation and honest unavailable responses. Linux/macOS/Windows checksum+version instructions and account-menu Install CLI link at `app-shell.svelte:200`. `install.sh` fetches binary+checksum separately with no execution until both pass; no insecure `curl|sh`. No workflow execution, publication or deployment | `reports/deployment-local-cli-installation.md` |
| 115 | Complete/validation-pending: installation CLI help/version integration with opt-in `libredev version --install`, BuildInfo version/commit identity, credential-free `/api/v1/cli-install` metadata handling, canonical-origin/six-platform/release-path/checksum validation, version-skew reporting and unavailable/mismatched-artifact refusal without exposing URLs or secrets. Focused tests for help/tree stability, precedence, hostile headers, unavailable artifacts, platform mapping and redaction. Only `git diff --check` ran; full Cargo validation and help/version smokes deferred. Gate 118 part 1 satisfied | `reports/cli-installation-help-integration.md` |
| 116 | Complete/validation-pending: schedule client explicit clearing with NEW sparse `UpdateUserDefaultScheduleRequest` (`autostart_schedule: Option<String>`, `ttl_ms: Option<Option<i64>>`, `apply_to_existing_workspaces: Option<bool>`, `excluded_workspace_ids: Option<Vec<Uuid>>`, all `skip_serializing_if="Option::is_none"`). Additive `DefaultSchedulePutRequest` trait supports legacy+ sparse DTOs and `&impl DefaultSchedulePutRequest`, preserving one atomic PUT/no fan-out. Legacy callers remain source-compatible, but intentional clearing requires the NEW sparse DTO; behavioral migration documented. Drift assumption withheld pending review; joint 111/116 review open | `reports/default-schedule-client-explicit-clearing.md` |
| 117 | Complete/validation-pending: typed-client custom-CA seam with private `tls: Option<Arc<rustls::ClientConfig>>` excluded from Debug, additive `with_tls`/`anonymous_with_tls`/`cookie_jar_with_tls` and `tls_policy()` for `Arc::ptr_eq`. Existing constructors preserve call syntax/default roots. One reviewed config serves reqwest `tls_backend_preconfigured`, parameter-evaluation WebSocket `connect_async_tls_with_config`/`Connector::Rustls`, and browser-handoff probes via shared `probe_client()`. **`account.rs` probe siting remains report-claimed, not independently confirmed.** `typed_client(ctx)` at `cli/src/client.rs:380` passes exact `Arc` from `Context::resolve` with flag>env>deprecated alias and eager PEM failure. Tests written but unexecuted; six `Client::new` call sites assigned to gate 118. Required lock refresh and local TLS smokes remain | `reports/client-custom-ca-seam.md` |
| 118 | Complete/validation-pending: combined CLI transport/diagnostics integration. NEW `VerboseSink`/`with_verbose_sink`/`buffering_verbose_sink`/`verbose_sink_installed`/`emit_verbose` at `client.rs:403-435`; `remote()` writes through task-installed sink with flush and exact `eprintln!` fallback, one destination per line/no duplicates. `execute_with_input` drains buffering sink into injected `err` at `lib.rs:651-652`; `main()` installs live `Mutex<Stderr>` at `:729/:736-737`. Six call-site swaps executed at `lib.rs:1149/:1374/:1706/:2241/:6281` and `external_workspaces.rs:301`; remaining `Client::new` grep hits are **comments only** at `lib.rs:1148` and `external_workspaces.rs:299`. NEW `gate118_verbose_injected_stream.rs` plus inline sink tests written but uncompiled. Two explicit ownership exceptions: `tests/gate94_cli_registration.rs` pin updated to `typed_client` and `cli/Cargo.toml` adds one `tokio-rustls = "0.26"` dev-dependency at :71 (already vendored, no new lock crates expected). `account.rs` probe siting remains report-claimed, not verified fact. Cargo/TLS validation and joint 112/117/118 review remain open | `reports/verbose-injected-stream-integration.md` |
| 119 | Registration complete/validation-pending: `libredev-loadtest` with `cli` feature added at `libredev-cli/Cargo.toml:38` and `Cargo.lock`; experimental/unstable `Loadtest` at `cli.rs:144`; `ScenarioId` validation at `lib.rs:1196` and `run_cli` delegation at `:1201`. NEW `tests/gate119_loadtest_cli_registration.rs` has **9 test attributes**, all unexecuted; 128-line report. Read-only whitespace checks only. Registration alone does **not** make live scenarios operational—real `AgentControl` remains gate 120’s cancelled/incomplete responsibility | `reports/loadtest-cli-registration.md` |
| 120 | **CANCELLED, INCOMPLETE:** live `AgentControl` implementation was interrupted before a final report; `reports/loadtest-live-agent-control.md` does not exist. `RestDriver::as_agent_control()` remains unimplemented/default `None`; reconnect churn, metadata batch, transitions and synthetic fanout remain blocked. Laptop agent must restart only with explicit authorization, using existing agent API, RAII connection/kill cleanup, bounded polling/caps and real measurements—never fake measurements. Payload-`seq` remains a separate BLOCKED limitation | Expected `reports/loadtest-live-agent-control.md` (absent) |
| 121 | Complete/validation-pending: `log.file` sink implemented through CLI/server plain and OTLP initialization, old guard removed, redacting `FileWriter` with Unix `0600`, read/write validation, 5 MiB rotation with one backup, per-event flush and explicit shutdown, mutex-protected concurrent writes, and exactly one destination (file or stderr, never both). Human/JSON formatting and PEM/sensitive-query scrubbing preserved. `git diff --check` passed on owned paths. An accidental `rustc --version` probe was documented; it did not compile project code or produce artifacts. Compilation, focused tests, clippy, formatting, local smokes, final diff review and joint 119/121 review remain required | `reports/file-logging-sink.md` |

### Current restrictions and integration state

- **WRITE ONLY again:** no `cargo`, `rustc`, `pnpm`, `vitest`, `playwright`, builds, compilation, tests, generators, compiling formatters or migrations unless explicitly reauthorized. Code and report edits only; no network or live systems.
- Never hand-edit generated SDK files. OpenAPI/SDK regeneration remains forbidden under the consolidated HOLD until actual handler/DTO/migration review, machine drift probe, all gates clear and explicit user permission. Format `types.gen.ts` only after final generation.
- **No commits, pushes, deploys or publication** without new explicit go-ahead. Checkpoint `8f01e5a` was already pushed; later work requires new authorization. Do not repeat that checkpoint.
- Do not revert extensive modified/untracked work, including `Cargo.lock`, source files, reports and `.svelte-kit/`. Do not clean or reset the tree.
- Generated baseline: **246 paths / 330 operations / 169 schemas**, **200 TypeScript exports**. Centralized OpenAPI/SDK regeneration and the full integrated matrix remain pending under the HOLD except targeted offline checks; they are not complete.
- Migrations: **61 unique contiguous files, 0001–0061**, including gate 86’s `0061_template_browser_only.sql` with default `false` and a Down mirror. Next free is **0062 only after a fresh claim-time re-audit**.
- Reports: **200** at the last integration before wrap-up; re-count on the laptop. Waits are verified at **1–121** after repairing a blockquote-formatting artifact (count 121/max 121/no missing/no duplicates).
- Deployment remains blocked pending a valid replacement kubeconfig and token rotation, proven off-cluster backup/restore, required credentials/inventory, explicit go-ahead, atomic image tags and a rollback plan.
- Temporary TPS benchmarks are paused and are not feature work: Flash **3.03** and Nano **2.32** end-to-end words/sec proxies; Qwen not started. These are not provider-reported token-level TPS.

### Ordered next actions for the laptop agent

1. Read this wrap-up and `continue.md` first, then the full surface ledger, `reports/migration-coordination.md`, all current reports, and `git status --short --branch && git log -1 --oneline`. Verify session state before starting new workers and do not repeat `8f01e5a`.
2. Integrate gate 121’s report into the ledger if it is not already present and preserve gate 120’s cancelled/incomplete status. Do not mark gate 120 complete or payload `seq` resolved.
3. Resume gate 120 `AgentControl` only with explicit user and environment authorization. Implement `RestDriver` using the existing agent API, RAII connection/kill cleanup, bounded polling/caps and real reconnect/metadata/transition/fanout measurements with mock-server tests. Do not substitute fake measurements or invent payload `seq`.
4. Keep gate 108’s 53-error client triage queued until type validation is reviewed and builds are reauthorized. Gate 109’s idle-reaper close-trait work remains paused; inspect its existing edits/report before deciding whether to resume, with no builds.
5. Work through existing joint reviews/handoffs without rediscovering them: gate 65 trailers; gate 64/73 proof gaps; gate 66 surface integration; support-debug, cancellation, scheduling and organization/group reviews; gate 110 coordinator route registration/schema drift; gate 111/116 schedule semantics and DTO optionality/drift; gate 114 installation route/manifest registration and joint 112/114/113 reviews; gate 115 help/version smokes; gate 117 `account.rs` `probe_client` siting (report-claimed, not independently confirmed) plus rewiring/local TLS validation; gate 118’s two ownership exceptions and cargo/TLS validation; the separate `has_external_agent=true` server filter; the build-secret read path; token rewrap/dbcrypt/OIDC rewrap; agent firewall; metrics/profiling/daemon wiring; remaining IdP-sync, prebuild-reinit and later Coder Agents slices.
6. Only with new explicit authorization, run the validation matrix in `continue.md` and use prescribed generators after surface clearance. **Do not run OpenAPI/SDK generation now.**
7. Do not push, deploy or publish without new explicit go-ahead and every safety gate. The hourly probe automation `aut_2a16a815d001BEXE6pV3lo7oNB` was still active at wrap-up; the user/laptop agent should pause it before taking over if no new sessions are desired.
