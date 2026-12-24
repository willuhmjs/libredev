# FEATURES_IMPLEMENTED.md — feature-finder blacklist

> **Status snapshot:** 2026-12-23, through surface gate 77. Inclusion means code and/or a report exists; it does **not** prove that the full integrated validation matrix has passed. Re-check current code, reports, and git state before acting. The authoritative detailed map is `reports/openapi-surface-integration.md`; migration claims are in `reports/migration-coordination.md`.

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

## ACTIVE assignments — do not rediscover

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

## Current integration and deployment state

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
