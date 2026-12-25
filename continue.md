# LibreDev harness handoff — 2026-12-25 wrap-up

> **User is switching harnesses.** This document intentionally replaces the previous `continue.md`; it is not an append-only history. Stop dispatching new work. All tracked subagent sessions have now returned; verify the live session database before acting and collect their final reports. Report presence is not compilation, test passage, or clearance.

## 1. Current restrictions

- **WRITE ONLY:** code and report edits only. Do not run `cargo`, `rustc`, `pnpm`, `vitest`, `playwright`, builds, compilation, tests, generators, compiling formatters, migrations, network commands, or live systems unless the user explicitly reauthorizes them.
- **No commits, pushes, deploys, or publication** without new explicit go-ahead. Do not repeat checkpoints `8f01e5a` or `d92981f`.
- **OpenAPI/SDK HOLD:** never hand-edit generated SDK/OpenAPI artifacts. Regeneration requires actual handler/DTO/migration review, machine drift probe, surface clearance, and explicit user permission.
- Do not revert or clean the extensive modified/untracked user and concurrent-agent work, including `Cargo.lock`, `.svelte-kit/`, source, tests, and `reports/`.
- Deployment remains blocked pending a valid replacement kubeconfig/token rotation, proven off-cluster PostgreSQL backup/restore, credentials/inventory, explicit go-ahead, atomic image tags, and rollback plan.
- The hourly probe `aut_2a16a815d001BEXE6pV3lo7oNB` was active at the previous wrap-up. Pause it before taking over if no new sessions are desired.

## 2. Final snapshot after tracked sessions returned

Final read-only checks after the last tracked session returned:

- HEAD: `d92981f Checkpoint LibreDev laptop handoff through gate 121` on `main...origin/main`.
- `git status --short`: **242 entries**; untracked files are included in this count.
- Tracked diff only: **165 files, 23,720 insertions, 2,570 deletions**; untracked files are additional to the diff statistic.
- Reports: **251 files**.
- Migrations: **61 SQL files, 0001–0061**. Next free is **0062 only after a fresh claim-time re-audit**.
- Generated baseline remains **246 paths / 330 operations / 169 schemas / 200 TypeScript exports**. No regeneration was performed.
- No builds, tests, compilation, formatters, generators, migrations, network access, commits, pushes, or deploys were run for this handoff.

All tracked sessions returned and their reports are filed but unvalidated. Gate 170 returned a read-only design only; its implementation remains queued. The final audit’s four unassigned findings are recorded in section 5.4. Re-check git/reports/sessions on re-entry.

Historical details remain in `FEATURES_IMPLEMENTED.md`, `reports/openapi-surface-integration.md`, and individual reports. Those documents contain older status wording; use actual source, final session outcomes, and the newest reports rather than blindly trusting “Complete” labels.

## 3. Session reconciliation status

**Every session tracked in this handoff has now returned.** Gate 172 was the last outstanding session. No unreturned tracked sessions remain, but this is not a live session-database query: the next harness must verify that no new or independently started sessions are active before acting. Report presence still does not prove compilation, test passage, or clearance.

## 4. Filed work since the previous gate-121 handoff

Everything below is **filed but unvalidated unless its report explicitly records executed validation**. Do not rediscover these assignments.

| Gates | Current handoff state |
|---|---|
| 120 | `reports/loadtest-live-agent-control.md` filed; supersedes the old cancelled/default-`None` handoff. Real reconnect/metadata-watch/transition/fanout code and tests were written, none executed. Payload `seq`, missing ghost/pubsub telemetry, and unreadable instance-identity credentials remain honest blockers. |
| 122, 123 | Idle-reaper deterministic close-wait handshake and separate `pool.rs` test-contract repairs filed. Production close logic was not redesigned by gate 122; gate 123 changed test code only. |
| 124 | Read-only shutdown review complete: real pool-lifecycle defect confirmed. Implementation split into gates 144/145/146. |
| 125 + 152 | Trailer-preserving HTTP body and subsequent `Open`/`Ended`/`Failed` terminal-state repair filed. Direct `http-body` edges exist; `Cargo.lock` refresh remains blocked. |
| 126 | Two-population credential writer/retirement coordination filed. **Global shared-ring safety is not claimed**; see the pending decision below. |
| 127 + 166 | CLI/SDK `owner=me` verification filed, including explicit `me/dev` and flat/nested consistency hardening. Fixture follow-ups 154/167 also filed. |
| 128 + 153 | Svelte template identity/delete-state repair and executable identity/query/mutation tests filed. Full post-publish click/navigation and local dialog transitions remain browser-validation-only. |
| 129–135 | Coordinator scheme redaction, schedule server serialization, schedule UI/pagination, installer contracts, SSH public-cache projection, deterministic logging order, TLS claim addendum, and loadtest CLI BuildInfo identity filed. |
| 136 | Loadtest CLI injected Env/streams and resolved TLS context filed after the initial snapshot. Existing `run_cli` remains a compatibility wrapper; 14 focused tests were written, not run. Joint 119/120/136 and 117/118/137 validation remains. |
| 138–144 | Support-bundle denial status, debug-log confinement, bounded agent-local bridge, managed mesh teardown, debug-proxy framing, cancellation/deadline contracts, and additive `ManagedPool` lifecycle primitive filed. Related fixture follow-ups 155/160/161 are also filed. |
| 147–156 | External-agent workspace filter, value-free build-secret GET/client, OIDC retired-envelope rewrap/inventory, agent firewall localapi attachment, metrics collector `serve()` attachment, trailer terminal follow-up, executable template tests, identity fixtures, bridge flood fixture, and mesh firewall integration/fixtures filed. |
| 157 | Shared active/retained OIDC envelope-key configuration and one boot-shared `Arc<Keyring>` for SecretsService, OIDC reads/writes, and rewrap filed after the initial snapshot. Legacy v1/rootless ephemeral behavior preserved; tests written, not run. |
| 158–161 | IdP-sync RBAC groundwork, Coder Agents provider keyset pagination/org slugs, mesh firewall fixture updates, and direct/delegated create TTL validation filed. |
| 162 | Prebuild reinit P0-2 transactional emission/topic/wake filed. P0-3 was subsequently filed under gate 172; P1 remains queued. |
| 163 | Scheduler keyset candidate drain filed; persistent no-op rows no longer consume a fixed sweep-wide candidate window. Six PG tests written, not run. |
| 164 | Accessible external-auth requirements for ordinary/automatic/delegated creation and template-status-only zero-provider fallback filed after the initial snapshot. Delegated self-only credential boundary preserved; tests written, not run. |
| 165–167 | Users terminal-cursor repair, owner-resolution hardening, and CLI identity fixture/stamp corrections filed. |
| 168 | Coder Agents chat list/create/read/update/delete, bounded messages, and ACL replacement routes filed with organization/membership isolation, workspace/chat RBAC, PAT intersection, existence-hiding denials, and secret-safe projections. Existing `0050` tables suffice; no migration blocker. Store/PG tests written, not run. |
| 169 | App-status transitions now invoke the existing best-effort activity pipeline when entering or leaving `working`, using verified agent/workspace/owner identity and stable `workspace_app` attribution. Eight PG tests written, not run. |
| 172 | Authenticated `GET /api/v1/agent/reinit` SSE stream and strict shared DTOs filed. Streams are bound to agent/workspace/org/build and recheck credential verifier/expiry on every wake; replay/resume, bounded channels, HA recovery, terminal resync, and disconnect cleanup are covered by 20 written-but-unrun DTO/unit/PG tests. No payload `seq` or secret material was invented. |
| 173 | Ring cache entries now bind credential/ring generation and sequence deadlines; durable verification bypasses the cache. Ring backstop uses a SHA-256 fingerprint covering every sequence’s lifecycle and secret presence, with advisory notifications and forced resync retries. Unit/PG tests written, not run. |
| 174 | OAuth access/refresh successor digests are independently validated under the rotation lock; stale digest/expiry rolls back consumption with no plaintext, bounded fresh retry is explicit, and validity is recomputed after lock waits. Nine tests written, not run. Reference-union and rotated-history semantics were not changed. |
| 175 | API-key and devcontainer-bootstrap validity timestamps/freshness checks now occur after lock waits, with strict future-expiry guards, predecessor preservation, and bounded fresh-material retries. PostgreSQL rendezvous/boundary tests written, not run. Reference-union and initialization-race logic remain for gate 176. |

Important filed reports include:

- `reports/managed-pool-lifecycle.md`
- `reports/agent-credential-retirement-coordination.md`
- `reports/loadtest-live-agent-control.md`
- `reports/http-trailer-preservation.md` and `reports/http-trailer-terminal-state.md`
- `reports/default-schedule-concurrent-merge.md` and `reports/schedule-ui-ttl-owner-pagination.md`
- `reports/cli-installation-contract-repair.md`
- `reports/agent-firewall-runtime-attachment.md`, `reports/agent-firewall-mesh-integration.md`, and `reports/mesh-firewall-fixture-updates.md`
- `reports/metrics-collector-serve-attachment.md`
- `reports/oidc-envelope-rewrap-inventory.md` and `reports/oidc-versioned-keyring-assembly.md`
- `reports/coder-agents-provider-pagination.md`
- `reports/coder-agents-chat-routes.md`
- `reports/scheduler-candidate-keyset-drain.md`
- `reports/workspace-creation-external-auth.md`
- `reports/loadtest-cli-context-integration.md`
- `reports/app-status-activity-pipeline.md`
- `reports/oauth-artifact-freshness.md`
- `reports/ring-cache-epoch-coherence.md`
- `reports/credential-lockwait-freshness.md`
- `reports/prebuild-reinit-sse-stream.md`

## 5. Pending decisions and queued work — do not accidentally start these

### 5.1 Shared credential-ring scope requires a user/product decision

The gate-126 scope review returned **request changes**. It mapped additional shared-ring populations including `provisioner_keys`, `workspace_proxies`, devcontainer bootstraps, OAuth2 client secrets/authorization codes/refresh artifacts, and legacy `one_time_keys` `v1:` rows. It also found independent defects D1–D5.

- Gates **173–175 are active** for independent cache/epoch/OAuth/TTL defects only.
- Gate **176 is queued** for the constrained legacy initialization race (D5). Gates 173 and 175 have released `rotation/store.rs` and `authn/pg_store.rs`; implementation still requires explicit user resumption. Gate 173’s presence-based epoch also does not cover arbitrary non-NULL in-place key replacement, which would need a durable content-version mechanism. Old replicas must be drained before relying on the new coherence bound.
- **No population-union expansion was authorized.** The user was asked how to proceed but replied with this wrap-up request instead.
- Do not blindly count every historical row: revoked/expired API keys, own-expired agents, plaintext-less projector placeholders, and rotated OAuth refresh history can pin sequences indefinitely. Drain/runbook semantics must be decided first.
- Justified exclusions still need documentation: unread OAuth access mirror, NULL-`token_id` legacy provisioner rows, consumed/expired short-lived artifacts, PHC password-reset rows, ephemeral/test rings, and non-`token_hash` mechanisms.
- Mixed-version/downstream writers must be drained or unsupported before forced retirement. Already-cleared key material cannot be reconstructed; affected rows need audit and re-mint/drain.
- `devcontainers::store::mint_bootstrap` now requires `&dyn KeyRing`, a downstream source-breaking change. Do not claim downstream compatibility without review.

When the user resumes, present the scope choices again: design expansion first (recommended), expand clearly live rows with blockers preserved, explicitly accept limited scope, or defer expansion.

### 5.2 Managed shutdown integration

- Gate **144 filed** the additive API in `reports/managed-pool-lifecycle.md`: `connect_managed`, `connect_refreshing_managed`, `ManagedPool::pool`, and `ManagedPool::shutdown(remaining)` with detailed close/task outcomes.
- Gate **145 queued:** server background/LISTEN/prober/daemon task ownership and bounded stop/join. Gate 157 has since released `boot.rs`, but this remains queued until the user resumes; do not claim arbitrary queries/LISTEN supervisors are drained by `ManagedPool` alone.
- Gate **146 queued:** CLI composition-root managed-pool retention and identical bounded cleanup on success and every post-connect error, including OIDC migration. It waits for gate 145 and CLI file release.

### 5.3 Other queued handoffs

- **Gate 171:** comment-only `cli/src/lib.rs` clarification that synthetic BuildInfo platform fixtures are NON-GOLDEN. Gate 136 has released the file; this remains queued until the user resumes.
- **Gate 170 design complete; implementation queued until the user resumes.** The read-only design returned no file edits. It recommends Hello capability/feature negotiation rather than a Manifest change; an agent-only `POST /api/v1/agent/external-auth` URL resolver using the exact build’s immutable requirements; and a hidden `__git-askpass` dispatch before bootstrap/tracing. Install `GIT_ASKPASS` only when negotiated and absent (an explicit empty value also wins). Parse strict HTTPS Git prompts without reducing full normalized URLs to hostnames. Server resolution returns 404 for zero matches and 409 for multiple matches; failures produce nonzero/empty stdout and never expose tokens or login URLs. Add optional `git_username` with explicit provider policy; Bitbucket Server/Azure remain fail-closed until adapter owners define behavior. Gate 164 has released `external_auth`; start with characterization tests for its zero-provider fallback and the existing provider-specific credential route, then land the server resolver before the agent consumer. New route/OpenAPI registration and real provider/Git compatibility remain handoffs.
- **Prebuild P1:** agent wait loop/gated spawn remains queued until the user resumes. Gate 172’s matching-resume replay makes a claim-build marker mandatory before `ManifestChanged`; real claim → projector → agent reprojection and all compile/test/format/surface validation remain outstanding.
- **IdP-sync:** built-in `organization-admin` grant/backfill needs an owner and possibly a product/migration decision. Role-mapping writes require `idpsync_settings:update` plus the separate `assign_org_role.update` ceiling (generic `update` or `libredev:all` under current PAT vocabulary). Later deployment/org/discovery/client/Svelte slices remain queued.
- **Coder Agents:** gate 168 chat CRUD/messages/ACL is filed but unvalidated; attachments, run worker/replay/adapters, skills, MCP, SDK/Svelte, and rewrap/retention slices remain queued until the user resumes. Provider pagination/org resolution is filed under gate 159.
- **Runtime wiring:** firewall retention config/boot, real profiling backend/surface, and daemon retention operator config/boot/metrics remain queued until the user resumes. Gates 151/157 have released the current metrics/config/boot owners; coordinate any subsequent gate-145 boot edits.
- **CLI backlog:** scheduling, OAuth2, bulk cleanup, initial setup, external Git, custom provisioner tags, and provisioner-job filters remain queued until the user resumes. Gate 136 released the current `cli/lib.rs` owner; coordinate subsequent gate-146/171 edits.
- **Gate 108:** 53-error client compile triage remains queued with no build authorization.
- **Gate 109:** production `close(conn)` repair was statically sound; gate 122 test hardening is filed. Actual server/database shutdown remains gates 145/146, not gate 109.
- **Payload `seq`:** real `AgentLog`/`JobLog` payloads still lack `seq`; `log_payload_gaps` remains BLOCKED. Never invent `seq`.
- **Telemetry/credentials:** current source lacks the ghost-row/pubsub metrics assumed by some loadtest checks, and non-external instance-identity agents without readable build-scoped credentials remain unsupported. Keep dependent checks honestly blocked.

### 5.4 Final audit findings — unassigned during wrap-up

The last read-only audit (`ses_d5200d36cffeSpfOkNouQ2k60d`) returned four high-confidence findings. **No fix lanes were dispatched because the user requested wrap-up.** Triage these with the user before starting another audit or implementation wave.

1. **Cross-organization human token metadata exposure through `include_all`.** `authn/handlers.rs:918-994` authorizes fleet read with `API_TOKEN.in_any_org()` but applies per-row owner authorization only to service accounts (`AuthMethod::None`); human rows bypass that filter. An org-scoped `api_token.read` grant may expose human PAT/OAuth metadata across tenants. Existing `tests/service_accounts_pg.rs:517-616` checks foreign machine tokens but not foreign human tokens. Likely owner: authn fleet handler plus RBAC/PG tests; authorize every row or restrict `include_all` to a site-wide grant. No shared-ring change is needed.
2. **Password-recovery OTP is never delivered.** `authn/handlers.rs:1196-1242` generates and hashes the code but has no SMTP/notification call before 204, while `site/src/routes/(auth)/reset-password/+page.svelte:44-55` says it was sent. Existing redemption tests manually seed codes. Likely owner: authn recovery plus existing notification transport (`users/email_change.rs:504-582` is an independent example). Preserve unknown-account indistinguishability, hash-only persistence, credential-safe errors, and no plaintext logs; add request→delivery→redemption tests.
3. **Advertised login credential contracts are inconsistent.** Svelte posts `{one_time_code}` to `/auth/session` (`site/src/lib/api/queries/auth.ts:114-124`), but the mounted `LoginRequest` has only email/password (`authn/handlers.rs:71-75,261-341`). `store_one_time_key`/`consume_one_time_key` have no production callers and lack the user binding needed for session issuance. Separately, shared Rust `LoginRequest.otp` (`libredev-types/src/auth.rs:204-213`) is silently ignored by the server. Establish one canonical contract: implement user-bound single-use login-code mint/redemption with MFA/audit/rate limits, or remove/reject unsupported fields and require the existing two-step MFA flow. Coordinate `one_time_keys` work with the pending ring-scope decision and queued gate-176 protocol work; gates 173/175 have released their files.
4. **Rust SDK external-auth list/unlink response types do not match the server.** `Client::external_auth` declares `Vec<types::ExternalAuth>` while the server returns `ListExternalAuthResponse { providers, links }`; `Client::unlink_external_auth` uses `delete_unit` and discards `DeleteExternalAuthResponse.token_revoked`. Likely owner: client-only `libredev-client/src/endpoints.rs` signature correction and actual-wire tests, including caller inventory and both revocation outcomes. No server `external_auth` edit is required for this finding.

## 6. Surface and dependency blockers

- `Cargo.lock` is stale for gate 117/118 TLS dependencies and gate 125’s new direct `http-body` edge. No lock refresh or hand edit is authorized.
- Owed surface work includes, without limitation: gate 77 optional `organization` query; gate 110 coordinator route/DTO/inventory; gates 111/116 nullable TTL and sparse-request schema; gate 114 installation route classifications/metadata operation; gate 147 `has_external_agent` query; gate 148 build-secret route/DTO; gate 159 provider pagination/org query content; gate 168 chat/message/ACL routes and DTO/inventory rows; gate 164 any changed status content; gate 172 reinit route/DTO; potential gate-170 agent collection route plus the already-owed provider-specific agent route if implementation resumes; and the older port-share/OAuth2-secret/bulk-cleanup/setup-status/custom-tag/provisioner-job rows recorded in the ledger.
- `/install` is a Svelte page, not automatically a fourth OpenAPI operation. `/install.sh` and `/cli/{*path}` need explicit dispositions; `/api/v1/cli-install` needs reviewed API registration.
- Do not regenerate artifacts to clear these rows under the current HOLD.

## 7. Ordered re-entry steps for the next harness

1. **Query the live session database to confirm no active sessions remain.** All sessions tracked in this document have returned; collect their final outcomes and reports. Do not start duplicate lanes or another audit before this is done.
2. Run read-only `git status --short --branch`, `git log -1 --oneline`, report/migration counts, and inspect actual diffs. Re-count because active lanes may have advanced after this snapshot.
3. Read `FEATURES_IMPLEMENTED.md`, the newest addenda in `reports/openapi-surface-integration.md`, `reports/migration-coordination.md`, and every active/completed report listed above. Integrate final session outcomes into the ledger/blacklist without erasing dated history.
4. Preserve gate 126’s unresolved population/drain decision, all queued dependencies, and the four unassigned audit findings in section 5.4. Triage those findings with the user before assigning them. Do not claim global ring safety, graceful shutdown, live loadtest operation, or validation clearance.
5. Do not dispatch new implementation or audit lanes until the user resumes. Do not push, deploy, regenerate, or run validation without new explicit authorization.

## 8. Validation commands — only after explicit reauthorization

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo run -p xtask -- openapi --check
cargo test -p libredev-server --test openapi_inventory
cargo test -p xtask
pnpm --dir site check
pnpm --dir site test
pnpm --dir site lint
pnpm --dir site format:check
pnpm --dir e2e exec tsc --noEmit
pnpm --dir e2e test
git diff --check
```

A locked Cargo validation also requires an explicitly authorized dependency-resolution/`Cargo.lock` refresh first. OpenAPI/SDK **write** generation remains separately gated even if builds/tests are allowed.
