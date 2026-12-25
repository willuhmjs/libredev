# OpenAPI surface integration — FINAL completion report

# ⛔ TARGETED HOLD — extended wave only: administration five ALL DONE (2026-12-23, post-12:40)

> **A new 10-finding administration wave has been dispatched.** Central
> regeneration is **FORBIDDEN** until the wave lanes report and this lane
> integrates them. The A+B delta above was **EXECUTED at 11:27:53** —
> `openapi.json` now carries exactly **246 paths / 330 operations /
> 169 schemas**, `openapi --check` is green, and `openapi_inventory`
> passes **4/4**. Central integration is meanwhile running its validation
> matrix against this baseline — that matrix run must not be disturbed
> and is not this lane's work; do not duplicate it or the Coder Agents
> vertical. All prior sections remain the accurate executed record; every
> future delta measures against **11:27:53 / 246 / 330 / 169**.
>
> **Status of the original five — ALL DONE as of 12:40:**
>
> - **organization-role — report DONE** (`org-default-member-roles-lane.md`;
>   29/29 orgs_groups + 17/17 site). DTO fields `default_member_roles` are
>   in `Organization`/`UpdateOrganizationRequest`, but a **machine-probe
>   correction** (fresh document vs snapshot): neither DTO is *registered* —
>   the org GET/PATCH rows render inline free-form objects — so the merged
>   DTO change produces **zero rendered schema diff today**. Integration
>   must instead **add `default_member_roles` to the org PATCH row's inline
>   body fields** (GET responses flow through the tolerant free-form object
>   unchanged). No new organization route mounts (verified).
> - **firewall-session — report DONE** (`firewall-session-drilldown.md`;
>   7/7 firewall_pg). **Two routes already mounted**: `GET
>   /organizations/{organization}/network/sessions/{session_id}` and
>   `…/{session_id}/logs` — neither is in the 246-path snapshot; rows are
>   owed at integration.
> - **administration CLI/SDK — report DONE**
>   (`administration-cli-sdk-lane.md`; 109 CLI tests + client/types).
>   Zero routes claimed — **verified, not assumed**: the router scan found
>   no mount outside the active set below.
> - **lifecycle-notification — DONE** (`lifecycle-automation-notifications-
>   lane.md`; scheduler 34/34 + scheduler_pg 16/16 +
>   templates_lifecycle_pg 14/14 + templates/notify units 82/82).
>   **Content-only, handler- and machine-verified:** `autostop_warn_ms:
>   Option<i64>` joins the three shared DTOs, but the fresh-vs-snapshot
>   probe shows the rendered delta is **2 shared-schema content diffs**
>   (`Template`, `UpdateTemplateRequest` — each `+autostop_warn_ms`; zero
>   new operations/paths/schemas), because `CreateTemplateRequest` is NOT
>   registered: `POST /templates` renders an **inline `ObjStrict` body
>   currently missing `autostop_warn_ms`** — an owed operation content diff
>   (add `opt("autostop_warn_ms", Ty::Int)`) or the closed contract would
>   refuse a field the wire accepts. **No boot/config route exists** (verified:
>   `Scheduler::with_autostop_warning` is an intentionally unwired
>   constructor seam, same posture as `with_dormancy_warning`; the only
>   notification mounts remain the already-rowed backfill inbox pair). The
>   four new inbox-kind seed rows are data, not contract surface.
>   **Migration bookkeeping: 0051 (lifecycle) → 0052 (prebuild-reinit) →
>   0053 (`idpsync_settings`) — all three verified in-tree; next free is
>   0054** and every later lane must take a **distinct** subsequent
>   prefix; re-verified against `crates/libredev-db/migrations` at
>   integration.
>   **UPDATE 20:35 (supersedes the 0054 line above as the LIVE state —
>   original retained as dated history): actual chain is 0051 (lifecycle)
>   → 0052 (prebuild-reinit) → 0053 (idpsync) → 0054
>   (`connection_audit_lifecycle`, landed) → 0055
>   (`appearance_accessibility`, landed) → next free 0056; 55 .sql files
>   verified contiguous 0001–0055, read-only listing, no duplicates.
>   `notify_pg::template_deprecation_fanout…` is written but its
>   confirmation **stays explicitly pending** the assigned agent-credential
>   owner's rerun (the masking agent `PathBuf` breakage is fixed in-tree;
>   server lib compiles).
>   **⚠ HARD HOLD 21:23 — DUPLICATE 0056 PREFIX (formal
>   consolidation of the two dated ~21:22 notes in the provider wave
>   block, which stand as history; re-verified at this recording: 57
>   `.sql` files, prefix 0056 still duplicated, no 0057 yet, BOTH lane
>   reports still unfiled):** `0056_agent_resource_samples.sql` landed
>   21:21:55 carrying the resource-stats lane's EXPLICIT 0056 claim +
>   steward handoff (gate 52 report unfiled), and
>   `0056_weekly_failed_build_digest.sql` landed 21:22:15 ALSO claiming
>   0056 with a header acknowledging no contention (gate 54 report
>   unfiled). 57 files with a duplicated prefix is **NOT a valid
>   contiguous chain** ⇒ **no migration run, no OpenAPI regeneration, no
>   clearance battery is safe until resolved — HARD HOLD.**
>   **ADJUDICATION (wave-header first-claimer rule):** resource-samples
>   KEEPS 0056 (earlier mtime + explicit claim + embedded handoff); the
>   digest lane's owner must renumber to
>   `0057_weekly_failed_build_digest.sql`, making **next free 0058**.
>   **BOTH unfiled lane owners notified with the evidence + required
>   actions.** Required before release — gate 52: confirm the retained
>   0056 claim in BOTH its report and this coordination record; gate 54:
>   rename file/header/all references, record the old→new mapping +
>   reason in its report, re-audit contiguous 0001–0057 with next free
>   0058. **Release ONLY when the digest owner's report confirms the
>   rename AND a read-only directory re-audit shows the contiguous
>   chain.** Downstream records preserved unchanged: gates 50a/50b
>   RECEIVED / validation-pending (shared-types registration ruling,
>   gate-23 existing-vs-added review, handoffs: OpenAPI regen +
>   `token_uses_basic_auth` + one `external-auth.test.ts` fixture field);
>   gate 51 RECEIVED / validation-pending (mount verified
>   `handlers.rs:95`, actual +1/+1; its zero-migrations fact was verified
>   across 55 files BEFORE the two new claims — accurate dated history,
>   now superseded by the collision note); route/DTO/audit-copy/metrics
>   handoffs owed; every other gate intact; baseline 246/330/169
>   (`openapi.json` untouched 11:27:53).
>   **UPDATE 21:26 — RENAME LANDED IN-TREE; HOLD REMAINS OPEN
>   ON THE REPORT CONDITION ONLY:** `0057_weekly_failed_build_digest.sql`
>   now exists (21:24:05, 5,375 B) and the old 0056 digest file is gone;
>   directory re-audit: **57 files, contiguous 0001–0057, no duplicates
>   ⇒ next free 0058.** The renumber header itself carries the old→new
>   mapping + reason, citing the first-claimer rule and both timestamps
>   exactly as adjudicated above, and claims a name/header-only change
>   (no object, seed, or constraint altered — re-verify at validation).
>   Remaining release condition: `reports/weekly-failed-build-digest.md`
>   is STILL unfiled and must confirm the rename before release; until
>   then the no-migration/no-regeneration/no-clearance-battery rule
>   stands. Resource-stats (gate 52) must still confirm retained 0056
>   in its own report.
>   **UPDATE 21:31 — COLLISION HOLD: 2/3 CONDITIONS SATISFIED,
>   STILL OPEN ON THE DIGEST REPORT ALONE:** gate-52's report condition
>   is MET — `resource-statistics-pipeline.md` filed, and its
>   `migration-coordination.md` claim record (`:145-158`) + the 0056
>   header confirm the retained claim (independently re-verified).
>   Directory re-audit at THIS recording: **58 files, unique contiguous
>   0001–0058, zero duplicates** — the 21:26 "next free 0058" was itself
>   consumed at 21:29:31 by the dotfiles server-route lane's
>   `0058_user_dotfiles.sql` (its prefix header documents a clean
>   57-file 0001–0057 re-audit at dispatch ⇒ good stewardship);
>   **next free = 0059, re-audit before any claim.**
>   `reports/weekly-failed-build-digest.md` is STILL unfiled (verified
>   this turn) ⇒ the DUPLICATE-PREFIX COLLISION HARD HOLD **REMAINS
>   OPEN on exactly one condition: that report's confirmation (or a
>   dated ledger record from its owner) of the 0057 rename.** The
>   directory and resource-stats conditions do NOT release it alone;
>   no migration run, regeneration, or clearance battery until the last
>   condition clears. The consolidated OpenAPI/surface HOLD and every
>   validation-pending gate are separately unaffected.
>   **✅ COLLISION HOLD RELEASED 21:32 — ALL THREE CONDITIONS
>   NOW SATISFIED with dated evidence:** (1) `reports/weekly-failed-
>   build-digest.md` **is now FILED** and its dedicated “Migration
>   prefix: 0056 → 0057 renumber (collision record)” section confirms
>   the rename — both original timestamps, first-claimer adjudication,
>   name/header-only change, both earlier conditions' facts matching the
>   ledger exactly; (2) the resource-stats confirmation was already
>   recorded (2/3 update above); (3) **fresh independent directory
>   re-audit at this release recording: 58 files, unique and contiguous
>   0001–0058, zero duplicates, latest = `0058_user_dotfiles.sql` @
>   21:29:31 — identical to the digest report's own post-renumber
>   audit ⇒ NEXT FREE = 0059 FROM THE ACTUAL LISTING (verified, never
>   assumed).** The collision-derived ban on migration runs,
>   regeneration, and the clearance battery is **LIFTED**. Scope is
>   precise: the consolidated OpenAPI/surface HOLD, the active
>   write-only coordination restriction, and every validation-pending
>   gate — including gate 54's own implementation validation, which has
>   NOT yet been content-reviewed by this ledger — all remain in full
>   force. The duplicate-prefix history above stays as permanent dated
>   record.
> - **proxy-rotation — DONE** (`workspace-proxy-update-lane.md`; 7/7
>   workspace_proxy_pg + lib 11 + audit 35 + security_properties 27 + full
>   client/types + site 14/14). **One row owed, handler-verified:** `PATCH
>   /workspaceproxies/{proxy}` — the mounted parser is the tolerant
>   `UpdateWorkspaceProxy` (**not** `deny_unknown_fields` → `Req::Obj`, never
>   strict: unknown/immutable-only fields such as `name` degrade into the
>   400 `field: "body"` empty-change-set refusal and never edit); 200 answers
>   `{proxy, token?}` where the **one-time `ldv_px_` token key is present
>   only on `rotate_token`** (never implicit; `Debug`-redacted; metadata-only
>   responses carry no token key — same one-time posture as create). 404
>   hides unreadable/cross-org rows, 403 for readable-without-`update` (site
>   `read` alone cannot even rotate — credential provably untouched); region
>   unique-index conflict 409; token-mint collision 500, never 409; the old
>   credential dies at commit (uniform 401 on heartbeat and register); audit
>   covers only actually-changed fields + `public_id` old/new + a
>   hashed-secret presence sentinel; an all-equal PATCH is a legal 200 that
>   audits nothing. DTOs deliberately unregistered → row stays freeform
>   `Obj` per the adjacent-proxy-row precedent; no MANIFEST change (router fn
>   already `Mount::Api`).
>
> **Newly active wire surfaces added to this HOLD** (mounted in the tree,
> rows owed at integration):
>
> - **initial-setup-status — report DONE** (`initial-setup-status-lane.md`):
>   public `GET /auth/setup-status` mounted in the authn router; the lane
>   intentionally left OpenAPI/registration to this lane.
> - **GitHub conversion — REPORT RECEIVED (`github-conversion-lane.md`,
>   self-declared READY FOR SURFACE CLEARANCE), HOLD KEPT — NOT CLEARED**:
>   the lane confirms the exact classification posture this report recorded
>   independently: `github_auth::handlers::github_routes` is only the
>   **compatibility wrapper** (`github_routes_with_db(..., None)`, not the
>   production mount); **`github_routes_with_db` is the production router**
>   mounting the browser-handoff trio + `POST /users/{user}/github/convert`
>   (+ conditional device pair). Final MANIFEST shape agreed with the
>   handoff: browser-handoff trio stays `Mount::Excluded` (conditional
>   browser handoff, same class as `oidc_routes`), and `/users/{user}/
>   github/convert` gets its **own `Mount::Api("/api/v1")`** entry + row
>   (convert row facts land at integration: `__Host-libredev_github_convert`
>   cookie flow, five-minute Secure/HttpOnly pending state, password-proved
>   conversion). **Why the hold stays (rebased 13:05 — do NOT reuse stale
>   attributions):** the lane's FINAL rerun needs a compiling tree, and the
>   earlier ~74-error coder_agents/external_auth attribution is
>   **outdated**: a fresh `cargo check -p libredev-server --lib
>   --message-format short` showed 21 errors concentrated in
>   the active health-probe lane **(volatile all
>   afternoon: 21 → 23 → healed → ~4 churn errors at 19:40 → main's
>   clean incremental-free check 19:36; local rechecks hit churn/a rustc
>   ICE, one full recheck still pending; ALWAYS re-run the compiler at
>   clearance)** — `Message` redefinition/privacy
>   (`health.rs:150-151`) leaking into `boot.rs:47`,
>   `provisionerd_host/mod.rs:50`, `realtime/mod.rs:54`, plus not-yet-landed
>   `AccessProbes`, `ProbeFailure`/`ProbePolicy`, `websocket_probe`/
>   `access_url_probe`, `debug_ws_echo`, and `default_ticket_store`. No
>   coder_agents or external_auth errors remain. **Standing rule: re-run
>   the compiler immediately before ANY clearance.** GitHub conversion is
>   cleared for classification posture only; no rows/MANIFEST edits until
>   the tree compiles, the lane's final rerun lands, AND the
>   agent-external-auth report + `notify_pg` confirmation arrive.
> - **Self-service OIDC claims — report DONE** (`oidc-claims-read-lane.md`;
>   OIDC 38 passed/1 ignored + claims PG 1 + OIDC lib 13 + authn lib 75 +
>   authn regression 14 + full types/client). Handler-verified: `GET
>   /users/me/oidc-claims` requires the `read_personal` scope **plus**
>   `Action::ReadPersonal` on the caller's own user resource; non-OIDC
>   accounts answer **400**; stored claims pass `redact_json` before
>   serialization (no access/refresh-token projection is possible) and empty
>   claims answer `{}`; the registered `OidcClaimsResponse` is the flattened
>   claims object itself, no envelope. **Final row facts ready:** 200
>   `Ref(OidcClaimsResponse)`, no body, no query. **Rowing blocker shared
>   with GitHub conversion:** the route sits inside the whole-`oidc_routes`
>   `Mount::Excluded` conditional-mount entry; self-service rows need the
>   MANIFEST split coordinated with the same identity-conversion lane
>   restructure above — classification not forced mid-lane.
> - **Agent external-auth credential — IMPLEMENTATION COMPLETE, REPORT
>   BLOCKED / NOT READY FOR CLEARANCE** (`agent-credential-consumers-
>   lane.md`, 12:36; own words: "surface clearance is BLOCKED, not ready").
>   Agent side done and pinned: `POST /agent/external-auth/{provider_id}`
>   consumes **only** `AuthenticatedAgent` context + immutable build
>   provider requirements; `AgentApi::external_auth`/`git_ssh_key`; runtime
>   `credentials.rs`; capability-gated SSH retrieval; 0600 temp identities
>   with cleanup; the `AgentCredentialRequest`/`no_store` visibility and
>   `PathBuf` fixes this HOLD tracked. Verification: agent check, **129
>   agent lib + integration/doc**, **54 crypto**, fmt/diff, earlier **13
>   external-auth + 2 Git SSH server** tests. **Why still not cleared:**
>   server-side final checks + `notify_pg template_deprecation` cannot run
>   while the health lane's compile breakage stands — AND the lane found
>   **pre-existing `.execute(pool)` errors in `tests/notify_pg.rs` itself**
>   (a lifecycle-owner item on top of the rerun). The agent owner must
>   **rerun server checks + `notify_pg` after compilation is clean**; row
>   facts stay owed (`Mount::Api("/api/v1/agent")` already classified,
>   drift only).
> - **Scope discovery — DONE (cleared; report `public-scope-discovery-
>   lane.md`, READY FOR SURFACE CLEARANCE).** Handler- and DTO-verified:
>   public `GET /auth/scopes` (no credential consulted, nothing caller-
>   derived) answers `{scopes: [{name, description}]}` sourced from
>   `authn/store.rs::scope_catalog()` — exactly `MINTABLE_SCOPES` (23) in
>   catalog order, honest docs-derived descriptions, aliases (`audit:read`)
>   and `resource:<uuid>` entries never listed; all 23 names mint verbatim,
>   near-misses 400. Client/CLI/site consumption verified honest
>   (anonymous `Client::scope_catalog`, stable `tokens scopes`
>   table/--json, accessible scope-picker preserving PAT read default +
>   OAuth legacy scopes). **Registration ruling (the lane explicitly
>   deferred this choice):** `ScopeCatalog`/`ScopeCatalogEntry` live in
>   **shared `libredev-types/src/auth.rs` with `ToSchema` derives** and a
>   closed provable shape — they join the shared registry (this lane's own
>   file), rendering the row as `Ref(ScopeCatalog)`, NOT freeform. **Lane
>   delta: +1 path / +1 op / +2 schemas / 0 content diffs.** Same ruling
>   extends to the pending `setup-status` row (same-file shared
>   `SetupStatus` DTO, same handoff posture) — register + `Ref` at
>   integration. No MANIFEST change (classified authn router).
>
> - **Bulk template-version cleanup — REPORT FINAL / READY**
>   (`template-version-bulk-cleanup-lane.md`; mount verified at
>   `templates/lifecycle.rs:53`). **Consolidated-audit row (exact): +1
>   path / +1 operation, inline DTOs, +0 registered schemas** — `POST
>   /templates/{template_id}/versions/cleanup`, strict optional
>   `{failed_only?: bool}` body (candidate `Req::ObjStrict`), response
>   `{archived_version_ids: […]}` (`Res::Obj`); server-enforced
>   eligibility (unarchived, never active, no live non-prebuild workspace
>   whose **newest** build pins the version; older builds don't protect;
>   no caller-selected ids), one tx, one audit event per changed version,
>   idempotent empty replay, `template:manage` + `Action::Update`,
>   cross-org 404 / reader 403. templates_lifecycle_pg 17/17 (3 new),
>   client 111/111, site 141 files, fmt/diff clean. **Gate open (not
>   wire):** lib-test-profile run blocked by OTHER lanes' cfg(test)
>   errors (`audit/pg_tests.rs`, `prebuilds/metrics.rs`). **CLI `--all` +
>   confirmation handoff: queued, unbuilt.** **Flagged for main-agent
>   review:** versions-page recovery incident — render-identical recovery
>   alone is NOT proof every uncommitted addition survived; diff the site
>   file against the lane's listed changes.
> - **Prebuild-reinit durable substrate — DONE** (`prebuild-agent-reinit-
>   substrate-lane.md`, P0-1 owner-confirmed): migration **0052 final**
>   (one `prebuild_claim_reinits` row per claim — workspace PK, claim
>   build id/number, NEW owner, reason, claimed_at/emitted_at,
>   terminal_status, named CHECKs, no FKs/triggers/secondary index,
>   derived supersede); `insert_reinit_intent_tx` inside `claim_one_pool`
>   after enqueue, before audit/outbox (rollback ⇒ no phantom, commit ⇒
>   exactly one). **Zero routes/emission/topic/agent code ⇒ zero contract
>   delta** from the substrate. Final hermetic results logged (migration
>   5/5, claim-reinit PG 4/4 incl. forced outbox rollback/retry +
>   derived-supersede inertness, db 89/89, prebuilds_pg 12/12, delegated
>   create 7/7, quota 9/9, checks clean).
> - **Access/WebSocket health lane — NEWLY ASSIGNED, FINAL REPORT
>   REQUIRED** (`reports/access-websocket-health-lane.md`, not filed as of
>   12:50): declared-but-missing WebSocket and access-URL health sections —
>   expected slice: a debug-RBAC-gated WebSocket echo route, active
>   access-URL WebSocket echo rounds using a **health-scoped credential**,
>   a bounded operator-configured `/healthz` probe, and **two health-
>   section DTO/projection changes**. At integration, inspect (never
>   report-trust): the actual debug/router mounts, health-scoped credential
>   handling, timeout/frame/body bounds, the **SSRF posture** (the server
>   dials operator-configured access URLs — that dial-out must be verified
>   bounded), and mute/severity behavior. Verified baseline today:
>   **`/healthz` is ALREADY MOUNTED** (`router.rs:81`, constant `OK`, no
>   auth, mirrored on the metrics listener) and deliberately **not in the
>   246-path snapshot** — whether the new probe changes its contract
>   posture is the lane's call at handoff, not an assumption here; rowed
>   neighbors `GET /health` + `/debug/health/settings` GET/PATCH already
>   exist with registered `HealthReport`/`HealthSection`/
>   `HealthSectionReport`/`HealthSeverity`/`HealthSettings`, so the
>   DTO/projection changes should render as **shared-schema content
>   diffs**; a WS-echo route rows like the existing GET-mounted
>   `…/parameters/evaluate-ws` precedent. New mounts here are the lane's
>   MANIFEST deliverable once final. **Mid-flight confirmed (13:05):** the
>   lib-compile errors show the lane actively building exactly its declared
>   scope (`debug_ws_echo`, `websocket_probe`/`access_url_probe`,
>   `AccessProbes`/`ProbePolicy`) — the hold stays while it stabilizes.
> - **Maintenance wave (three lanes, just dispatched) — VERIFY-DON'T-ASSUME
>   gates, none filed as of 13:20.** All three are *expected* wire-light but
>   none is presumed so; each gates the next delta:
>   1. **`reports/account-activity-retention-lane.md`** (account
>      activity / inactive-account dormancy + expired API-key retention):
>      expected to change existing `last_seen_at` projections (field
>      already exists on the user DTO — verified) and deployment-config
>      values rather than mount routes; integration decides between
>      *content diffs on registered DTOs* vs zero contract delta from the
>      actual diff.
>   2. **`reports/prebuild-prometheus-lane.md`** (prebuild Prometheus
>      telemetry): expected to extend the existing ops listener (the
>      metrics plane is **off the API snapshot today** — no `/metrics` row
>      exists, verified), i.e. zero new API routes; any boot/metrics
>      wiring that touches contract surface must be proven, not assumed.
>   3. **`reports/notification-firewall-retention-lane.md`** (notification/
>      firewall retention): expected duration settings + background
>      workers, not new routes (verified: no retention route mounts
>      today); where the duration settings surface (existing settings DTOs
>      vs new endpoints) is decided from the actual router/DTO diff.
>   Before the next delta issues, each lane must land its final report,
>   then this lane inspects the actual config/DTO/router diffs **and the
>   shared boot/metrics wiring** to rule wire-change vs no-wire-change per
>   lane.
> - **Authorization/catalog correction wave (four lanes, dispatched
>   ~13:30) — VERIFY-DON'T-ASSUME gates, none filed as of 13:35:**
>   1. **`reports/quota-owner-pat-authorization.md`** — expected
>      authorization-only on the already-rowed quota ops
>      (`/organizations/{organization}/quotas`, `/users/{user}/quota`,
>      `/users/{user}/workspace-quota` — all rowed and current, verified).
>      Authorization-only ⇒ **summary annotations or nothing**, never
>      invented shapes; verify the actual handler gate changes.
>   2. **`reports/audit-search-pat-ceiling.md`** — expected
>      authorization-only on the rowed `GET /audit/logs` (+ connection-log
>      keyset row) surfaces; check whether ceiling semantics warrant a
>      summary correction only.
>   3. **`reports/inventory-pat-ceilings.md`** — expected
>      authorization-only ceilings on provisioner/org/group inventory reads
>      (all currently rowed); no route/DTO change assumed.
>   4. **`reports/system-notification-catalog-lane.md`** — **baseline
>      CORRECTED 13:45 after direct re-inspection (an earlier gate note
>      wrongly said "no catalog route exists" — a grep-pattern miss;
>      standing lesson: distinguish *not-in-snapshot* from *not
>      mounted*)**. Verified truth: `GET /notifications/templates/system`
>      is **already mounted** (`notify/mod.rs:63-66`, merged via
>      `router.rs:231`), **already rowed** (`surface.rs:1469`), and
>      **already in the 246-path snapshot**. The lane's 12:52:57 edit
>      changes the response **CONTENT** only — `system_templates` now
>      retains `group_name == "Workspace Events"` from the shared
>      `templates()` store read — with the response DTO
>      (`Json<Vec<NotificationTemplate>>`) and its freeform row rendering
>      **unchanged**, so the expected wire delta is **zero schema diff +
>      one owed summary-accuracy touch** ("List lifecycle notification
>      templates" → say the Workspace Events filter). Integration verifies
>      against the final report + a fresh-vs-snapshot render, not this
>      interim read. **RECEIVED — mount contradiction resolved:** the
>      report confirms the mounted route and the `Workspace Events`
>      retain; the catalog answers **all eight kinds**
>      (autostop-reminder, template-deprecated, workspace-auto-upgraded,
>      workspace-build-failed, workspace-created, workspace-deleted,
>      workspace-dormant, workspace-dormant-automatic); test-notification
>      and custom-notification stay excluded but reachable via the
>      general catalog. **Gate OPEN** until the owner executes its
>      focused route/store regression (the earlier `mfa/handlers.rs`
>      blocker has since healed; notify-store preference test 1/1,
>      rustfmt/diff clean).
>   Each gates the delta: final report first, then inspect actual
>   router/DTO/error/count behavior; authorization-only lanes classify as
>   verified no-wire-change (zero rows), per standing discipline.
> - **Security wave 1 (two lanes) — VERIFY-DON'T-ASSUME gates, no reports
>   filed as of 19:50:**
>   1. **`reports/flat-token-fleet-authorization.md`** — expected
>      authorization-only. Baseline verified: dual addressing already
>      rowed (base62 `/tokens/{id}`(+`/expire`) vs owner-scoped
>      `/users/{user}/tokens[/{token}]`); inspect owner-UUID fleet
>      addressing vs base62 token ids and which resource the authorizer
>      sees ⇒ summary annotation or nothing.
>   2. **`reports/passkey-stepup-authorization.md`** — expected
>      authorization-only; passkey route family fully rowed (verified).
>      **Contract nuance verified:** the snapshot declares **no 428
>      anywhere** (MFA gate answers `201 + mfa_required`) — whether a 428
>      challenge is off-contract wire behavior gets verified from the
>      handler; no schema invented either way. Svelte step-up retry is
>      browser behavior.
> - **Security wave 2 (two lanes) — VERIFY-DON'T-ASSUME gates, none
>   filed:**
>   1. **`reports/token-key-rotation-security.md`** (token-HMAC storage,
>      live-ring propagation, atomic audit): expected INTERNAL-only —
>      `/auth/tokens/keys{,/rotate,/retire}` rowed and current (verified);
>      zero-wire is expectation NOT assumption: integration checks the
>      persisted-byte tests, ring adoption without service
>      reconstruction, and audit/outbox rollback code.
>   2. **`reports/provisioner-tag-workflows.md`** (custom provisioner-tag
>      import/dry-run): expected **optional request-field content** on
>      already-rowed ops (dry-run family incl. `matched-provisioners`,
>      `/provisioners` — verified rowed), no new route assumed. Verify
>      tag normalization/inheritance + exact DTO diffs; **any
>      `ObjStrict` inline body must gain the tag fields or the closed
>      contract refuses them** (same failure mode as the
>      `autostop_warn_ms` create-body miss).
> - **Client/SDK + query wave (three lanes) — VERIFY-DON'T-ASSUME gates,
>   none filed:**
>   1. **`reports/app-host-token-contract.md`** — expected client-only
>      correction against the already-rowed `POST /apps/host-token`
>      (verified); possible shared request-DTO registration → this
>      lane's registration ruling applies (same as `ScopeCatalog`).
>   2. **`reports/workspace-port-share-clients.md`** — first-party
>      clients/UI on EXISTING routes; integration reconciles the
>      **actual current camelCase response casing** into the affected
>      rows — accurate documentation, NO silent casing normalization.
>   3. **`reports/provisioner-job-filtering-authorization.md`** — job
>      filtering changes an EXISTING list operation's query parameters
>      (integration locates the exact row and reads the mounted handler);
>      owner-precheck expected authz-only; verify cursor semantics under
>      filtering.
> - **Audit-findings wave (five lanes / seven findings) — VERIFY-DON'T-
>   ASSUME gates, none filed:**
>   1. **`reports/oauth2-consent-secret-lifecycle.md`** — consent/grant
>      authz MAY be authz-only, but secret lifecycle can add routes +
>      `app_secret_id` behavior. Verified baseline: `…/clients*`,
>      `…/secret`, `/oauth2/grants*` rowed; handlers ALSO mount
>      `/authorize`, `/consent`, `/token` (`oauth2/handlers.rs:103-108`)
>      — their table representation (Excluded vs drift) gets reconciled
>      from the final report, not assumed.
>   2. **`reports/external-identity-authorization-contracts.md`** —
>      external-Git authz expected zero wire; external-agent identity DTO
>      **optionality** changes shared-schema CONTENT — exact diff decides
>      content-diff status.
>   3. **`reports/versioned-preset-enumeration.md`** — expected NESTED
>      route (baseline: only `/templates/{template_id}/presets` +
>      invalidate rowed — verified); row from the handler once mounted.
>   4. **`reports/template-version-source-comparison.md`** — client-only
>      or a new 204 previous route; `…/versions/{version_id}/source`
>      rowed (verified); nothing assumed.
>   5. **`reports/workspace-operations-rust-sdk.md`** — SDK over existing
>      routes; possible shared-DTO registration (this lane's ruling).
> - **Write-only wave (three lanes) — VERIFY-DON'T-ASSUME gates, none
>   filed:**
>   1. **`reports/loadtest-log-follower-contract.md`** — driver-only
>      expectation (loadtest tooling is not production wire); verify from
>      the actual diff that no production route/config was touched.
>   2. **`reports/usage-agent-log-retention.md`** — opt-in settings +
>      workers expected; NO routes/migrations assumed, but inspection
>      proves it — settings-surface placement and ANY migration claim are
>      checked against the next-free **0054** chain.
>   3. **`reports/app-status-ingestion-safety.md`** — tighter validation
>      on the existing app-status ingestion endpoint (accepted content +
>      error behavior), DTO shape expected unchanged (`/agent/app-status`
>      rowed — verified); integration decides from the handler whether
>      the row summary needs an annotation.
> - **Ops/SDK/UI wave (six WRITE-ONLY lanes) — VERIFY-DON'T-ASSUME gates,
>   none filed as of this entry:**
>   1. **`reports/provisioner-job-timeout-reaper.md`** — expected
>      workers/config, NOT routes; verify the actual router diff proves
>      zero new mounts (the already-rowed job/dry-run ops must stay
>      shape-unchanged). **UPDATE 20:44 — REPORT RECEIVED,
>      VALIDATION PENDING:** lane (verified in-tree under
>      `crates/libredev-provisionerd`, reaper/store/service) added
>      **`JobTimeouts { hung_after, pending_after, batch_limit }`** —
>      defaults **30 min / 10 min / 64**, `DISABLED`/zeroed arms disable
>      individually; online-but-stuck detection uses the **lease-renewal
>      progress clock** (`now - last_progress > hung_after`, definition
>      progress never terminalizes); daemonless-pending fires **only when
>      no eligible online daemon appears in the window**; row-locked
>      rechecks; HA election via `Leader(JobTimeouts::ELECTION_JOB)` with
>      replica exclusion; terminal error/log/projection wakes;
>      **FAIL-never-requeue**. PG + in-memory impls, 6 unit + 6
>      real-Postgres tests **written, NOT executed** — cargo
>      check/clippy/tests remain REQUIRED. Zero routes/migrations claimed;
>      chain unchanged **0054 connection-audit → 0055 appearance → next
>      free 0056**. **Two handoffs assigned to the deployment-policy
>      config-root owner:** `libredev-config/src/lib.rs` timeout keys +
>      `boot.rs` mapping to `DaemonService::with_job_timeouts` /
>      `JobTimeouts`, preserving built-in defaults when unconfigured.
>      **GATE 30 STAYS OPEN** until that mapping AND validation land —
>      and per the gate-37 UPDATE below the mapping is **NOT yet
>      confirmed** (verified read-only: no timeout keys in
>      `libredev-config/src/lib.rs`, no `with_job_timeouts` wiring in
>      `boot.rs` as of this entry). **UPDATE 20:50 — MAPPING
>      HANDOFF CODE-COMPLETE, VALIDATION PENDING (supersedes the
>      verified-absent note above as of this timestamp; original retained
>      as dated history):** `libredev-config/src/lib.rs` now has
>      `provisioner.hung_after` (flag `--provisioner-hung-after`, env
>      `LIBREDEV_PROVISIONER_HUNG_AFTER`, default 30 min, zero disables
>      the arm), `provisioner.pending_after` (`--provisioner-pending-
>      after`, `LIBREDEV_PROVISIONER_PENDING_AFTER`, default 10 min, zero
>      disables the arm) and `provisioner.batch_limit` (`--provisioner-
>      timeout-batch-limit`, `LIBREDEV_PROVISIONER_TIMEOUT_BATCH_LIMIT`,
>      default 64, zero disables the detector) — independent
>      flag/env/TOML bindings, whole-second parsing, negative-batch
>      refusal, zero validates as documented disable (verified in-tree at
>      `:795/801/805` + defaults `:817-819`). `boot.rs` has pure
>      `job_timeouts_from_config` (`:250`) passing values **verbatim**,
>      clamping oversized durations to `TimeDelta::MAX` (`:266`), and the
>      daemon-plane spawn passes the result (`:1040`);
>      `provisionerd_host/mod.rs` adds external-auth-and-job-timeouts
>      spawn variants with all existing entry points delegating
>      `JobTimeouts::default()` (`:265/:356`). Four config + four boot
>      tests **written, NOT executed**; no build/clippy/fmt ran. **The
>      mapping handoff is complete in SOURCE ONLY: GATE 30 STAYS OPEN**
>      for cargo test/clippy/fmt **and operator-docs / generated-usage-
>      text regeneration** (new flag text flows into generated usage
>      output — regeneration waits for the all-clear like every other
>      generated file).
>   2. **`reports/connection-audit-lifecycle.md`** — **requires an
>      independent schema migration**: nullable end-user identity vs owner
>      context + optional app/port destination on connection-audit rows.
>      **Migration discipline (verified chain 0051→0052→0053, next free
>      0054 as of the last check):** do NOT assume the lane's prefix —
>      re-audit `crates/libredev-db/migrations` at integration, record
>      the **assigned prefix + steward handoff** in this report BEFORE
>      any regeneration. Wire impact otherwise expected inside the
>      already-rowed connection-log surface (`surface.rs:3350`) — content
>      of audited events, not new routes — but the actual DTO diff
>      decides. **UPDATE 20:35: its
>      migration HAS LANDED as `0054_connection_audit_lifecycle.sql`**
>      (verified in-tree + by the appearance lane's independent
>      re-audit, which confirmed 0054 touches no appearance columns).
>      **UPDATE 20:45 — REPORT RECEIVED, VALIDATION PENDING:**
>      canonical `port_forwarding` ids (**one UUIDv7 per forward reused
>      for connect/disconnect, Drop close**); **exactly one PTY
>      disconnect per session** with reason/code/byte counts across
>      exit/drain/reaper, redial-safe hooks; migration
>      `0054_connection_audit_lifecycle.sql` (in-tree header re-read this
>      turn: `connection_log_attributions`, NULL = unknown end user,
>      agent-reported `destination`, Down drops the table) with
>      **nullable `user_id`**, trusted server-side **grant-correlated
>      attribution instead of `context.owner_id`**, optional
>      `destination`; unknown rows auditor/site-only; **redacted,
>      256-byte-capped destination projection**. Contract tests for ID
>      reuse, exactly-once close, unknown-user NULL, grant
>      backfill/self-heal, destination redaction, cross-tenant
>      visibility, migration Down/reapply **written, NOT executed**.
>      Chain re-confirmed **0054 connection-audit → 0055 appearance →
>      next free 0056**. Wire posture unchanged: content diffs inside
>      the already-rowed connection-log surface (nullable `user_id` +
>      `destination` on the views) — no new routes. **Gate 31 STAYS OPEN
>      for validation + two newly assigned COMPAT LANES (handoffs
>      incomplete until their reports arrive):** (a) mirror
>      `user_id: Option<Uuid>`/destination DTOs in
>      `libredev-types/src/connectionlog.rs` +
>      `libredev-client/src/connectionlog.rs` — **verified not started**
>      (`connectionlog.rs:86` still non-optional `pub user_id: Id`);
>      (b) NULL-user grouping/display tolerance in
>      `libredev-types/src/insights.rs`, `libredev-client/src/insights.rs`,
>      and the monitoring/template-insights Svelte files — **verified not
>      started** (no `Option<Uuid>` in either file). Do NOT mark these
>      handoffs complete until their reports arrive; the linked DTO diff
>      then lands as the single nullable-user + destination content
>      change. **UPDATE 20:49 — COMPAT HANDOFF (a) RECEIVED,
>      VALIDATION PENDING + SCOPE-REVIEW FLAG:**
>      `libredev-types/src/connectionlog.rs` now mirrors **`user_id:
>      Option<Uuid>`** (verified `:95` `pub user_id: Option<uuid::Uuid>`;
>      explicit JSON `null` = unknown end user, legacy rows default) plus
>      optional `destination` (`:108`); `libredev-client/src/
>      connectionlog.rs` preserves query/cursor/page/`total`/`count_cap`
>      behavior and corrects first-page vs cursor-page wiremock requests.
>      Tests **written, NOT executed**: null round-trip, legacy-row,
>      destination, auditor-only unknown, owner/cross-tenant invisibility,
>      redaction/256-byte cap, exact cursor/page. **SCOPE-REVIEW FLAG:**
>      the lane additionally edited `site/src/lib/api/connection-log.ts` +
>      `connection-log.test.ts` (mirroring `user_id: string | null`,
>      `destination?: string | null` — verified in-tree) **outside its
>      Rust-only assignment**; the insights NULL-user owner has been asked
>      to review those site edits so the workspace carries **one
>      consistent unknown-user story** before gate 31 can clear. Compat
>      handoff (b) (insights NULL-user tolerance) **verified still NOT
>      started** (no `Option<Uuid>` in `insights.rs`). **Gate 31 and both
>      compatibility lanes STAY OPEN** pending that review, handoff (b),
>      and all validation; chain unchanged **0054 connection-audit → 0055
>      appearance → next free 0056**. **UPDATE 20:52 — COMPAT
>      HANDOFF (b) INSIGHTS NULL-USER RECEIVED, VALIDATION PENDING;
>      SCOPE-REVIEW FLAG RESOLVED:** `libredev-types/src/insights.rs` +
>      `libredev-client/src/insights.rs` now decode `user_id: null` **or
>      absent keys** as unknown with **no owner fallback** (verified
>      in-tree: `Option<Id>` at `:89`, `is_unknown()` at `:107`),
>      preserve named-row wire identity + explicit-null round-trips, and
>      leave request query shapes unchanged. Site (`insights.ts`,
>      `insights-dashboard.ts` — `UNKNOWN_INSIGHTS_USER_LABEL` verified
>      at `:156` with the auditor-only disclosure note at `:170` —
>      `insights-report-panel.svelte`, monitoring, template-insights)
>      share an explicit unknown-user label/note/visibility note,
>      collision-free keys, per-user-only unknown buckets, and
>      auditor-only disclosure. **The connection-log site-mirror review
>      ACCEPTED `user_id: string | null` + `destination?: string | null`
>      without reverts**, preserving cursor/`total`/`count_cap` — the
>      scope-review flag is closed. Tests **written, NOT executed**.
>      **Gate 31 + both compat lanes STAY OPEN for two newly assigned
>      remaining fixes:** (a) `monitoring/connection-log/+page.svelte`
>      must distinguish `user_id === null` → “Unknown user” from actual
>      deleted users — **verified not started** (no null distinction in
>      the page); (b) `backfill/insights/reports.rs` must replace its
>      inner `users` join with NULL-tolerant grouping so the server
>      actually emits unknown rows — **verified not started** (`JOIN
>      users u` still at `:749`/`:826`). **DTO/UI layer ready; server
>      aggregation + label fixes NOT yet confirmed.**
>      **UPDATE 20:53 — LABEL SUB-GATE (a) RECEIVED,
>      VALIDATION PENDING:** `site/src/routes/(app)/monitoring/
>      connection-log/+page.svelte` now renders the shared
>      `UNKNOWN_INSIGHTS_USER_LABEL` (“Unknown user”) +
>      `UNKNOWN_INSIGHTS_USER_NOTE` when `user_id === null` (verified
>      `:251-252`); non-null ids with missing usernames retain “Deleted
>      user” (verified `:259`); named users keep profile links; optional
>      destinations render only when present, redacted via
>      `redactCredentials`; paging/RBAC/filters/native controls
>      unchanged. Route/API/lib tests — unknown vs named/deleted, legacy
>      rows without attribution or destination, auditor/member
>      visibility, destination redaction, cursor/page envelopes,
>      totals/count caps, label/current-page stability — **written, NOT
>      executed**; no build, type-check, formatter, linter, or test
>      command ran. Lane reports `connection-audit-lifecycle.md` +
>      `insights-dashboard-ui-lane.md` updated (both exist). **Split
>      status: label sub-gate = RECEIVED/VALIDATION PENDING; AGGREGATION
>      SUB-GATE (b) STAYS OPEN — still verified not started** (`JOIN
>      users u` still at `backfill/insights/reports.rs:749/:826`); it
>      clears only when NULL-tolerant grouping replaces the inner join
>      AND proves unknown rows are emitted with **no owner fallback,
>      named-row wire identity, count consistency, and auditor/site-only
>      visibility**. DTO/UI layer ready — **no consolidated delta until
>      BOTH fixes and validation land.**
>      **UPDATE 20:59 — AGGREGATION SUB-GATE (b) RECEIVED,
>   VALIDATION PENDING (`insights-null-aggregation.md`) ⇒ BOTH gate-31
>   fixes are now **CODE-COMPLETE**; the overall gate stays **OPEN for
>   validation and the consolidated delta**. `backfill/insights/
>   reports.rs` models `UserActivity`/`UserLatency` attribution as
>   `user_id: Option<Uuid>` + optional `username`/`avatar_url` in the
>   **same field order** (named rows serialize byte-identically; unknown
>   rows emit explicit JSON nulls, **no owner fallback**);
>   `user_activity`/`user_latency` use **`LEFT JOIN users`** (verified
>   `:836/:927`) with NULL-tolerant grouping + `ORDER BY user_id NULLS
>   LAST` (named order preserved, one unknown bucket last). New
>   `unknown_users_visible(authz, organization)` (verified `:379`) emits
>   that bucket **only for `audit_log/read` holders** — site-wide grants
>   anywhere, org-scoped grants only for `organization_id`-pinned
>   reports; everyone else gets `WHERE u.id IS NOT NULL`, reproducing
>   the old inner join **exactly** for members, including unknown groups
>   and orphaned ids. DAU/template `active_users` keeps `COUNT DISTINCT
>   user_id` (NULL skipped); `usage_total_seconds`/`apps_usage` keep
>   attribution-free totals; `workspace_app_stats` named-user filter and
>   `agent_stats` owner semantics unchanged; all window/filter parsers
>   untouched. New `tests/backfill_api.rs` **BF-09/BF-10/BF-11** +
>   `seed_workspace_row`/`seed_closed_connection` helpers (verified) —
>   unknown-vs-named exact JSON, null-bucket totals across days,
>   row-vs-count consistency, DAU skipping unknowns, named-only latency,
>   auditor/member/site/org-pinned visibility, cross-tenant exclusion,
>   foreign-org 403, owner pooled unknowns, legacy owner-attributed rows
>   staying named, unattributed rows never falling back to owner,
>   filter/window stability, empty reports — **written, NOT executed**.
>   Filed + vocabulary-checked: `insights-null-aggregation.md` + addenda
>   in `connection-audit-lifecycle.md`, `operational-sdk-families-
>   lane.md`, `insights-dashboard-ui-lane.md` (all four exist; label
>   sub-gate was already received). **No consolidated delta until
>   validation and EVERY other gate clear.**
>   3. **`reports/domain-sdk-modules-account-recovery.md`** — SDK domain
>      modules over EXISTING mounted routes; possible shared-DTO
>      registrations → this lane's registration ruling applies (same as
>      `ScopeCatalog`); verify it mounted nothing itself. **UPDATE 20:44
>      — REPORT RECEIVED, TESTS NOT EXECUTED:** lane delivers 3B
>      recovery DTOs (`RecoveryOtpRequest`, `RecoveryOtpRedeem` redacting
>      `otp`+`password`, `PasswordValidationRequest`/`Result`), the
>      additive **`AppearanceSettings`** extension (`theme_mode`,
>      `theme_light`, `theme_dark`, optional `terminal_font_size` with
>      `TERMINAL_FONT_SIZE_MIN`/`_MAX`/`_DEFAULT` +
>      `terminal_font_size_in_range()`, **all new fields serde-defaulted
>      so pre-extension responses decode**; `effective_terminal_font_size()`
>      ⇒ 13px; `AppearanceUpdate` sparse builder per slot), **cookie-jar-
>      only same-origin GitHub/OIDC conversion methods** (shared
>      `begin_conversion` handshake; bearer-only/cookieless refused with
>      `Error::Unsupported` before I/O; owner-recovery requires an active
>      signed-in session — bearer PAT ⇒ 403), and the apps/firewall/
>      Web-Push/token-key-rotation modules with **exactly one contiguous
>      registration edit per crate** (types `lib.rs`: 3 `pub mod` lines;
>      client `lib.rs`: 4). Contract + wiremock tests **written but
>      deliberately never run** (write-only restriction). Report claims
>      **zero new routes** (existing rowed ops) and **no migration** —
>      chain stays 0054 connection-audit → 0055 appearance → next free
>      0056. **Gate stays open:** tests unexecuted; the palette-
>      vocabulary reconciliation below; and the router diff must confirm
>      zero new mounts at integration.
>   4. **`reports/endpoint-sdk-completions.md`** — same posture: fill
>      client gaps on rowed ops; any DTO registration is this lane's
>      call; zero new routes expected, verified not assumed.
>   5. **`reports/deployment-quiet-hours-ui.md`** — UI-only expectation;
>      integration verifies zero new mounts/DTOs via the unclassified-
>      mount panic + machine drift, then classifies verified
>      no-wire-change (unless settings persistence rides an existing
>      PUT — check the DTO diff).
>   6. **`reports/settings-navigation-discoverability.md`** — UI-only
>      expectation; same verify-then-classify discipline.
> - **Appearance/accessibility (one lane, linked to the account-recovery
>   SDK lane) — VERIFY-DON'T-ASSUME gates, none filed:**
>   1. **`reports/appearance-accessibility-lane.md`** — server/Svelte
>      theme-sync slots, six independent accessible palettes, persistent
>      terminal font size. Verified baseline: `GET`/`PUT
>      /users/me/appearance` are **already rowed** (`surface.rs:750/762`)
>      ⇒ **no new HTTP route expected**; but `theme_mode`/`theme_light`/
>      `theme_dark`/`terminal_font_size` make this a **MIGRATION-BEARING
>      lane** (verified: none of the four fields merged into
>      `libredev-types` or the table yet). **Migration discipline:**
>      re-audited at gate time — chain remains 0051→0052→0053 with
>      **0054 still UNASSIGNED in-tree, but NOT assumed available**: the
>      active connection-audit lane (gate above) is expected to claim
>      ~0054. At integration, re-audit `crates/libredev-db/migrations`,
>      then record the lane's **actual assigned prefix + steward
>      handoff** in this report **before any regeneration**. Wire impact
>      otherwise expected as sparse-update PUT body + GET response
>      **content** on the existing rows — exact DTO/backfill/sparse-
>      update diffs decide (and any inline-body field-miss rule applies).
>      **UPDATE 20:35 — REPORT RECEIVED, VALIDATION PENDING:** additive
>      `theme_mode` (`single`/`sync`), `theme_light`/`theme_dark` with
>      **six pinned palette ids**, tri-state `terminal_font_size`
>      (omitted=preserve, integer=set, explicit-null=clear), sync-slot
>      validation (post-merge, `validations[0].field` naming the slot),
>      sparse COALESCE semantics. Site: labelled mode/slot/size controls,
>      six independent palette token blocks, `matchMedia` re-resolution,
>      xterm construction + `syncAppearance` sizing. **Migration:
>      re-audited mid-lane, found 0054 ALREADY CLAIMED by connection
>      audit, skipped it, and landed `0055_appearance_accessibility.sql`**
>      (backfill `system`→sync, `light`/`dark`→single, slot defaults,
>      size NULL; no existing migration edited; chain contiguous
>      `0001`–`0055` — all re-verified read-only by this lane). Steward
>      handoff recorded verbatim from the report (0054→connection-audit,
>      0055→appearance file+tests+report together, next free **0056**
>      re-audited at claim time). **GATE 36 STAYS OPEN — validation
>      entirely unrun** (write-only restriction; NO build/migration/test
>      occurred): still required = db migration suites, appearance PG/
>      HTTP tests, site vitest, svelte-check/prettier, Playwright
>      appearance spec. Wire posture otherwise as predicted: existing
>      appearance GET/PUT rows gain response/sparse-body CONTENT — no new
>      route; DTO/field diffs still decide inline-body updates.
>      **Gate 32's addendum stays linked:** the account-SDK appearance
>      DTO/client diff and this server diff land as ONE consistent
>      contract.
>   2. **`reports/domain-sdk-modules-account-recovery.md` ADDENDUM** —
>      the matching **Rust account DTO/client fields** ride gate 32's
>      lane: same DTO-registration ruling, and the addendum's DTO fields
>      must be reconciled with the appearance lane's shared-DTO changes
>      (single consistent `User`/appearance DTO diff in the delta, not
>      two competing ones). **UPDATE 20:44 — account report
>      RECEIVED; linkage now bidirectional and the **proposed-vocabulary
>      clause is live**: the SDK report predates the appearance lane
>      filing and explicitly pins its identifiers as *this SDK's
>      proposal* pending that lane. The appearance server report is now
>      **FINAL** with six pinned palette ids (`light`, `dark`,
>      `solarized-light`, `solarized-dark`, `high-contrast-light`,
>      `high-contrast-dark`) and `TERMINAL_FONT_SIZE_MIN=8`/`_MAX=32`/
>      `_DEFAULT=13`. Read-only comparison shows the two reports' id
>      lists/bounds/defaults **verbatim identical today**, but the
>      **account owner's explicit reconciliation against those exact
>      ids/defaults is REQUIRED before the linked DTO diff can be
>      cleared** — plus one real semantic gap to resolve: the server
>      contract is **tri-state** (`terminal_font_size` omitted=preserve,
>      integer=set, explicit null=clear) while the SDK's
>      `AppearanceUpdate` has **no null variant** (omit can only mean
>      preserve — clearing is inexpressible over the SDK). The owner
>      must either express the null state or the contract delta records
>      the SDK-side limitation; NO silent normalization either way.
> - **Deployment-policy pair (two LINKED lanes) — VERIFY-DON'T-ASSUME
>   gates, none filed:**
>   1. **`reports/deployment-policy-config-root.md`**
>      (`disable_password_auth`, `disable_user_secret_file_path` config +
>      boot selection): expected **config/boot-only, zero wire** — no new
>      route, DTO shape, migration, or regeneration (verified baseline:
>      `AuthMethods.password` is a registered `bool` rendered via
>      `Res::Ref("AuthMethods")` at `surface.rs:536` — a disable flips
>      the VALUE/content, never the schema; `/deployment/user-secrets/
>      capabilities` is already rowed at `surface.rs:910`). Integration
>      reviews boot-policy selection, **stored-path preservation across
>      disable, and re-enable semantics** from the actual config/boot
>      diff before classifying verified no-wire-change. **UPDATE 20:44
>      — REPORT RECEIVED, VALIDATION PENDING:** `disable_password_auth`
>      and `disable_user_secret_file_path` are **independent
>      default-false `ServerConfig` booleans** (verified in-tree at
>      `libredev-config/src/lib.rs:572/580`) with flag/env/TOML bindings
>      and strict per-layer validation; boot's **pure
>      `decide_file_path_policy`** (verified `boot.rs:228`, wired at the
>      **single production `SecretsService` construction site**,
>      `boot.rs:488`) maps false→Allowed, true→Blocked; the password flag
>      rides existing `ServerConfig` in AppState. Wire posture matches
>      the prediction: **config/boot-only, zero routes/DTOs/migrations**.
>      Nine config tests + four boot tests **written, NOT executed** (no
>      cargo test/clippy/fmt ran). **Reaper handoff NOT confirmed:** this
>      result ships **no timeout keys** — the owner has been asked to
>      **verify or complete** `hung_after`/`pending_after`/`batch_limit`
>      (30 min / 10 min / 64) and the `boot.rs` →
>      `DaemonService::with_job_timeouts` / `JobTimeouts` mapping
>      (defaults preserved when unconfigured); the handoff is **not to be
>      marked complete until explicit confirmation arrives**. **Gates
>      37–38 STAY LINKED AND OPEN** pending the enforcement report and
>      all validation; zero-wire classification only after both reports
>      + the config/boot diff check pass.
>   2. **`reports/deployment-policy-enforcement.md`** (login/OTP/
>      provisioning gates, secret-policy consumers, UI): expected
>      enforcement/behavior atop the same two switches — login/OTP/
>      provisioning refusals are handler behavior on already-rowed ops
>      (summary annotations only if the honest behavior warrants it —
>      never new shapes); secret consumers ride the rowed capabilities
>      endpoint CONTENT. **Same migration rule: none expected, none
>      assumed** — re-audit `crates/libredev-db/migrations` (chain
>      0051→0052→0053; 0054 may now belong to connection-audit or
>      appearance lanes — never assume) and record any actual claim +
>      steward handoff before regeneration.
>   Both reports must land together (config-root without enforcement is
>   inert; enforcement without config-root has no switch): inspect actual
>   config/boot/handler/consumer diffs, then decide wire impact for the
>   pair as one decision.
>   **UPDATE 20:48 — GATE 38 REPORT RECEIVED, VALIDATION
>   PENDING ⇒ pair is now BOTH REPORTS RECEIVED / VALIDATION PENDING.**
>   Enforcement as implemented: password login + OTP request/change
>   gated **before side effects** with an honest 403; auth-methods report
>   `methods.password = !disable_password_auth` (**verified in-tree at
>   `authn/handlers.rs:201`, gate at `:268`** — value flip on the
>   registered `AuthMethods`, NO schema change); human creation carrying
>   a non-empty password refused **after RBAC** with
>   `validations[0].field = "password"`; preserved: password-free human
>   creation, service accounts, RBAC-gated break-glass reset, first-run
>   bootstrap, authenticated self `change_password`. Existing
>   `FilePathPolicy::Blocked` create/update/batch guards, stored-path
>   preservation, environment continuation, delivery drop, capabilities,
>   manifest projection, and SDK `vault_capabilities()` **verified
>   without rewrites**. UI: honest reset/change disabled states,
>   break-glass warnings, disabled initial-password controls (browser
>   behavior, no wire). Authn, users API, secrets, user-secrets API,
>   config enforcement, and site tests **written, NOT executed**. The
>   config-enforcement test's cross-lane dependency is satisfied **in
>   source** by the config-root fields already verified in-tree — but no
>   compile or test run has occurred. **Gates 37–38 STAY LINKED AND
>   OPEN** for the actual config/boot/handler/consumer diffs + all
>   validation; wire posture per prediction (content/behavior on
>   already-rowed ops; summary annotations only where the honest 403/
>   validations behavior warrants). **Gate 30's reaper timeout-key/boot
>   mapping stays SEPARATELY OPEN and UNCONFIRMED — do NOT infer it from
>   this pair.** **UPDATE 20:50: the gate-30 mapping HAS since
>   been completed by the config-root owner (see gate 30 UPDATE —
>   CODE-COMPLETE in source, validation pending); gates 37–38 remain
>   linked and VALIDATION PENDING either way.**
> - **Read-endpoint wave (three lanes) — VERIFY-DON'T-ASSUME gates, none
>   filed as of 20:45 (OPERATION-ADDITIVE candidates — these can
>   move the pending consolidated delta; final counts get decided ONLY by
>   the machine drift probe at integration, never by these estimates):**
>   1. **`reports/autostart-parameter-preflight.md`** — new
>      workspace-read **resolve-autostart** endpoint + mismatch DTO.
>      Verified baseline: existing workspace schedule GET/PUT rows
>      (`surface.rs:1695/1704`) and user-default schedule row
>      (`:1741`) cover autostart READ/WRITE but NO resolve/preflight op
>      exists; the `…/parameters/evaluate-ws` family is the precedent for
>      preflight-style GETs. Expected **+1 path / +1 operation** once
>      mounted; the mismatch DTO may be shared-registered (this lane's
>      registration ruling applies) or inline — exact router/DTO/error
>      diffs decide. RBAC expected workspace READ — verify the mounted
>      guard, never assume. **UPDATE 20:56 — GATE 39 REPORT
>   RECEIVED, VALIDATION PENDING:** lane added **`GET
>   /workspaces/{workspaceId}/autostart-preflight`** in new
>   `workspaces/autostart_preflight.rs` with one route registration
>   (verified `workspaces/mod.rs:1759`), resolving the next autostart
>   through the **exact scheduler path** (`ready_upgrade_target` +
>   `choose_version_source(Start, None, pinned, …)`) and applying the
>   exact parameter-carriage rule from `enqueue.rs` (carried durable
>   values count **only when target == pin; an upgrade carries
>   nothing**). Returns the evaluation verdict with **no mutation and no
>   values on the wire**; policies other than `always` answer
>   `applicable: false` with empty fields and no invented modes;
>   unresolvable versions surface the server's own message as
>   `blocked_reason`. Access = workspace read (`read` scope + RBAC + PAT
>   ceiling; **404, not 403**, for invisible rows) — mounted guard
>   recorded. `templates/parameters.rs` adds read-only
>   `preflight_build_parameters_pool` reusing the same evaluator chain
>   (enqueue untouched); `builds/mod.rs` only widens `parameters` to
>   `pub(crate)` for shared `open_value`. **Shared
>   `AutostartPreflight`/`AutostartPreflightDiagnostic` DTOs** (verified
>   in `libredev-types/src/workspaces.rs`) + serde tests ⇒ shared
>   registration per the standing ruling; `libredev-client/src/
>   autostart.rs` (`Client::autostart_preflight` + wiremock) and site
>   `getAutostartPreflight`/`autostartPreflightQueryOptions` (verified
>   `api/queries/workspaces.ts:21/:234`) keyed under `byId`, invalidated
>   by all workspace writes, no polling; workspace-page `role="alert"`
>   banner for `always` workspaces only, naming missing parameters and
>   routing to existing `updateAndStart()` gates or the honest blocked
>   reason. Server unit, `autostart_preflight_pg.rs` (match; newly-
>   required prediction + guided manual update; unready-import pin
>   defer; absent-build/block cases; policy/lock gating; peer-PAT-ceiling
>   authorization), client wiremock, and site wire-shape/page-wiring
>   tests **written, NOT executed**. **Exact surface expectation: +1
>   path / +1 operation**; the exact `xtask/src/surface.rs` Op row +
>   `openapi --write` regeneration are **left to the surface owner** —
>   until then inventory shows **exactly one expected drift** for this
>   route. **Zero migrations**; chain clause stands (0054 → 0055 → next
>   free 0056).
>   2. **`reports/template-acl-principal-discovery.md`** — **template-
>      update-gated** eligible-principal enumeration with bounded search/
>      pagination + restricted projection. Verified baseline: **no
>      principal/ACL-flavored route exists in the table at all** (clean
>      grep) ⇒ genuinely NEW nested op, expected **+1 path / +1
>      operation** under `/templates/{template_id}/…`. Verify the update
>      gate (Action::Update-equivalent) is the mounted authorization,
>      that the projection is actually restricted (no over-broad
>      principal leak), and the search/pagination parameter names/limits
>      from the handler; DTO registration per the standing ruling.
>      **UPDATE 20:55 — GATE 40 REPORT RECEIVED, VALIDATION
>   PENDING:** lane added **`GET /templates/{template_id}/permissions/
>   principals`** through the existing `sharing::routes()` merge
>   (`templates/sharing.rs`, verified) with **no router edits**; gated by
>   `require_scope("template:manage")` + engine **`Action::Update`** via
>   the existing resolver and a pure `existence_gate` preserving the
>   403-vs-404 disclosure rule; organization **always from the template
>   row**. Bounded params (exact): `kind`, `q` (max 64, escaped, **never
>   email**), `limit` (1–50, default 20), `after` (UUID keyset), spec-17
>   validation envelopes. Restricted projection verified in-tree:
>   `backfill/users.rs:831/:844` `ELIGIBLE_MEMBERS_SQL`/
>   `ELIGIBLE_GROUPS_SQL` — id/handle/display-name only; active+
>   non-system+in-org users, live+in-org groups — with DB-free
>   isolation/leak-check tests. New **`libredev-types::
>   template_principals` + `libredev-client::template_principals`**
>   modules (files verified): four-key projection,
>   `list_template_eligible_principals`/`search_template_eligible_users`,
>   exact wireparam/default-query/403/404 tests ⇒ **shared registration
>   is happening** — standing registration ruling decides schema count.
>   Site: `api/sharing.ts` + `api/queries/sharing.ts` scoped endpoint,
>   keys/options with `retry: 0` + enabled gating; `sharing-panel.svelte`
>   uses it **template lane only** (loading/error/empty/row states,
>   caller-row skip, already-granted flag, `can_manage` gating, org group
>   list disabled); workspace lane keeps its old path; TDZ ordering bug
>   fixed. **Mutations, Share gate, and escalation guard untouched.**
>   Tests **written, NOT executed** — cargo test, vitest, svelte-check,
>   and OpenAPI regeneration all still REQUIRED. **Exact surface
>   expectation: +1 path / +1 operation**; **zero migrations claimed** —
>   chain re-audit clause stands (0054 → 0055 → next free 0056).
>   3. **`reports/organization-member-read.md`** — **GET on the existing
>      organization-member path**. Verified baseline: the single-member
>      row EXISTS (`surface.rs:1071`, non-GET methods) ⇒ expected **+0
>      paths / +1 operation**. **DTO fact: `OrganizationMemberResponse`
>      today lives server-local (`users/model.rs:266`), NOT registered in
>      `libredev-types`** — if the lane registers it shared, the standing
>      registration ruling applies (+1 registered schema); if rows stay
>      inline, the delta is content-only. Verify the concrete RBAC/PAT
>      ceilings the handler enforces and which member the PAT caller must
>      be, and record cross-org 404 behavior; row must reflect actual
>      errors, not assumed ones. **UPDATE 20:50 — GATE 41
>   REPORT RECEIVED, VALIDATION PENDING:** lane added **`GET
>   /organizations/{organization}/members/{user}`** in `users/mod.rs`
>   (verified in-tree: `:113-114` now `get(orgs_handlers::get_member)
>   .delete(remove_member)`), direct single-row membership querying +
>   shared projection in `users/orgs_handlers.rs`/`users/store.rs`,
>   organization read **plus concrete `organization_member` read**
>   through `Authorizer` with PAT scope/resource ceilings, and
>   **existence-hiding 404** for unknown, foreign, non-member, and
>   unauthorized reads — no collection fallback. Client
>   `Client::organization_member` (verified `endpoints.rs:674`), CLI
>   `organizations members show ORGANIZATION USER` and `organizations
>   members update-roles ORGANIZATION USER [--role ROLE ...]` with
>   read-after-write stored projection, and an accessible organization
>   Members page View dialog (loading/error/not-found/empty states).
>   Server `orgs_groups`, client `route_contracts`, CLI `administration`,
>   and site API/query/UI contract tests **written, NOT executed** — no
>   build, compile, test, lint, formatter, or live-system command ran.
>   **Exact surface expectation: +0 paths / +1 operation** (the
>   `members/{user}` row was DELETE-only — verified pre- and post-lane).
>   **`OrganizationMemberResponse` registration decision stays OPEN:**
>   still server-local (`users/model.rs:266`, re-checked) — shared
>   registration adds **+1 schema**; inline keeps the delta
>   content-only. Row lands with the full clearance batch; gates 39–40
>   (autostart-preflight, template-ACL-principal) still have NO reports.
>   All three: **zero migrations expected, none assumed** — chain stays
>   **0054 connection-audit → 0055 appearance → next free 0056**; any
>   actual claim gets re-audited + steward handoff recorded BEFORE
>   regeneration.
> - **Fleet-ops wave (two lanes) — VERIFY-DON'T-ASSUME gates, none filed
>   as of 20:54 (OPERATION-ADDITIVE — final path/operation counts
>   come ONLY from the actual mounted handlers + the machine drift probe,
>   never from these entries):**
>   1. **`reports/fleet-build-update-stream.md`** — deployment-wide,
>      workspace-READ fleet build-update route consuming
>      `Topic::workspace_updates_all`. Verified baseline: the topic
>      exists in `realtime/topic.rs`/`wake.rs` but **no fleet-wide
>      stream route is in the table** (clean grep). Inspect the mounted
>      handler for the WS-over-GET/streaming shape (the
>      `…/parameters/evaluate-ws` rowing precedent applies), the actual
>      workspace-READ authorization scope (deployment-wide ≠
>      per-workspace — verify what the authorizer sees), and any event
>      DTO registration (standing ruling). Buffer/backpressure behavior
>      is not wire unless the contract exposes it. **UPDATE 21:14
>   — GATE 42 REPORT RECEIVED, VALIDATION PENDING; OPERATION-ADDITIVE
>   CONFIRMED — **actual expectation +2 paths / +2 operations** (this
>   supersedes the unmounted-route estimate above; original retained as
>   dated history):** `realtime/mod.rs` declares `pub mod
>   fleet_updates;` (verified `:38`) and mounts **both
>   `/admin/fleet-build-updates`** (SSE, verified `:321-322`) **and
>   `/admin/fleet-build-updates-ws`** (verified `:325`) ⇒ both join the
>   **owed-row debt** with inventory registration at clearance.
>   `libredev-client/src/fleet_updates.rs` (exists):
>   `Client::watch_fleet_build_updates`, typed `FleetBuildUpdate`/
>   `FleetItem` decoding the DB-refetched `BuildView`, `Unknown`-fallback
>   tolerance, cursor-resume contract docs, 5 wire tests, lib.rs
>   registration. `libredev-loadtest/src/fleet.rs` (exists):
>   `FleetConsumer`/`consume` with replace-by-build-id accounting +
>   violation recording + resync/refusal tests; `driver.rs`
>   `StreamKind::FleetBuildUpdates` (verified `:96`) with path/fake-
>   frame/resume. Site `api/queries/fleet.ts` (exists): permission gate,
>   strict frame parser, replace-by-build-id side table,
>   `followFleetBuildUpdates` via `openEventStream` + workspace-cache
>   invalidation; `monitoring/fleet-builds/+page.svelte` (exists):
>   permission-aware denied/loading/empty/live/degraded states +
>   teardown, both test files, monitoring-index card.
>   `tests/fleet_build_updates_pg.rs` (exists) **written, NOT executed**:
>   member-403 vs org-admin-403-with-real-org-read contrast, cross-org
>   refetched projections for a site reader + phantom-wake probe,
>   backup-poll recovery, revoke→`fleet-changed` + refused re-open,
>   drain→`connection-drain`, keyset resume with deterministic touch
>   anchoring + unknown-cursor fallback, deterministic 300-wake
>   relay-overflow storm→`stream-overflow`. Compile-honesty review
>   recorded (handler/Event/Dropped/queue-overflow semantics incl. the
>   internal 1024-deep queue determinism, `SseStream`/`ws::` gate API,
>   role-grant seeding with the `Uuid::nil()` site sentinel, sqlx-0.9
>   tuple `query_as`, `Amr::PWD`, `ApiError` conversions) and **one real
>   bug fixed pre-record**: `touch_head` mapped through
>   `libredev_common::Error::from_source` (no `From<sqlx::Error> for
>   ApiError` exists) + nested `job.status` JSON assertion fix. Report
>   carries design/guard rationale/frame-cursor-resync contracts/
>   bounded-subscription table/test inventory/validation steps + the
>   **explicit OpenAPI handoff for the two code-mounted-but-spec-
>   unmounted routes**. Nothing compiled or run; nothing committed;
>   unrelated working-tree changes untouched. **GATE 42 OPEN for
>   validation**; zero migrations, chain 0054 → 0055 → next free 0056.
>   2. **`reports/runtime-profile-collection.md`** — authenticated
>      deployment-debug profile route/adapter (allowlist, duration
>      limits, single-flight, cancellation, bounded raw archives).
>      Verified baseline: **no profile/debug-profile route in the table**
>      (`/debug/health/settings` and `/users/{user}/profile` are the
>      only neighbors). Inspect actual RBAC (deployment-debug scope),
>      request/response DTOs (registration per standing ruling),
>      cancellation + archive bounds **as contract-surface only** — raw
>      archive bytes are never schema content. Single-flight 409/cancel
>      error codes must be handler-verified before rowing.
>      **UPDATE 21:04 — GATE 43 REPORT RECEIVED, VALIDATION
>   PENDING; OPERATION-ADDITIVE CONFIRMED — **exact expectation +2
>   paths / +2 operations**:** `GET /debug/profile` (catalog, deployment
>   Read) + `GET /debug/profile/{profile}?duration_ms=` (collect,
>   deployment Update) mounted in new `debug/{mod.rs,profile.rs}`
>   (verified), same `Authorizer` funnel as health-mute settings;
>   anonymous 401 **before** profiler state, member 403. New
>   `libredev-types/src/profiling.rs` (verified): `ProfileKind`
>   allowlist `cpu|wall|heap|alloc` (`:44-47`), 10 s default / 60 s max,
>   32 MiB archive ceiling, 6 unit tests ⇒ shared module with
>   registration edit in types `lib.rs` ⇒ **standing registration ruling
>   decides schema count**. `ProfileSource` defaults to
>   `DisabledProfileSource` (honest 503 + `profiler_enabled: false`, no
>   unauthenticated profiler; ops listeners untouched). RAII `SlotGuard`
>   = single-flight 409 + slot release on completion/failure/watchdog/
>   dropped-future cancellation; over-ceiling archives refused whole
>   (413); raw bytes carry backend content-type + `Content-Disposition`
>   + `no-store` (raw bytes are never schema content). 20
>   unit/mounted-RBAC/wire-contract/mount tests **written, NOT
>   executed**. Client `profiling.rs` (`profile_catalog()`/
>   `collect_profile()` over `get_bytes`, byte-faithful `ProfileArchive`,
>   Debug-prints length, local out-of-allowlist `Error::Unsupported`,
>   8 wiremock tests incl. 401/403/409/413/503 + token redaction). CLI
>   `libredev debug profile …` byte-pure `-` stdout + stderr summary.
>   Health-page accessible Runtime-profiling disclosure + contract test.
>   **Handoffs to the surface owner (owed-row debt, like gates 39/40):
>   both `/debug/profile*` rows + inventory registration; boot wiring
>   deferred until a real backend profile crate is adopted.** Files:
>   new DTO/server/client modules + registration/wiring-only edits
>   (types/server/client `lib.rs`, router.rs, CLI, site health page);
>   generated files, surface/inventory, authz core, health-probe impl,
>   config root untouched per report. **GATE 43 OPEN pending validation;
>   +2/+2 moves the consolidated delta once it clears.**
>   Both: **zero migrations expected, none assumed** — re-audit the
>   chain (0054 connection-audit → 0055 appearance → next free 0056) and
>   record any actual claim + steward handoff BEFORE regeneration.
> - **Transport/ops hardening wave — FIVE gates across FOUR report
>   files, none filed as of 20:59 (count note: the dispatch named
>   five gates; `transport-pool-config` carries TWO distinct
>   enforcement gates (TLS acceptor; PG idle bounds), so five gates land
>   as four report entries — no fifth file invented). Expected
>   middleware/acceptor/pool/registry behavior + deployment-config
>   CONTENT, **no public API routes or migrations — verify, don't
>   assume** (unclassified-mount panic + machine drift decide):
>   1. **`reports/proxy-trusted-headers.md`** — allowlisted-only
>      client-IP resolution + explicit compatibility default. Verified
>      baseline: `middleware/real_ip.rs` is the resolution site; **no
>      trusted-proxy allowlist key exists in `libredev-config`** today.
>      Pin the EXPLICIT compatibility default from the report (headers
>      still trusted when unconfigured vs fail-closed — legacy behavior
>      matters), and whether `/deployment/config` content gains keys.
>      **UPDATE 21:04 — GATE 44 REPORT RECEIVED, VALIDATION
>   PENDING, ZERO-ROUTE POSTURE CONFIRMED:** new
>   `middleware/proxy_trust.rs` shared `ProxyTrust` policy/resolver
>   registered in `middleware/mod.rs`; `real_ip.rs` + router extension
>   use it (verified: compat fallback at `real_ip.rs:54-59`), and
>   `apps/serve.rs` uses the **same resolver** for app-guard IP parity.
>   **Compatibility default pinned (resolves the gate's open
>   question):** empty allowlist ⇒ `Forwarded` then `X-Forwarded-For`
>   (legacy behavior preserved); **non-empty allowlist is
>   authoritative**. Tests cover allowed-vs-unlisted headers,
>   normalization/ordering/dedup, single+chained values, trusted/
>   untrusted peers, right-to-left selection, repeated values + 8 KiB
>   limits, rate-limit bucket consistency, app-guard parity, and the
>   compat default; `tests/security_trusted_proxy.rs` updated —
>   **written, NOT executed** (no build/formatter/compiler/test ran).
>   Files: `proxy_trust.rs`, `middleware/mod.rs`, `real_ip.rs`,
>   `router.rs`, `apps/serve.rs`, the test file, report — **no config,
>   generated, OpenAPI, authz-core, or rate-limit decision-logic files**
>   (so the earlier “allowlist key absent in config” fact still stands —
>   trust is wired via router extension, not a new config key;
>   `/deployment/config` content unchanged ⇒ zero-wire). Gate stays open
>   for cargo/clippy/fmt + security validation; zero migrations, chain
>   0054 → 0055 → next free 0056.
>   2. **`reports/transport-pool-config.md`** — TWO gates:
>      2a. **TLS minimum-version acceptor enforcement** — verified the
>      config KEY already exists (`set_tls_min_version`,
>      `libredev-config/src/lib.rs:2193`); the lane's substance is the
>      acceptor actually enforcing it. **Must verify certificate
>      verifier + ALPN preservation** — no silent drop of h2 ALPN or the
>      custom verifier when the min-version config is composed.
>      **UPDATE 21:08 — GATE 45 (TLS) REPORT RECEIVED,
>   VALIDATION PENDING (`transport-pool-config.md`):**
>   `shutdown.rs::load_tls_acceptor_with_client_auth` now takes
>   `min_version: TlsMinVersion`; new `rustls_versions_for_min()`
>   (verified `:267`) selects `[TLS12, TLS13]` vs `[TLS13]` explicitly,
>   replacing unconditional `with_safe_default_protocol_versions()`
>   (applied at `:343`). **Certificate verifier (`build_client_verifier`
>   matrix), aws-lc-rs provider, and `http/1.1` ALPN untouched** — the
>   verifier/ALPN-preservation requirement is met in source. Legacy
>   `load_tls_acceptor` keeps its two-argument signature and delegates
>   with the `tls12` default (verified `:287-291`).
>   **`lib.rs::resolve_tls` is the single acceptor construction path**
>   carrying `tls.min_version` from deployment config, default `tls12` —
>   ledger note: the brief's "boot.rs" reference **actually lives in
>   `lib.rs`**, recorded so integration doesn't hunt the wrong file.
>   `tests/tls_client_auth.rs` call sites updated to the new signature,
>   default-floor/matrix semantics unchanged. Tests written, NOT
>   executed: TLS1.2-vs-1.3 negotiation at both floors, TLS1.3-only
>   rejecting a 1.2-pinned client, cert-trust + require-and-verify +
>   ALPN preservation across floors, `resolve_tls` wiring via in-memory
>   duplex, legacy/default compat. GATE 45 OPEN for cargo/clippy/fmt +
>   CI; zero routes/schemas/migrations (config value, not shape).
>      2b. **PostgreSQL idle-bound enforcement + idle/max-open
>      validation** — verified **no PG pool-bound keys exist in config
>      today** (`max_connections`/`acquire_timeout` absent), so new
>      config keys are plausible; verify the idle↔max-open validity
>      relationship and refused combinations; pool behavior itself is
>      not wire. **UPDATE 21:08 — GATE 46 (PG idle bounds)
>   REPORT RECEIVED, VALIDATION PENDING:** sqlx 0.9.1 `PoolOptions` has
>   **no maximum-idle option**, so a **reaper** is used and
>   `min_connections` is never substituted. `libredev-db/src/pool.rs`
>   (verified): `PoolConfig.max_idle_connections: Option<u32>` default
>   `None` = **exact pre-lane surface** (`:65/:85`),
>   `idle_reap_interval` (15 s default `:86`), `validate()` rejecting
>   `max_idle > max_connections` as `PoolError::InvalidIdleBound`
>   (`:24`), and `effective_min_connections()` clamping the SQLx floor
>   to the bound so maintenance can't fight the reaper; `connect()`
>   validates **before any I/O**, bound spawns the reaper post-connect.
>   New `libredev-db/src/idle_reaper.rs` (file + single `pub mod` line
>   at db `lib.rs:46`, verified): bounded reaper — fair `try_acquire`
>   yielding to queued acquirers → `detach` → graceful close, looping
>   until at the bound, sleeping on `close_event()` raced with the tick
>   so `pool.close()` stops it instantly; generic over a private
>   `IdlePool` seam for DB-free unit tests. `boot.rs` adds pure `pub fn
>   pool_config(&Deployment)` (verified `:1071`) carrying
>   `max_open_conns`/`max_idle_conns` + validation — **inverted pairs
>   fail boot before connecting** — and `connect_pool = pool_config +
>   connect` (`:1091`) so the CLI verb inherits it. Tests written, NOT
>   executed: idle-bound validation/clamping/fail-fast-before-I/O,
>   reaper trim/burst/waiter-yield/zero-bound/close-exit units,
>   live-Postgres enforcement + pre-lane-default integration (TestPg
>   skip convention), boot carry/refusal matrix. `libredev-config`
>   untouched (no validation change needed); rustfmt-only ran — parses,
>   does not type-check. **Required before merge: `cargo test -p
>   libredev-db -p libredev-server` incl. docker-gated, clippy under the
>   workspace `all`+`pedantic` set, CI.** Zero routes/schemas/migrations;
>   chain 0054 → 0055 → next free 0056.
>   3. **`reports/hsts-projection.md`** — validated HTTPS-only HSTS
>      lifetime/options. Verified baseline: **`hsts` appears nowhere in
>      `libredev-server/src`** — new middleware. Verify the **zero-
>      lifetime behavior** (header omitted vs max-age=0 semantics),
>      HTTPS-only gating, and validation-envelope errors; header
>      behavior is not a schema change. **UPDATE 21:03 — GATE 47
>   REPORT RECEIVED, VALIDATION PENDING:** validated `HstsPolicy` in
>   `middleware/security_headers.rs` (verified `:57`; `
>   HSTS_MAX_AGE_CAP_SECS = u32::MAX` at `:49`; canonical
>   `includeSubDomains`/`preload` parse at `:100-101`; construction-
>   refusal error at `:78`) with zero-lifetime disable, `max-age` capped
>   at `u32::MAX`, unsupported-option refusal, and positive sub-second
>   handling that NEVER produces `max-age=0`. `router.rs` wires validated
>   configuration; `lib.rs` adds the server-only `HttpsRequest` marker in
>   the TLS branch (verified wiring at `:819`) so plain HTTP never emits
>   HSTS and **forwarded proto headers/URIs are not transport proof**;
>   downstream HSTS values are removed before the validated projection
>   applies, and `strict-transport-security` joins `SECURITY_HEADERS` as
>   a conditional owned header. Tests for lifetimes, bounds, options,
>   HTTPS/plain-HTTP, static `ServeDir` responses, invalid
>   configuration, and coexistence with existing security headers
>   **written, NOT executed**; `git diff --check` passed per the report.
>   Files: `middleware/security_headers.rs`, `router.rs`, `lib.rs`,
>   `tests/security_headers_matrix.rs` (file exists), + the report.
>   **ATTRIBUTION FLAG to reconcile at gate clear:** the report lists the
>   **config crate as NOT edited**, yet `libredev-config/src/lib.rs`
>   carries HSTS lifetime/options fields (`:1340/:1343`) + bindings
>   (`:3229`) — verified. On this entirely uncommitted tree attribution
>   cannot be established; either those fields predate the lane (another
>   lane's config work — then no problem) or the report's untouched-file
>   list is inaccurate (then the config-content surface for
>   `/deployment/config` reopens). Resolve before classifying verified
>   zero-wire. **GATE 47 STAYS OPEN** for cargo tests, clippy,
>   formatting, and real TLS/plain-HTTP validation; header behavior
>   remains non-schema, migrations still zero (chain 0054 → 0055 → next
>   free 0056).
>      **UPDATE 21:05 — ATTRIBUTION FLAG RESOLVED (all four
>   facts independently re-verified read-only by this ledger):** the
>   HSTS config fields + bindings trace to root commit **`7a6312ce…`
>   (“Initial commit”)** — both that commit and `HEAD` contain them (4
>   matching lines each), the **current uncommitted `libredev-config`
>   diff contains no added/removed HSTS lines**, and in the follow-up
>   only `reports/hsts-projection.md` changed. **They predate the lane
>   and remain untouched.** **BUT VERIFIED-ZERO-WIRE CLASSIFICATION IS
>   STILL WITHHELD:** the separately untracked `meta.rs` implementation
>   (verified `??` + present) projects deployment config through an
>   **explicit field allowlist with no TLS/HSTS entries** (spot-verified:
>   named fields like `token_handler_allowlist` only) and explicitly
>   avoids serializing full deployment config — **the surface owner must
>   verify that allowlist line-by-line + the OpenAPI/inventory surface**
>   before classifying. And a posture correction recorded per the
>   coordinator: **HTTPS `Strict-Transport-Security` emission is
>   intentional wire-VISIBLE behavior** (response header content) —
>   “zero-wire” meant *no schema/route/migration*, never “no observable
>   behavior.” **GATE 47 STAYS OPEN** for the meta/OpenAPI verification
>   and cargo/clippy/fmt + real TLS/plain-HTTP validation.
>   4. **`reports/metrics-collection-switches.md`** — flag-gated per-
>      query database / agent-stat / workspace-stat collectors with
>      bounded labels/cadence + explicit unsupported-mode refusal.
>      Verified baseline: `MetricsConfig` exists (address-only flavor,
>      `lib.rs:423`); **no collector switches exist**. Prometheus payload
>      is outside the OpenAPI contract plane; verify flag names, bounded
>      label/cadence rules, and the unsupported-mode REFUSAL errors from
>      the report/registry diff. **UPDATE 21:15 — GATE 48
>   REPORT RECEIVED, VALIDATION PENDING:** `metrics/collectors.rs` new
>   (verified 2,164 lines) with three switch-gated collectors —
>   `db_queries` → text-free `pg_stat_statements` digest series;
>   `agent_stats` → deployment projections **reused verbatim**;
>   `workspace_stats` → status projection + bounded `usage_rollups`
>   read. `CollectionMode` **explicitly refuses** `StatementText` /
>   `InlineAggregation` (verified `:45-49` — the non-leakage design);
>   `CollectorError` covers unsupported mode/sub-second cadence/missing
>   DB/unavailable extension/double install. Shared cadence-freshness-
>   failure heartbeat, source traits + injectable fakes, cardinality
>   caps **128/128/16/256** with exact-total `overflow` folds,
>   immediate-first-tick refreshers stopping on `OpsStop`, 13 unit
>   tests. `metrics/mod.rs` adds `pub mod collectors;` (verified `:32`)
>   + doc pointer — **no listener change** (ops listener already
>   renders the shared registry). `backfill/insights/deployment.rs`
>   additive visibility only (`TELEMETRY_WINDOW`, `workspace_rows`,
>   `project_workspaces`, opaque `WorkspaceRow`, `connection_rows`,
>   `ConnectionStats::methods`, `latency_rows`, `app_rows` —
>   `pub(crate)` verified `:121-:315`) so collectors **reuse existing
>   projections instead of a second aggregation engine**. New
>   `tests/metrics_collectors.rs` (exists): enabled switches render
>   families + cadence/freshness through the real `serve_metrics`
>   listener; all-off defaults add zero series. New
>   `tests/metrics_collectors_pg.rs` (exists, TestPg): seeded ground
>   truth via `DbProjection` (window boundary, `-1` latency sentinel,
>   full zero-valued status vocabulary, `PERCENTILE_CONT`
>   interpolation), 300-workspace usage capped at 256 + exact-total
>   `overflow`, `probe_db_queries_source` refusing
>   `DbSourceUnavailable`, installed-but-unavailable db collector
>   counting failures / no freshness / **fabricating no series**.
>   Report carries families table, consistency/cadence model, bounds,
>   non-leakage design, the §6.1 `serve()` boot-attachment sketch, the
>   §6.2 config-doc-mislabel handoff, and test inventory. Review fixes
>   recorded: `query_scalar` double-`Option`, misfiring test guard on
>   the wrong-collector case, p95 float interpolation (88, not 90),
>   wrong overflow expectation under-cap, unused-import/dead-field +
>   `doc_markdown`/`needless_pass_by_value` pedantic cleanups. Nothing
>   compiled/clippy'd/run (write-only). **Before merge:** `cargo test -p
>   libredev-server` incl. `--test metrics_collectors{,_pg}` where
>   Docker allows, `cargo clippy -p libredev-server --all-targets`, and
>   the **§6.1 boot attachment in `serve()` — until it lands the
>   collectors are library-complete but NEVER INSTALLED, leaving the
>   three config flags runtime-inert.** **BASELINE CORRECTION (dated,
>   original kept):** my gate-time note "switches absent today" was a
>   PATTERN MISS — the config flags `collect_db_queries`/
>   `collect_agent_stats`/`collect_workspace_stats` existed at
>   `libredev-config/src/lib.rs:645-649` (defaults false, `:660`); the
>   lane's §6.2 mislabel handoff confirms they predate it. Prometheus
>   payload stays off the OpenAPI plane ⇒ wire impact: none schema-side;
>   zero migrations (chain 0054 → 0055 → next free 0056).
>   All four: inspect actual config/middleware/acceptor/pool/registry
>   diffs before deciding wire impact; **zero migrations expected, none
>   assumed** — chain re-audit (0054 connection-audit → 0055 appearance
>   → next free 0056) + steward handoff before any regeneration.
> - **App-status producer (one lane) — VERIFY-DON'T-ASSUME gate, not
>   filed as of 21:04:**
>   1. **`reports/first-party-app-status-producer.md`** — first-party
>      producer over the EXISTING ingest path. Verified baseline:
>      `POST /api/v1/agent/app-status` is **already rowed**
>      (`surface.rs:2937`); `libredev-agent-api` exists as its own crate;
>      report absent on disk (verified) ⇒ nothing inspected yet. Lane
>      scope per dispatch: independent agent-api app-status
>      request/state DTO, `AgentApi::app_status` + `HttpAgentApi` impl
>      for the existing route, and a **bounded local Unix-socket
>      intake** resolving app slug→UUID via the agent's own manifest,
>      validating state/size, forwarding with the agent credential
>      **without exposing it to the workspace app**. Expected **no new
>      server route, no migration** — agent-api DTO additions fall under
>      the standing registration ruling ONLY if the DTOs land in the
>      shared `libredev-types` plane (agent-api-local DTOs are not
>      contract surface; verify which crate holds them before deciding).
>      At integration inspect actual: agent manifest/slug ownership
>      (who resolves slug→UUID and can it spoof another app), local-
>      intake bounds (socket perms, size/state validation), credential
>      non-disclosure (workspace app must never observe the agent
>      token), forwarding contract vs the rowed route, and **preservation
>      of server ownership checks + the gate-29 ingestion
>      sanitization** (this lane must not weaken either; coordinate
>      classification with gate 29 when both reports land).
>   Zero migrations expected, none assumed — chain (0054 → 0055 → next
>   free 0056) re-audit before any regeneration.
>   **UPDATE 21:11 — GATE 49 REPORT FILED: RECEIVED, VALIDATION
>   PENDING (supersedes the report-absent expectation above; original
>   retained as dated history):** `libredev-agent-api/src/lib.rs` adds
>   `AppStatusRequest` mirroring the server's `AppStatusBody` wire with
>   `deny_unknown_fields` (verified at multiple DTOs), optional
>   `message`/`uri` skipped when empty/`None`, snake_case
>   `AppStatusState` with exact `from_wire`/`as_str` and **no fallback**,
>   and wire bounds verified at `:627/:631`
>   (`MAX_APP_STATUS_MESSAGE_BYTES = 160`, `MAX_APP_STATUS_URI_BYTES =
>   2048`) + DTO tests. `libredev-agent/src/api.rs`: `AgentApi::app_status`
>   (default transport error for old doubles, verified `:149`) +
>   `HttpAgentApi` posting to `/api/v1/agent/app-status` via new
>   `send_nocontent` (verified `:307`; server 204; 409→`StaleEpoch`) +
>   2 HTTP tests. New `libredev-agent/src/appstatus.rs` (exists):
>   `AppStatusReporter` with **per-epoch manifest slug→UUID resolution**
>   (non-UUID ids → `ManifestMismatch`), bounded **32-slot** intake queue
>   with non-blocking `submit`, stop-class drain task forwarding with the
>   credential and surviving control-plane flaps, `Debug` that **never
>   names the credential**, full unit module. `localapi.rs` adds
>   `POST /api/v0/app-status` intake (verified `:49`) — head-only 8 KiB
>   cap before body read, 10 s body timeout, exact JSON schema,
>   validation order app→state→message→uri, **static-string answers only
>   (credential non-disclosure)**, 202/413/503 reason phrases (202 at
>   `:285`) + end-to-end socket tests (forwarding, foreign slug 404,
>   broken manifest 503, invalid state 400, oversize 413, bad URI,
>   malformed/truncated/oversized bodies, backpressure 503,
>   failed-forward-still-202, reconnect). `lib.rs` registers `pub mod
>   appstatus;` (verified `:24`), per-epoch reporter from manifest,
>   local-API submission handle, drain task in epoch stop-class tasks,
>   `MockApi` extensions. **Handoffs accepted:** no server/OpenAPI/Svelte
>   changes; workspace producer SDK out of scope; deferred status-link
>   work excluded. **All five files pass `rustfmt --edition 2024
>   --check`; compile/tests/clippy NOT run.** First-compile risks to
>   watch: unsized `Arc<MockApi> → Arc<dyn AgentApi>` coercions in test
>   helpers + `AppSpec`/`Manifest` `Default` usage in fixtures (both
>   derives confirmed present per report — verify at first compile).
>   **Schema posture: agent-api-local DTOs are NOT shared
>   `libredev-types` contract surface ⇒ no schema delta expected** unless
>   a shared-plane registration is later proposed — verified: the DTOs
>   live in `libredev-agent-api` (which-crate check done). No new server
>   route (rowed `:2937` consumed), no migration. **Joint classification
>   with gate 29 stays OPEN** for: manifest/slug ownership, local-intake
>   bounds (socket permissions, state/size validation), credential
>   non-disclosure, forwarding contract vs the rowed route, and
>   preservation of server ownership checks + gate-29 ingestion
>   sanitization.
> - **Provider-compat + bulk-preset wave — THREE gates across TWO
>   report files, none filed as of 21:11 (count note: the
>   dispatch named three gates for two reports; the external-provider
>   lane carries TWO gate concerns, so three gates land as two report
>   entries — no third file invented):**
>   1a. **`reports/external-provider-compatibility-installations.md`
>       (gate 50a) — GitHub App installation endpoints:** optional
>       installation-endpoint configuration, bounded installation
>       discovery + status enrichment, typed Rust client methods,
>       accessible install/configure links. Verified baseline: **no
>       installation routes in the table, no `github_app`/`app_id`-style
>       keys in `libredev-config`** (clean greps). Expected to change
>       **config/provider/status CONTENT** and possibly shared-DTO
>       registration (standing ruling) — **outbound GitHub API calls are
>       NOT new LibreDev routes**; any new in-product endpoints (e.g.
>       installation listing) get rowed only if actually mounted.
>   1b. **(gate 50b) — four independent adapters:** `bitbucket-cloud`,
>       `bitbucket-server`, `azure-devops`, `azure-devops-entra` with
>       configuration-compatibility fixtures + safe endpoint/host
>       policies — **or an explicit corrected compatibility claim if a
>       smaller subset is intentional** (the report must say which; no
>       assumed four-way support). Verified baseline: `bitbucket`/
>       `azure` strings already occur in `libredev-server` (external-git
>       identity area — gate 23 territory), so what EXISTS vs what the
>       lane ADDS must come from the actual diff; safe endpoint/host
>       policy = SSRF-class bounds on user-supplied hosts — wire-neutral
>       unless it changes documented accepted values.
>       **UPDATE 21:22 — GATES 50a + 50b REPORT RECEIVED,
>   VALIDATION PENDING (`external-provider-compatibility-installations.md`):**
>   **50a:** `libredev-config/src/lib.rs` gains serde-default,
>   backward-compatible `app_install_url`/`app_installations_url`
>   (verified `:1217`, docs `:1156/:1187`), a corrected Coder-
>   compatibility doc (**mirrors-but-not-drop-in**), and retains
>   `deny_unknown_fields`. `libredev-types/src/external_auth.rs` adds
>   `ExternalAuthAppInstallation` (verified `:92`), provider
>   `app_installable`/`app_install_url` (`:37/:121`), **five
>   installation fields on status**, and legacy-payload decode tests ⇒
>   shared-`libredev-types` plane ⇒ **standing registration ruling
>   applies**: route row already exists (status); DTO registration +
>   added status fields are a **regeneration handoff** — schema delta
>   (possible +1 schema + content change to the existing status shape)
>   decided by the clearance probe, never here. **50b:** `external_auth/
>   provider.rs` adds `KindProfile`/`DerivationPaths` policy tables for
>   **seven kinds** (verified `:104/:137`), GitHub-family installation
>   endpoints with `api_base_url` now a LIVE consumer via
>   `/user/installations` (outbound — not a LibreDev route),
>   non-installable kinds REJECT install keys, and `sibling_token_url`
>   for Entra tenants (verified `:536`); GitHub/GitLab/Gitea behavior
>   preserved. New `bitbucket.rs` + `azure.rs` independently written
>   adapters with full module tests (files exist) ⇒ the full four-named-
>   kind set holds — **no corrected-subset claim needed**; the gate-23-
>   territory existing-vs-added review **stays open** per coordinator.
>   New `installations.rs`: `InstallationsTransport` (verified `:78`) +
>   SSRF-pinned HTTP transport — `validated_dial` + DNS pinning
>   (verified `:11`), no redirects, 5 s timeout, 64 KiB cap, 25-entry
>   bound, **tokens never in URLs/errors**, mock-provider + service-
>   enrichment tests. `service.rs` `with_installations` seam (verified
>   `:127`) + best-effort `status()` enrichment; `mod.rs` registers
>   (verified `:15`). Client `external_auth_installations.rs` (+one
>   `lib.rs` line): typed status/report SDK, client cap,
>   `safe_app_install_url`, offline projection tests. New config
>   fixture `crates/libredev-config/tests/external_auth_compat.rs` pins
>   the reject-Coder-aliases/typos posture. Site: API interfaces +
>   `safeAppInstallUrl` + `externalAuthInstallationsQueryOptions` +
>   `external-auth-installations.svelte` (exists) embedded in both
>   pages + three new UNRUN test files (component SSR matrix, `(auth)`
>   page states, URL guard). Report carries decisions, security
>   posture, and handoffs: **OpenAPI regeneration;
>   `token_uses_basic_auth` for the OAuth transport owner; the existing
>   `external-auth.test.ts` fixture needing one field; validation
>   checklist.** Consistency review noted (no stale DTO-literal
>   constructions, trait signatures match harness, `Uuid::now_v7`/
>   `bytes_stream`/`resolve_to_addrs` mirror crate usage, `(auth)` test
>   uses subscribe-shaped `$app/stores` mock). Required validation:
>   `cargo test`/`clippy` + `pnpm check`/`vitest` — **none run**.
>   **CHAIN RE-AUDIT AT THIS RECORDING (supersedes "next free 0056"
>   AS OF NOW; earlier notes stand as dated history): 56 `.sql` files,
>   contiguous 0001–0056 — `0056_agent_resource_samples.sql` LANDED
>   21:21:55 and its own header CLAIMS 0056 for the resource-
>   statistics lane with the steward handoff embedded, pointing at
>   `reports/resource-statistics-pipeline.md` (report still unfiled —
>   confirmation arrives with the gate-52 report). NEXT FREE = 0057;
>   gate 54 (build digest) and every later claimant re-audits from
>   0057. Gate 50 adds zero migrations itself; no new routes/operations
>   from this lane.**
>       **SUPERSEDED ~1 MINUTE LATER — DUPLICATE-PREFIX COLLISION
>   (HARD HOLD, ~21:22): `0056_weekly_failed_build_digest.sql`
>   landed 21:22:15, **also claiming 0056** (its header references
>   `reports/weekly-failed-build-digest.md` but acknowledges no
>   contention). Chain as of recording: **57 files, prefix 0056
>   DUPLICATED — not a valid contiguous chain; no migration run,
>   regeneration, or clearance battery is safe until resolved.**
>   Adjudication per the wave-header first-claimer rule + file mtimes:
>   resource-samples (21:21:55, header explicitly claims the prefix WITH
>   steward handoff) **predates** digest (21:22:15) ⇒ the digest lane
>   must renumber its migration to the next free prefix (0057) **by its
>   own owner** — this ledger cannot rename feature files under the
>   write-only restriction, and neither report is filed yet, so both
>   lanes' owners must be notified at next dispatch. NEXT FREE AFTER
>   RENumber = 0058. All gate-52/54 records and every future claimant
>   re-audit from the actual directory listing, never from memory.
>   2.  **`reports/active-version-preset-invalidation.md` (gate 51) —
>       OPERATION-ADDITIVE:** transactionally locked active-version bulk
>       invalidation at `POST /templates/{template_id}/prebuilds/
>       invalidate` returning all eligible preset IDs, template-update
>       RBAC/PAT ceilings, audit/outbox atomicity, existing reconciler
>       drain/refill. Verified baseline: only the per-preset row
>       `/templates/{template_id}/presets/{preset_id}/invalidate` exists
>       (`surface.rs:2379`); **no bulk route in table or server code**
>       (clean greps) ⇒ expected +1 path / +1 operation ONCE MOUNTED —
>       final counts decided ONLY by the mounted handler + machine drift
>       probe, never this entry. Eligibility/projection shape from the
>       handler; inline-vs-registered DTO per ruling.
>       **UPDATE 21:19 — GATE 51 REPORT RECEIVED, VALIDATION
>   PENDING; MOUNTED — **actual expectation +1 path / +1 operation**:**
>   `prebuilds/store.rs` adds `lock_template_for_invalidation_tx`
>   (locks the SAME `templates` row the republish lane moves — verified
>   `:1369`) + `bulk_invalidate_active_version_presets_tx` (`:1396`),
>   one `UPDATE … FROM template_versions` re-checking active-version
>   eligibility **per row inside the statement**, returning `(id,
>   invalidated_at)` ordered by name with a caller-supplied shared
>   stamp instant. `prebuilds/handlers.rs` mounts **`POST
>   /templates/{template_id}/prebuilds/invalidate`** (verified `:95`)
>   with `template:manage` scope → authorizer `Update` gate (identical
>   404/403 hiding to the per-preset route) → ONE transaction: template
>   lock → re-read active version under lock (**409 when `NULL`**) →
>   bulk stamp → one audit row + one `audit_export_outbox` row per
>   stamped preset (claim.rs precedent) → single commit; module-owned
>   `BulkPresetInvalidationView`. New `libredev-client/src/
>   prebuild_invalidation.rs` (exists): `ActiveVersionPresetInvalidation
>   View` + `invalidate_active_version_presets()` via `post_empty`,
>   `lib.rs`-registered, `endpoints.rs` untouched. Site (verified):
>   `invalidateActiveVersionPresets` + `BulkPresetInvalidation` +
>   `'invalidate-active'` mutation options + confirmed “Invalidate all
>   active presets” action, disabled without an active version,
>   pending/error/empty/success projections reporting exactly what the
>   transaction stamped, cache invalidation ONLY on committed success,
>   no client-side drain loop. Seven PG integration tests (multi-preset
>   stamp + shared instant + audit/outbox counts/content, active-version
>   binding incl. pointer re-point + 409, empty sweep, idempotent
>   re-stamp with single drain, full RBAC/PAT matrix, trigger-injected
>   rollback proving stamps+audit+outbox roll back together, multi-pool
>   drain/refill with claimed member surviving), 4 wiremock contracts,
>   3 site test files — **written, NOT run**; patterns confirmed against
>   existing passing contracts (`body_string("")` for `post_empty`,
>   `with_cookies`). Report records semantics/decisions + explicit
>   surface-owner handoffs (**route row + DTO registration, audit copy
>   entry, metrics lane**) + validation-still-required list. **Zero
>   migrations VERIFIED at this record time** (re-listed: still 55
>   files, latest 0055 ⇒ 0056 still unassigned). Row + DTO registration
>   join the owed surface debt; DTO is module-owned inline-style ⇒
>   inline row rendering unless the report's handoff says otherwise at
>   clearance. Gate 50 + every other gate stay open; chain 0054 → 0055 →
>   next free 0056; baseline 246/330/169.
>   All: **zero migrations expected, none assumed** — re-audit the chain
>   (0054 connection-audit → 0055 appearance → next free 0056) and
>   record any actual claim + steward handoff before regeneration.
> - **Stats/retention/digest/CLI wave (four lanes) — VERIFY-DON'T-ASSUME
>   gates, none filed as of 21:19. **Migration-prefix
>   re-audit at gate time (read-only): 55 `.sql` files, latest `0055
>   appearance_accessibility`; 0056 CURRENTLY UNASSIGNED but NOT to be
>   treated as free — TWO candidate migration-bearing lanes (52
>   resource-stats, 54 build-digest) eye it: whoever lands first records
>   the ACTUAL claim + steward handoff HERE, the other takes the next
>   free prefix after its own re-audit.***
>   1. **`reports/resource-statistics-pipeline.md`** — additive
>      tenant-scoped CPU/memory sample persistence + current/recent
>      agent-detail reads (likely NEW nested route(s) — verified: only
>      `/agent/stats` (`:3206`) and `/deployment/stats` (`:3626`)
>      neighbors rowed today), typed Rust client, workspace-READ-RBAC
>      Svelte current/bounded-history views, **last-good metadata on
>      collector failure**, and **sanitized error DTO/UI instead of
>      empty success** (honest-failure requirement — verify the error
>      shape is DTO-surface not just UI text). Schema registration +
>      **migration prefix re-audited per the block header**.
>      **UPDATE 21:31 — GATE 52 REPORT RECEIVED, VALIDATION
>   PENDING (`resource-statistics-pipeline.md`); ALL claimed files
>   verified in-tree:** server `agents/resource_stats.rs` (+ `mod.rs:35`
>   registration), client `resource_stats.rs` (lib.rs note `:65-67`:
>   “no new route, no `endpoints.rs` growth”),
>   `tests/agent_resource_stats_pg.rs`, site `agent-resource-stats.ts`
>   (+ test) + `resource-agent.svelte` (+ source-contract test);
>   additive shared-types DTOs — `Agent.resource_stats:
>   Option<AgentResourceStats>` (`agents.rs:93`, struct `:154`,
>   roundtrip test `:393`); agent `metadata.rs` last-good preservation
>   (`:36/:143/:187`); `agents/reports.rs` sanitized one-line
>   `last_error` (`:87-119`) + `record_sample` ingest (`:200/:259`);
>   `agents/detail.rs` detail-only projection behind the existing gate
>   (`:89`); non-detail agent surfaces project `resource_stats: None`
>   (`builds/store.rs:1174`, `templates/resources.rs:335`);
>   `migration-coordination.md` claim record; lane report filed.
>   **Earlier “likely NEW nested route(s)” expectation SUPERSEDED
>   (dated history): actual decision NO-NEW-ROUTE — additive projection
>   on the existing agent-detail/read path ⇒ +0 paths / +0 operations.**
>   Behavior: additive tenant-scoped CPU/memory samples with **explicit
>   table-owned 24 h retention enforced in the ingest path (OQ2
>   partition/retention untouched; constants 24 h / 1 h recent window /
>   240-row cap)**, last-good metadata on collector failure, sanitized
>   error projection at DTO level (not UI-only). **Shared-`libredev-
>   types` plane ⇒ standing registration ruling**: schema delta from
>   `Agent.resource_stats` + new DTOs deferred to the actual registry +
>   machine drift probe (possible +1 schema + content change to the
>   existing Agent shape); generated site OpenAPI types owed only AFTER
>   surface clearance. **Nothing compiled or executed.** Required
>   validation: cargo fmt/check/clippy across types/agent/server/client;
>   focused Rust tests; `agent_resource_stats_pg` against real
>   PostgreSQL + the chain through 0058; libredev-db tests +
>   `migrations/validate.sh`; site vitest; prescribed generation only
>   post-clearance. Migration condition: 0056 retained under first-
>   claimer — confirmed in report + migration-coordination.md (see head
>   HARD HOLD update; collision hold still open on the digest report
>   alone).
>   2. **`reports/provisioner-daemon-retention.md`** — bounded
>      configurable offline-daemon-row retention, **default 7 days**, HA
>      election, offline+no-incomplete-job delete rechecks, NULL/ancient
>      `last_seen_at` handling, batch metrics, **historical-job
>      preservation**, **no new public route expected** (verified: zero
>      `retention` hits in provisioner code today ⇒ config/worker-side;
>      the config key question mirrors the reaper handoff — inspect the
>      actual config diff). Client/Svelte inventory
>      `last_seen_at`/retention explanations + name replacement after
>      purge = consumers of ALREADY-ROWED inventory ops; verify no shape
>      change rides along. **UPDATE 21:31 — GATE 53 REPORT
>   RECEIVED, VALIDATION PENDING (`provisioner-daemon-retention.md`);
>   verified in-tree:** `store.rs` `DaemonRetention` (`:371` — default
>   window **7 d** / batch 64, `DISABLED` + `enabled()`,
>   `ELECTION_DAEMONS = "provisioner-daemon-retention"` `:404`),
>   count-only `DaemonRetentionReport` (`:419`), `DbStore::
>   prune_offline_daemons` + InMemoryStore with mutex-atomic rechecks,
>   oldest-first bounded convergence + test age helper; `store/pg.rs`
>   HA-elected pass through `coord::acquire(LockSection::Leader(
>   ELECTION_DAEMONS))`, candidate select `FOR UPDATE … SKIP LOCKED` +
>   LIMIT (`:614`), DELETE independently re-checks offline status,
>   `COALESCE(last_seen_at, created_at)` age (`:52/:1147`) and absence
>   of incomplete jobs; **also fixes `mark_stale_daemons_offline` to
>   age NULL-clock rows on `created_at` — the old predicate missed
>   them** (`:1133`). `reaper.rs`: retention runs **LAST** each tick
>   after job terminalization; count-only logging; metric names
>   `METRIC_DAEMON_ROWS_PURGED`/`METRIC_DAEMON_RETENTION_CANDIDATES`
>   pinned at `:38` + unit tests. `service.rs` `with_daemon_retention`
>   (`:330`) defaults enabled 7 d ⇒ server daemon plane runs the safe
>   default with NO boot changes; lib.rs re-exports. **Concurrency
>   incident recorded: the lane reports earlier `service.rs` edits were
>   silently reverted by a concurrent process, then re-applied/verified
>   — re-confirm at validation.** Tests **written, NOT executed**:
>   store-maintenance matrix (reclaim/spare, incomplete-job protection,
>   oldest-first batch bound, every disable shape, name reuse under a
>   different key, history preservation) + seven
>   `tests/daemon_retention_pg.rs` real-Postgres cases (NULL/ancient
>   clocks, never-connected rows, election-held replica exclusion,
>   batch bound, name release, `worker_id` history). Operator
>   visibility: `endpoints.rs` row-lifecycle documentation ONLY — **no
>   wire change** (types already carried the timestamps); inventory
>   remains unpaginated (no cursor work); site `daemonRetentionNotice`
>   (verified `provisioner-state.ts:101`) with honest severities
>   (unknown status / unreadable clocks NEVER presented as reclaimable),
>   Last-seen/Registered columns, per-row notices + footer, 8 vitest +
>   1 Playwright contract case, all unexecuted. **OPEN HANDOFFS keep
>   the gate open: config keys `provisioner.daemon_retention_window` +
>   `provisioner.daemon_retention_batch_limit`, `boot.rs` mapping,
>   `provisionerd_host` spawn-variant threading of
>   `with_daemon_retention`, and metrics-registry attachment — do NOT
>   classify the feature deployment-configurable or metrics-installed
>   until these land; the internal/default-enabled worker IS complete.**
>   Zero public routes (no daemon route in the table — re-verified);
>   **zero migrations VERIFIED at this recording** (chain still 58
>   files, 0001–0058 — this lane added none); historical
>   provisioner-job rows preserved by design. Required validation:
>   cargo check/clippy/fmt; `cargo test -p libredev-provisionerd` incl.
>   `--test daemon_retention_pg` with PostgreSQL; `pnpm -C site test`;
>   provisioners Playwright. Nothing compiled or run.
>   3. **`reports/weekly-failed-build-digest.md`** — separate
>      failed-build digest worker: durable last-generated state,
>      HA-elected weekly cadence, per-template statistics,
>      **organization-correct recipients via template-update
>      authorization**, preference/pause gates, bounded 10-failures-per-
>      version projection, **new notification kind carried by the
>      EXISTING catalog + Rust client, NO new management route** (the
>      rowed catalog route `GET /notifications/templates/system` gains
>      CONTENT — cross-check against gate 13's Workspace Events retain
>      filter: a new kind must actually pass that filter or be
>      deliberately excluded — decide from the diff, not hope), Svelte
>      digest detail/preference state, + **migration claim with steward
>      handoff per the block header**.
>      **UPDATE 21:33 — GATE 54 REPORT COMPLETE: RECEIVED,
>   VALIDATION PENDING (`weekly-failed-build-digest.md`); independently
>   verified:** migration renamed `0056_… → 0057_weekly_failed_build_
>   digest.sql` with **name/header/comment-prefix changes only** — no
>   table, constraint, index, seed row, or stable template UUID altered;
>   resource-statistics' 0056 untouched. Repo-wide grep confirms **zero
>   stale digest-lane 0056 code/test references** (the sole occurrence
>   is the intentional old→new mapping record inside 0057's own
>   header); collision reason + mapping + adjudication recorded in BOTH
>   the lane report and `migration-coordination.md` (verified). Fresh
>   chain re-audit at this recording: **58 files, unique contiguous
>   0001–0058, no duplicates**; `0058_user_dotfiles.sql` arrived via its
>   own lane ⇒ next free **0059, always subject to fresh re-audit at
>   claim**. **The recorded COLLISION HOLD RELEASE stands — this fuller
>   implementation report does not re-open it (release conditions were
>   the rename confirmation + chain audit, both satisfied).**
>   Implementation verified in-tree: NEW `notify/report.rs` — HA-elected
>   weekly digest worker, election via
>   `LockSection::Leader("weekly-failed-build-digest")` (the
>   reported-LeaderHandle's tree form), hourly cadence sweep with the
>   **durable anchor, not the clock,** defining windows, ONE
>   transaction claim → `FOR UPDATE` → gates → `insert_inbox_in_tx` →
>   anchor-advance; per-version statistics, **10-failures-per-version
>   bound** (const verified `notifications.rs:252` = 10),
>   template-update RBAC recipient resolution, skip-not-queue gates.
>   `notify/mod.rs`: `pub mod report;` (`:35`), kind-table row marking
>   it a SEPARATE worker (`:25`), re-exports (`:53/:55`). **REQUIRED
>   `boot.rs` edit verified at `:652`: worker pushed into sweeper tasks
>   beside the dispatcher, riding `notification_shutdown`'s watch; the
>   immediate dispatcher loop untouched.** `tests/notify_digest_pg.rs`:
>   **11 tokio tests (count verified)** — first-run window, cadence/
>   anchor exclusivity, empty-window no-claim, race single-delivery,
>   election exclusivity/takeover, stats+bound, RBAC recipients (ACL/
>   foreign/system/inactive), preference/pause skips, restart
>   idempotence, 0057 down-mirror/reapply — **written, NOT executed**.
>   Shared-`libredev-types` DTOs + serde tests ⇒ **standing
>   registration ruling: schema delta decided ONLY by the actual
>   registry + machine drift probe, not assumed**. Client digest
>   methods **ride the EXISTING generic catalog/preference routes**
>   (verified comment `:183-188`) + 5 wiremock tests — **no new
>   management route** (none found in server router; final word at
>   handler/drift review). Site `weekly-digest.ts` (+ test) and
>   notifications page digest detail + preference toggle (`isWeekly-
>   DigestRow`/`parseWeeklyDigest`/`weeklyDigestPreferencePatch`
>   imports verified) — unexecuted. **Static REVIEW FIXES (recorded as
>   review, NOT executed validation):** mocked client preference route →
>   actual `notifications/preferences`; enum-bind casts
>   (`$4::user_status`); workspaces per-owner unique-name violation;
>   `workspaces_affected` expectation (5, not 3); role-name unique-index
>   collision; microsecond timestamp-equality flake risk. Gate-13
>   retain-filter cross-check: kind carries a kind-table row and rides
>   the generic catalog; **no retain-filter carve-out found at the
>   catalog site** (read-only greps) — final call at clearance review,
>   not pre-cleared. **Validation NOT run:** cargo fmt/clippy (types/
>   client/server); `cargo test -p libredev-db` on the fresh chain incl.
>   0057+0058; `cargo test -p libredev-server --test notify_digest_pg`;
>   client/types unit tests; `pnpm vitest run src/lib/weekly-digest.
>   test.ts` + site checks; `migrations/validate.sh`. **GATE 54 STAYS
>   OPEN** for handler/DTO/router/drift review + all validation;
>   posture = zero new routes, exactly one migration (0057) — verified,
>   not assumed.
>   4. **`reports/cli-stat-dotfiles.md`** — expected CLI-local +
>      zero-server-wire: `Stat` variant/dispatch with pure host/
>      container CPU/mem/fs sampling seams (verified: no `Stat` in CLI
>      cli.rs today), existing `--host`/`--prefix`/`--path` forms,
>      stable scalar/optional-JSON output from independent Rust system
>      APIs; dotfiles workflow — safe clone/fast-forward pull, optional
>      branch, URL-change backups, **explicitly confirmed recognized
>      install scripts**, symlink conflict detection with `.bak`
>      preservation, **Git host-key verification**, untrusted
>      URL/script-path handling **without shell interpolation**, aligned
>      template-module description/failure behavior, Svelte repo
>      config/last-success/failure/conflict/install-instructions states.
>      The Svelte part implies at least one existing-ops content surface
>      — locate the actual route/DTO diff before classifying the whole
>      lane zero-wire. **UPDATE 21:26 — GATE 55 REPORT
>   RECEIVED, VALIDATION PENDING (`cli-stat-dotfiles.md`):** CLI side
>   verified — `Stat(StatArgs)` dispatch (`cli.rs:112`), new `stat.rs`
>   + `dotfiles.rs` (scalar/JSON stat output, host/container sampling
>   seams, safe Git lifecycle ops, install-script confirmation, `.bak`
>   preservation, honest template failures); server-side template
>   surface: `builder/assets/modules/dotfiles.tf` + `templates/
>   builder.rs` edits + new `tests/dotfiles_template.rs` (actual
>   location: `crates/libredev-server/tests/`); site: `api/dotfiles.ts`
>   (+`.test.ts`), `api/queries/dotfiles.ts`,
>   `(app)/@me/settings/dotfiles/+page.svelte` (+`route.test.ts`) with
>   lifecycle/conflict/instruction states + `settings/+layout.svelte`.
>   All files verified present. **Tests added, NOT executed**;
>   validation outstanding: Rust checks/tests, HCL validation, site
>   tests/checks, isolated real-Git lifecycle testing. **CRITICAL
>   HANDOFF (verbatim posture): the site client targets
>   `/api/v1/users/me/dotfiles`; server route/OpenAPI integration was
>   INTENTIONALLY left untouched and must be provided or verified by
>   the owning server lane.** Independently verified here: the client
>   builds `/users/${user}/dotfiles` with GET + PUT
>   (`api/dotfiles.ts:29-43`), the route is absent from ALL server
>   source (clean greps of users/router/src-wide) and unrowed
>   (`surface.rs`: 0 hits) — the site intentionally leads the server;
>   nobody "fixes" this by deleting site calls. **A NEW WRITE-ONLY
>   server route-integration lane HAS BEEN DISPATCHED (waits 56)** to
>   inspect current users/router/store code and provide or verify an
>   owner-scoped GET/PUT route with personal RBAC/PAT ceilings, bounded
>   URL/branch/path validation, no shell interpolation, preserved Git
>   host-key verification, confirmed install scripts, `.bak`
>   preservation, shared DTOs and a typed Rust client with wire tests.
>   Surface posture: if both methods mount ⇒ potentially **+1 path /
>   +2 operations**, counts ONLY from the mounted handler + drift probe.
>   **No dotfiles migration assumed; if the lane's inspection proves one
>   necessary it MUST wait for the migration HARD HOLD release and then
>   re-audit the prefix — do not assume 0058.** GATE 55 STAYS OPEN for
>   the server route + all validation. Chain facts preserved (see head
>   HARD HOLD updates: rename landed, 0001–0057 contiguous, release
>   pending digest report); baseline 246/330/169.
>   All four: inspect actual CLI/agent/server/store/config/migration/
>   DTO/router diffs before deciding wire impact; counts from mounted
>   handlers + machine drift probe only. Chain: 0054 → 0055 → (0056+
>   per claims) — re-audit before regeneration.
> - **Support-bundle diagnostics wave (two lanes) — WRITE-ONLY lanes
>   ACTIVE with disjoint ownership and a FIXED local contract; neither
>   report filed as of 21:32 (context: the latest audit's two
>   support-bundle findings):**
>   1. **`reports/agent-runtime-debug-logs.md` (gate 57) — agent-side
>      rotating debug logs + local reads.** Owns `libredev-agent/
>      src/main.rs`, `localapi.rs`, NEW `debuglogs.rs` (verified absent
>      today), minimal agent `lib.rs`/`Cargo.toml` + focused tests.
>      Preserve process-stream tracing while adding bounded,
>      restrictive-permission ROTATING files under the configured log
>      root. **Exact local contract (fixed, binds both lanes):** `GET
>      /api/v0/debug/logs?after=<RFC3339>` on the existing Unix-socket
>      API; 200 raw `text/plain; charset=utf-8` with **no JSON
>      envelope**; `X-LibreDev-Logs-Truncated: true|false` on EVERY
>      success; **10 MiB active-read / 100 MiB combined ceilings**;
>      newest-first rotated files; explicit truncation markers;
>      optional RFC3339 `after` cursor with **honest 400** for invalid
>      values; root/symlink confinement; **explicit errors, never empty
>      success**, for missing/unreadable logs. Local agent API ⇒ **not
>      a control-plane OpenAPI route; no shared DTO, no migration
>      expected** (verify actual diffs). Tests to be written, NOT
>      executed.
>      **UPDATE 21:50 — GATE 57 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`agent-runtime-debug-logs.md`); verified
>   in-tree:** exactly SEVEN owned files (Cargo.toml tempfile was
>   PRE-EXISTING, not lane work). NEW `debuglogs.rs` **1,492 lines
>   verified** — note: **21 `#[test]` occurrences counted vs the
>   report's claimed 18 unit tests; reconcile at validation, don't
>   average.** Write side: `RuntimeLogWriter` tracing `MakeWriter` — one
>   locked write/event; rotation 8 MiB ⇒ `agent.log.1..5`, oldest
>   deleted first under the same lock (verified `:48/:52/:81`); root
>   0700/files 0600 umask-independent (verified `:14`); refuses
>   symlinked active paths; rotation failure degrades to append with a
>   once-per-writer warning OUTSIDE the writer lock (self-deadlock
>   avoidance). Read side: exact-name grammar (input never becomes a
>   path component); symlink/non-regular refusal at enumerate AND
>   pre-open; newest-first budgeting 10 MiB/file + 100 MiB combined with
>   64-file/1024-entry scan bounds; chronologically ordered emitted
>   bytes; EXCLUSIVE RFC3339 cursor with continuation-line/file-head-
>   orphan rules; **all seven `# libredev-debuglogs ` marker names
>   verified present (REFUSED_ENTRY / FILE_COUNT_OMITTED / CEILING_
>   OMITTED / CURSOR_OMITTED / BUDGET_OMITTED / FILE_VANISHED /
>   RETENTION_OMITTED; prefix const `:74`)**. localapi `GET
>   /api/v0/debug/logs[?after=…]` (consts verified `:62/:67`): strict
>   percent-decoding + duplicate rejection ⇒ 400; `with_debug_logs`
>   builder; `spawn_blocking` read; raw text/plain 200 with
>   authoritative constant-sourced `X-LibreDev-Logs-Truncated` (**body
>   cannot forge the header**); status map 400/405/503/500, NEVER empty
>   200 on failure; socket contract/routing/cursor tests (211-line test
>   file verified). `main.rs::init_tracing(&cfg.log_dir)` (verified
>   `:51/:134/:151`) composes Registry+EnvFilter+boxed process-stream
>   layer (JSON toggle preserved)+debug-log layer; appender failure
>   degrades to process-stream-only; the REAL `Box<dyn Layer<S>>`
>   compile trap was fixed by applying `.boxed()` inside `.with()`
>   against a fixed base, verified against vendored tracing-subscriber
>   0.3.23. `lib.rs` registers the module + per-epoch
>   `.with_debug_logs(debug_log_root(&cfg.log_dir))` (verified `:412`).
>   NEW public-seam integration tests prove additive one-event/two-sinks
>   behavior, writer/reader cursor compatibility, rotation/retention/
>   permissions through `MakeWriter`, and older-agent missing-root
>   explicit error; two contradictory test expectations were corrected
>   to the documented continuation-rides-preceding-record and exclusive-
>   cursor-drops-exact-match semantics. **All five code files rustfmt-
>   clean/parse ONLY — NOTHING built or executed.** Required:
>   `cargo test -p libredev-agent`, `cargo clippy -p libredev-agent
>   --all-targets`, socket-route smoke. Local agent API is NOT
>   control-plane OpenAPI surface; no shared DTO/migration expected.
>   **JOINT 57/58/62 REVIEW REMAINS OPEN AND SHARPENED:** compare the
>   actual exclusive cursor / chronological output / marker vocabulary
>   and the **100 MiB local ceiling** against gate 58's 12 MiB proxy/
>   truncation/redaction and gate 62's production dial, plus appender-
>   degradation/older-agent honesty — **do NOT assume contract
>   compatibility merely because the route path matches.**
>   2. **`reports/support-bundle-agent-diagnostics.md` (gate 58) —
>      server/client/CLI integration + manifest fix.** Owns CLI
>      `support_bundle.rs`/tests (file exists — extended), directly
>      related server agent-detail/new debug-proxy modules + minimal
>      router registration (verified: no `debug/logs` handler anywhere
>      in server today), NEW focused `libredev-client` module/
>      registration, shared DTOs ONLY if required, tests. Must consume
>      gate 57's EXACT contract through a **workspace-read-authorized
>      `GET /api/v1/agents/{agent_id}/debug/logs?after=<RFC3339>` proxy
>      over the existing authenticated agent connection**: owner/org
>      isolation, **authorization BEFORE dial**, bounded proxy/archive
>      bytes, sensitive-data redaction, truncation propagation, no
>      agent-token disclosure, honest older-agent `unavailable` issues
>      instead of empty logs. Raw-byte typed Rust client + redacted
>      archive-bounded `agent/logs.txt`. **Expected control-plane delta
>      +1 path / +1 operation ONLY if the route actually mounts**
>      (`/agents/{agent_id}/…` precedents rowed `:2459+`); final counts
>      from mounted handler + drift probe only. **Manifest fix:** first
>      tries the EXISTING workspace-read `GET /api/v1/agents/{id}` +
>      shared `Agent` DTO — if sufficient, use it, retain build-
>      resources fallback only for older servers, emit no issue on
>      successful read (**zero new route**); ONLY if genuinely
>      insufficient may it add an independently designed workspace-read
>      live-manifest proxy with bounded size + environment/credential
>      redaction — **never expose `GET /agent/manifest`'s
>      agent-credential plane (`surface.rs:3107`) or agent tokens**;
>      such a proxy = another potential +1/+1, decided ONLY from actual
>      mounts.
>   Gates 57/58 classified JOINTLY when both reports land: contract
>   match, bounds, redaction, rotation/truncation, older-agent
>   behavior. **No migration expected for either — verified against a
>   fresh listing at each record, none assumed** (chain now a released,
>   contiguous 0001–0058; next free 0059 from the actual listing).
>   **UPDATE 21:44 — GATE 58 REPORT FILED: RECEIVED, VALIDATION
>   PENDING, PRODUCTION WIRING OPEN (`support-bundle-agent-diagnostics.
>   md`); independently verified:** Manifest fix complete — CLI
>   `support_bundle.rs` no longer probes a phantom per-agent manifest
>   path; consumes the authorized `GET /agents/{agent_id}` and writes
>   sanitized `agent/manifest.json` as {source:"agent-detail-read",…}
>   (verified `:658`), emits NO issue on success, retains the explicitly
>   labelled build-resources fallback only for older servers (`:352/
>   :652`), and records never-substituting the agent-credential plane
>   (`:648-649`) ⇒ **zero new routes for the fix** (no user-facing
>   manifest route exists). Server: NEW `agents/debug_proxy.rs`
>   (**1,209 lines, 20 tests counted — verified**) mounts
>   `GET /agents/{agent_id}/debug/logs` through `routes_with` (verified
>   `:198-202`) within the existing `agent_detail_routes()`/router auth
>   stack ⇒ **actual +1 path / +1 operation, no new DTO**; widens
>   `detail.rs` `require_workspace_read` to `pub(crate)` (verified
>   `:173`) reusing the exact workspace-read funnel; validates RFC3339
>   BEFORE dial; narrow `AgentLocalApiDial` duplex seam; **CURRENT
>   DEFAULT IS THE HONEST `UnwiredAgentLocalApiDial` 503** (verified
>   `:47/:178`) via OnceLock shared service + `set_shared`/`routes_with`
>   ⇒ **do NOT classify the runtime feature operational yet.** Proxy
>   bounds recorded: byte-level HTTP/1.1 client, 16 KiB head shared-
>   buffer-safe capped parse, 12 MiB body, 15 s/60 s budgets
>   (`EXCHANGE_TIMEOUT :122`), content-length/chunked/close-delimited
>   framing, explicit truncation marker + header flip (**absent header ⇒
>   truncated**), honest 503 for agent errors rather than empty 200,
>   sanitized failure details (bound verified `:930`). SDK: NEW
>   `libredev-client/src/support_bundle_agent.rs` + lib.rs registration —
>   `Client::agent_debug_logs(agent_id, after) -> AgentDebugLogs{bytes,
>   truncated}`, byte fidelity, strict header trust, content-free
>   `Debug` (`:36/:46`), envelope errors + wiremock tests. CLI:
>   `collect_agent_debug_logs` (verified `:670/:730`) writes
>   `agent/logs.txt` ONLY after successful read, scrubbed through
>   `redact::scrub_text`, explicit truncation marker + issue; every
>   failure records an issue and leaves NO file; deliberate reported
>   out-of-module touch: additive `ControlPlane::get_bytes_with_header`
>   (`cli/src/client.rs:148`) with honest None-header default + real
>   HttpClient sharing bounded `get_raw` with `get_bytes` (`:353`).
>   Fake-control-plane harness: live detail + complete/unavailable log
>   modes; complete-bundle asserts agent-detail-read, env/log redaction,
>   logs.txt; second test pins 503⇒issue-without-file. **Six touched/
>   new Rust files pass rustfmt syntax parsing ONLY — nothing compiled
>   or executed.** **GATE 57 STATUS: `crates/libredev-agent/src/
>   debuglogs.rs` has LANDED in-tree but the gate-57 report is STILL
>   UNFILED (verified)** — the joint contract/bounds/truncation/older-
>   agent review stays blocked on that report. OpenAPI path-snapshot
>   handoff remains for the already-mounted debug route; no new DTO
>   expected. **GATE 58 STAYS OPEN** for production wiring (gate 62),
>   gate-57 integration, and all validation.
>   **NEW GATE 62 DISPATCHED — `reports/support-bundle-dial-wiring.md`
>   (ACTIVE, report pending):** scoped WRITE-ONLY nano lane implements
>   the production `AgentLocalApiDial`/boot `set_shared` handoff through
>   existing authenticated agent/mesh connectivity + composition root.
>   Must use **workspace-READ-backed grants — explicitly NOT
>   connect-scoped app dial**; preserve authz + cursor validation before
>   dial, isolation/hiding, bounded head/body/time, byte fidelity,
>   truncation/redaction, token non-disclosure; consume gate 57's fixed
>   local `GET /api/v0/debug/logs` contract **without editing
>   agent-owned files**; install the real provider exactly once while
>   RETAINING the honest 503 for no provider/connection/older agent.
>   Owns directly related mesh/dial modules, minimal boot/composition
>   wiring, narrow `debug_proxy` provider integration, focused tests/
>   report. **No new route, migration, or OpenAPI path expected** (gate
>   58's route is already mounted). Tests to be written, NOT executed.
>   **Gates 57/58/62 classified JOINTLY at clearance.**
>   **UPDATE 21:53 — GATE 62 REPORT FILED: RECEIVED, VALIDATION PENDING,
>   NOT YET OPERATIONAL (`support-bundle-dial-wiring.md`)** — full
>   implementation + blocker verification recorded in waits 62 (mesh
>   dial scopes fixed with no host/port repointing; workspace-READ
>   grants; HA/boot one-time install with honest follower 503; proxy
>   cursor handling corrected to the actual agent contract; upstream
>   bodies/mesh messages credential-free). **MAJOR COORDINATION RULING
>   (joint 57/58/62/67, recorded as a ruling — not silently ignored
>   lane prose):** on the report's local 400/405 handoff question,
>   **RETAIN gate 58/62's sanitized-503 normalization for UPSTREAM
>   local non-success responses and dial failures.** The public proxy
>   now validates client cursor/method BEFORE dialing, so an upstream
>   400/405 generally signals an agent/proxy contract mismatch or an
>   older agent — not a caller input to reflect verbatim. **Never
>   reflect upstream bodies or mesh messages.** A legitimate future-
>   cursor empty window remains a header-bearing 200. Revisit ONLY if
>   contract tests prove a valid caller request is misclassified.
>   **VERIFIED REMAINING BLOCKER (report :92-111):** agent
>   `mesh_attach.rs` registers only Terminal+App handlers; AppDialHandler
>   requires loopback port ≥9; `agent-local.v1` unhandled ⇒ `DialHost`
>   `UnknownService` before agent dial authorization; no mesh→Unix-
>   socket bridge to LocalApi exists ⇒ deployed agents honestly 503.
>   **Gate 62 is NOT classified operational until gate 67 lands and
>   joint contract validation runs.**
>   **NEW GATE 67 DISPATCHED — `reports/agent-local-debug-log-bridge.md`
>   (ACTIVE, report pending, qwen):** implement the AGENT-SIDE fixed
>   `agent-local.v1` handler beside terminal/app; ensure `DialHost`
>   reaches the EXISTING agent dial authorizer; validate authenticated
>   mesh identity / live coordination nonce / exact agent+workspace
>   scope; **no host/port repointing, no arbitrary socket path;** bridge
>   to the existing LocalApi Unix-socket `GET /api/v0/debug/logs` with
>   bounded head/body/metadata/time/backpressure. Preserve raw
>   text/plain, authoritative truncation header + informational
>   markers, real exclusive-cursor/percent-decoding/duplicate/unknown-
>   key semantics, honest local non-success for server sanitization
>   (per ruling above), header-bearing empty future window, epoch
>   shutdown/reconnect/cancellation, and terminal/app regressions.
>   **Keep the 100 MiB local vs 12 MiB proxy ceiling difference
>   INTENTIONAL;** older agents remain honestly unavailable. Owns:
>   agent `mesh_attach.rs`, NEW focused bridge module + minimal runtime
>   registration, directly related shared handler registration ONLY if
>   required, tests/report. **No server boot, gate-64 rotation/auth,
>   gate-65 listener, gate-66 email, generated/OpenAPI/authz-core/
>   config/migration edits expected.** Tests written, NOT executed.
>   **Correction 21:53 (ledger self-repair):** the waits list had
>   landed OUT OF ORDER (guarded appends anchored on item-60's tail
>   placed 63–66 BEFORE 61/62); the 63–66 block was moved VERBATIM to
>   follow 62 this pass — no content lines changed, counts re-verified.
>   **Chain correction 21:54: `0060_agent_token_expiry.sql`
>   (gate 64) landed after this entry's 59-file audit — chain now 60
>   files unique contiguous 0001–0060, next free 0061 by claim-time
>   re-audit; the 0059 record above stays as dated history. Gate 64's
>   claim is header-clean but NOT yet mirrored in
>   `migration-coordination.md` — owed with its report.**
>   **Boot-ownership UPDATE:** gate 62's `boot.rs` work is COMPLETE
>   (verified wired) ⇒ gate 64's boot exclusion is RELEASED (re-read
>   boot.rs first, preserve gate-62 support-dial lines, report edits);
>   gate 66's boot exclusion STANDS unchanged.
>   **UPDATE 22:06 — GATE 67 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`agent-local-debug-log-bridge.md`, 157 lines);
>   verified in-tree:** NEW `libredev-agent/src/agent_local_bridge.rs`
>   `AgentLocalBridge` as `DialHandler` fixed to exact `agent-local.v1`
>   — socket path `<state_dir>/agent.sock` decided AT CONSTRUCTION with
>   the same derivation as `LocalApi::new` (verified `:20/:111-112`);
>   request Host/routing bytes NEVER consulted (verified `:21`) ⇒ no
>   repointing BY CONSTRUCTION; `agent-local.v1:evil:9999`-style names
>   stay UnknownService. Request contract enforced BEFORE any socket
>   access (verified `:27`): only `GET /api/v0/debug/logs[?…]`
>   HTTP/1.1; non-GET local 405, other paths 404, malformed 400,
>   oversized head 413; forwarded request REBUILT with canonical line +
>   `Connection: close`, no caller headers, no credential; cursor
>   mirrors the actual agent contract (verified `:32-33/:90-94`: one
>   `after` max, percent-decode with literal `+`, unknown keys ignored,
>   RFC3339 required) — invalid ⇒ bridge-local 400, ZERO socket hits.
>   Bounded pass-through constants verified: 16 KiB head / 64 lines /
>   30 s head budget (`:65/:68/:70`), body cap = agent combined max
>   + 1 MiB marker slack (`:86` — agent reader ceiling unchanged;
>   server proxy 12 MiB untouched), 50 s exchange budget under the
>   proxy's 60 s (`:76`); overruns abort honestly, never empty or
>   fabricated 200; `X-LibreDev-Logs-Truncated` + `# libredev-debuglogs`
>   markers forwarded VERBATIM (verified `:45`); peer-death watcher
>   races the body pump (verified `:47/:162-163`) so cancel/reconnect/
>   epoch teardown closes the local socket promptly; bridge errors are
>   static strings — no path/credential reflection. Integration:
>   `mesh_attach.rs` RoutingDialHandler gains the local handler with
>   terminal/app routing UNTOUCHED (docs verified `:34-38`, handler
>   import `:72`); `prepare()` builds from `cfg.state_dir`; authorizer
>   code UNCHANGED — agent-local inherits
>   `verify_dial_acceptance_scoped` (identity + live nonce + exact
>   scope + jti consumed at acceptance); `lib.rs` one module line
>   (verified `:22`). **Ledger cross-check: zero `agent_local_bridge`
>   references in server/mesh trees ⇒ 'no mesh/mesh-proto/server
>   changes' claim holds.** NEW `tests/agent_local_debug_log_bridge.
>   rs`: **TEN end-to-end tests COUNTED** on real coordinator/gateway
>   harness (verbatim bridging, cursors, future-cursor header-bearing
>   200, no-repointing, grant enforcement incl. cross-identity/stale-
>   nonce/terminal-grant/replay, honest 503, chunked/truncation
>   transparency, 400/413 bounds, cancellation + epoch stop, terminal/
>   app regression) + inline pure-contract unit tests — **ALL WRITTEN,
>   NOT EXECUTED; lane ran rustfmt parse/format on four touched files,
>   NOT compilation (recorded as such).** Required validation (exact
>   list in report): `cargo test -p libredev-agent --test
>   agent_local_debug_log_bridge`; `cargo test -p libredev-agent --lib
>   agent_local_bridge::bridge_contract_tests`; mesh_attach/
>   agent_debug_logs/dial regressions; clippy `-D warnings`; `cargo fmt
>   --check`; real mesh+socket smoke. **No new control-plane route/
>   migration/OpenAPI path beyond gate 58's +1/+1; internal mesh/
>   runtime behavior only. The main upstream-400/405⇒sanitized-503
>   ruling (recorded at gate 62) stands UNCHANGED.**
>   **JOINT 57/58/62/67 STATUS (22:06): the code path is now
>   present END-TO-END (agent writer/reader → local route → mesh bridge
>   → server proxy → CLI), but the FAMILY STAYS NOT CLEARED pending the
>   actual contract/diff review — exclusive cursor, chronological
>   bytes, marker vocabulary, local 100 MiB + 1 MiB slack vs proxy
>   12 MiB, 50 s vs 60 s budgets, error mapping, cancellation — and
>   ALL tests across the four gates executing green.**
> - **Dotfiles lifecycle-ingestion lane — WRITE-ONLY lane ACTIVE,
>   report pending as of 21:34:**
>   1. **`reports/dotfiles-lifecycle-ingestion.md` (gate 59)** —
>      implements gate 56's CLI-lifecycle-ingestion handoff: until valid
>      ingestion arrives the projection stays honestly `never`; PREFERS
>      extending the EXISTING authenticated agent metadata/report path
>      rather than weakening PUT (verified clean baseline: no dotfiles/
>      lifecycle references in `libredev-agent/src/metadata.rs` today).
>      **Owner derived ONLY from the authenticated agent's workspace/
>      build ownership — never a caller-supplied user id;** repository/
>      branch binding must prevent stale state overwriting changed
>      configuration; required: status/RFC3339 validation, transactional
>      monotonic/replay protection, success/failure coexistence, bounded
>      state/body/collections/errors, credential redaction, recognized
>      install-script allowlist, `.bak` preservation, older-agent/no-
>      state honesty. **Server still NEVER clones/symlinks/executes;
>      existing GET/PUT semantics + personal RBAC/PAT ceilings
>      unchanged.** **No migration expected** — 0058 already carries the
>      columns (CHECK list verified). Route/DTO impact UNDECIDED until
>      actual diffs: extending existing agent reporting may be CONTENT-
>      ONLY; no new user route expected. Tests to be written, NOT
>      executed. **Gates 56/59 reviewed JOINTLY at report time.**
>   **UPDATE 21:45 — GATE 59 REPORT FILED: RECEIVED, VALIDATION
>   PENDING (`dotfiles-lifecycle-ingestion.md`); EXACT ROUTE RESOLVED
>   FROM THE ACTUAL ROUTER, not the suffix:**
>   `agents/handlers.rs::agent_api_routes()` (“All agent control routes
>   relative to `/api/v1`”) mounts `/dotfiles-state` under the `/agent`
>   nest (`router.rs:262-264`) ⇒ **full wire path
>   `POST /api/v1/agent/dotfiles-state`, OpenAPI key
>   `/agent/dotfiles-state`, POST only** — an agent-credential-plane
>   operation ON the OpenAPI surface plane (precedent `/agent/stats`
>   `:3206`); absent from `surface.rs` (zero dotfiles hits verified) ⇒
>   **actual +1 path / +1 operation owed-row**, final word at mounted
>   handler + drift probe. Per-route `DefaultBodyLimit` =
>   `MAX_DOTFILES_STATE_BODY_BYTES` (verified `handlers.rs:85-88`, const
>   512 KiB at `agent-api:990`). **Wire contract verified
>   (agent-api-LOCAL plane):** `DotfilesStateRequest` (`:1057`),
>   `DotfilesConflictReport` (`:1037`), `DotfilesLifecycleStatus`
>   (`:1016`), `DotfilesIngestReason`, `DotfilesStateResponse`,
>   credential-redacting `Debug` (`:1076`); per report
>   `deny_unknown_fields` refuses identity/epoch smuggling, strict
>   success|failure vocabulary (never NOT accepted, no coercion), DTO
>   tests — **agent-api-local DTOs are NOT shared OpenAPI schema
>   surface ⇒ no schema delta expected; registry + drift probe have the
>   final word.** Shared plane: `libredev-types/src/dotfiles.rs` gains
>   ONLY the plain const `DOTFILES_RECOGNIZED_INSTALL_SCRIPTS` (`:45`)
>   + purity test (`:305`) mirroring the CLI allowlist (CLI copy
>   untouched) — **const carries no ToSchema ⇒ expected zero schema
>   impact, confirmed via registry/probe, not assumed.** **Server
>   ingestion verified:** NEW `agents/dotfiles.rs` + `mod.rs`
>   registration; owner derives SOLELY from `AuthenticatedAgent →
>   AgentContext::owner_id`, body carries no identity; exact
>   repository+branch equality against stored config; first valid report
>   seeds the row; config-edit mismatches refuse `config_mismatch`;
>   newest-run-wins under `FOR UPDATE` + `ON CONFLICT DO UPDATE …
>   WHERE`; per-column `GREATEST` preserves success/failure history;
>   equal-stamp idempotent replay; 5-minute clock-skew refusal; shared
>   `validate_repository/validate_branch` widened `pub(crate)` (verified
>   `users/dotfiles.rs:145/:178`, re-export `users/mod.rs:38`);
>   install_script projects ONLY canonical allowlist names; `.bak`
>   spelling gate on conflict backups; collection/length bounds;
>   single-line sanitized URL-credential-redacted error/instruction
>   text. **Agent reporter:** NEW `libredev-agent/src/dotfiles.rs`,
>   trait default (verified `api.rs:190`) + `HttpAgentApi` POST, lib.rs
>   module + stop-class spawn beside listenports, `tempfile`
>   dev-dependency (`Cargo.toml:40`); bounded 64 KiB read of
>   `$LIBREDEV_DOTFILES_HOME`/`$HOME/.libredev-dotfiles.json`, honest
>   no-report on absence/never/empty()/junk/oversized/identity-bearing
>   files, report-on-change + periodic refresh. **Tests WRITTEN, NOT
>   EXECUTED** across three crates + NEW `tests/dotfiles_ingest_pg.rs`
>   (owner/workspace scoping, smuggling 400s, config-edit/stale refusals
>   with row-unchanged proofs, history coexistence, redaction, exact
>   nine-key GET compatibility). **No migration added — existing 0058
>   columns reused** (chain still 58 files verified). Gate-56 GET/PUT
>   configuration-only semantics + personal RBAC/PAT ceilings unchanged;
>   status advances ONLY through valid authenticated-agent ingestion,
>   else honestly `never`. **Required validation:** `cargo test -p
>   libredev-agent-api -p libredev-types -p libredev-agent`;
>   `cargo test -p libredev-server --lib agents::dotfiles`; `--test
>   dotfiles_ingest_pg` + `dotfiles_pg` regression with PostgreSQL;
>   clippy/fmt. OpenAPI regeneration/registration handoff remains for
>   the surface owner post-clearance. **JOINT 56/59 REVIEW STAYS OPEN**
>   for owner binding, stale/config-mismatch behavior, redaction, exact
>   GET compatibility.
> - **Template-policy wave (two lanes) — WRITE-ONLY lanes ACTIVE with
>   disjoint file ownership; neither report filed as of 21:39
>   (context: the latest audit's two template-policy findings):**
>   1. **`reports/workspace-cancel-policy-enforcement.md` (gate 60) —
>      enforcement core.** Audit finding VERIFIED at this entry:
>      `templates.allow_user_cancel_jobs` exists since
>      `0001_baseline_core.sql:358` with DEFAULT **true**, yet
>      `builds/mod.rs::cancel_build` (`:724+`) gates on
>      `workspace:update` scope + workspace `Action::Update` then calls
>      `cancel_provisioner_job` WITHOUT ever reading the flag (clean
>      greps of builds/mod.rs) ⇒ `false` is inert. The lane adds a
>      focused template-flag query/policy check in owned build modules
>      while PRESERVING existing credential/PAT/RBAC ceilings,
>      404/403 hiding, and cancellation side-effect ordering. **Required
>      truth-table review:** flag `true` ⇒ currently authorized
>      cancellation unchanged; `false` ⇒ denies non-owner running-job
>      cancellation despite workspace-update; legitimate owner/
>      owner-role override and the pending-job exception must be
>      EXPLICIT + tested; cross-org isolation + PAT/scope ceilings
>      remain; **the flag must never grant permission alone.** Owns:
>      builds/mod.rs cancellation integration, NEW focused
>      `builds/cancel_policy.rs`/registration (if useful), owned
>      build-store helpers, NEW `workspace_cancel_policy_pg` tests +
>      report. **Does NOT edit template store/DTO/client/Svelte.** No
>      route, schema, or migration change expected from enforcement
>      itself — verify the actual diff.
>      **UPDATE 21:46 — GATE 60 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, **NOT CLEARED** (`workspace-cancel-policy-
>   enforcement.md`); verified in-tree:** NEW `builds/cancel_policy.rs`
>   is currently the column's ONLY consumer — `CancelActorFacts`
>   identity-derived workspace-owner/owner-role facts (`:76`), pure
>   `decide_running_job` (`:124`), focused `fetch_allow_user_cancel_jobs`
>   by template id **intentionally without a `deleted_at` filter** (soft-
>   deleted templates still govern — verified deliberate `:55`),
>   `enforce_cancel_policy` with the explicit pending exception, **six
>   pure unit tests (count verified)**. `builds/mod.rs`: minimal
>   `pub(crate) mod` registration (`:25`) + ONE call in `cancel_build`
>   between the expect_status check and `cancel_provisioner_job` (`:774`)
>   — **the last gate before mutation**; existing scope gate, 404/403
>   hiding, 409 state machine, and primitive all unchanged. **Implemented
>   truth table:** pending ⇒ allow WITHOUT reading the flag; running +
>   flag true ⇒ allow existing ceiling holder; running + false ⇒ allow
>   **workspace owner OR owner-role**, else 403 naming the override;
>   missing template ⇒ 503, NEVER a default; storage errors propagate;
>   every denial precedes `cancel_provisioner_job` with zero side
>   effects. NEW `tests/workspace_cancel_policy_pg.rs`: **8 PostgreSQL
>   tests (count verified)** — flag-true non-owner running allow;
>   flag-false explicit-workspace-update non-owner 403 with byte-
>   identical job / no `canceled_at` / no canceling; workspace-owner and
>   owner-role overrides; pending exception under false; cross-org/
>   ungranted 404 and read-granted 403 under both flags; real minted PAT
>   scope + resource allow-list ceiling/success; stored-column
>   false↔true flipping and NOT NULL honesty. **ALL TESTS WRITTEN, NOT
>   EXECUTED**; required: `cargo test -p libredev-server` incl. the new
>   suite + `job_control_pg`, fmt + pedantic clippy. **OPEN POLICY
>   REVIEW (recorded, not silently accepted): the lane INTENTIONALLY
>   WIDENED Coder's owner-role-only override to also include the
>   workspace owner — this was NOT main-agent approved; gate 63 must re-
>   evaluate against Coder parity and update code/tests/docs if needed.**
>   Existing terminal 400-vs-LibreDev-409 difference documented and
>   unchanged; the new standard 403 envelope on the existing route needs
>   surface-docs review — **no route/schema change expected**. Denied-
>   cancel audit-event policy remains a review handoff. **CRITICAL BYPASS
>   CONFIRMED BY THIS LEDGER: report lines 161-170 are accurate —
>   generic `POST|PATCH /provisioner-jobs/{job}/cancel`
>   (`provisioners/jobs.rs:184-220`) calls `cancel_job_guard` +
>   `cancel_provisioner_job` (`:219-220` in-file) WITHOUT template policy
>   and can target `workspace_build` ⇒ **GATE 60 STAYS OPEN for gate 63**
>   and the joint review with gate 61's management writes to the SAME
>   live `templates` column.
>      **UPDATE 21:54: both recorded holds RESOLVED IN CODE by gate 63
>   (validation still owed): (a) owner-role-only parity revert lands the
>   approved truth table — see gate 63 entry; (b) the generic
>   `/provisioner-jobs/{job}/cancel` bypass now passes through the
>   shared policy strictly before mutation. Gate 60's open state is
>   narrowed to: all validation executed + joint 60/61/63/68 review +
>   gate 68's second ceiling.**
>   **NEW GATE 63 DISPATCHED —
>   `reports/workspace-cancel-policy-store-enforcement.md` (ACTIVE,
>   report pending):** WRITE-ONLY lane inspects EVERY user/internal
>   cancellation path and closes the generic `workspace_build` bypass at
>   the authoritative shared policy/store boundary while PRESERVING other
>   job kinds and internal timeout/reaper/system cancellation through an
>   EXPLICIT trusted path; RBAC/PAT ceilings, hiding, terminal 409, and
>   no-side-effect denial preserved. Identity derives from AUTHORITATIVE
>   job/workspace rows. Pending exception, flag true/false, missing-
>   template fail-closed, and storage honesty remain. It must also review
>   the UNAPPROVED workspace-owner override against Coder owner-role-only
>   parity and align code/tests/docs unless authoritative LibreDev policy
>   explicitly requires otherwise — any remaining deviation recorded
>   PROMINENTLY. Owns: `provisioners/jobs.rs`, directly related
>   cancellation/store modules, `builds/cancel_policy.rs`/minimal
>   `builds/mod.rs` sharing, focused tests, report. **No new route,
>   migration, generated-file, OpenAPI, authz-core, boot, or config edits
>   expected.** Tests written, NOT executed. **Joint review with gates
>   60/61 required.**
>      **UPDATE 21:54 — GATE 63 REPORT FILED: RECEIVED, VALIDATION
>   PENDING (`workspace-cancel-policy-store-enforcement.md`; gate-60
>   report AMENDED in place — truth-table row, test 3, handoffs 1-2
>   marked resolved, verified at report `:36/:50-53/:129/:150`);
>   verified in-tree:** generic `provisioners/jobs.rs::cancel` now
>   calls shared `cancel_policy::enforce_provisioner_job_cancel_policy`
>   (verified `jobs.rs:244` call, `cancel_policy.rs:300` definition)
>   **strictly between the terminal-409 guard and
>   `cancel_provisioner_job`** — order RBAC 404/403 split ⇒ 409 ⇒
>   policy ⇒ mutation ⇒ audit; denials and fail-closed 503s stamp no
>   `canceled_at`, notify no daemon, write no audit row (explicit
>   in-file comment verified); non-`workspace_build` kinds return
>   BEFORE any read, byte-identical (`cancel_policy.rs:30`); `templates/
>   control.rs` import/dry-run queries stay job-type-filtered and
>   untouched. New policy fn: kind-skip ⇒ explicit pending exception ⇒
>   authoritative `workspace_builds JOIN workspaces` identity keyed by
>   the PATH-PINNED job id, never caller ⇒ shared
>   `fetch_allow_user_cancel_jobs` + `decide_running_job`; unresolvable
>   build row fails closed 503, never defaults (`:45/:71`).
>   **`CancelActorFacts::may_override` REVERTED to OWNER-ROLE ONLY for
>   Coder parity on BOTH surfaces (verified `:66-67/:138`) — gate 60's
>   unapproved workspace-owner widening is RESOLVED IN CODE;
>   `is_workspace_owner` retained only as honest log fact; unit tests
>   updated in lockstep. This supplies gate 61's final truth table:
>   management-lane 'non-owner' prose is SUPERSEDED by the explicit
>   owner-role rule.** `tests/workspace_cancel_policy_pg.rs`: mounts
>   `provisioners::routes()` (verified `:248`); owner-override
>   expectation flipped to parity; **NINE generic-route tests added —
>   file now 17 tokio tests counted by this ledger (8+9, consistent)**:
>   flag-true preserved, flag-false zero-side-effect denial + pre-
>   policy 409, owner-denied/admin-allowed, pending exception,
>   visibility split under both flags, PAT ceilings incl. resource-pin
>   foreign 404 / 403-then-200 exact pin, import-kind unchanged,
>   orphan-build fail-closed. `provisioner_jobs_api_pg.rs` bare
>   `workspace_build` queue-row fixtures repaired to policy-consistent
>   whole rows (verified `seed_job` `claimed` marker) so claimed-job
>   cancel cannot fail closed incorrectly. **ALL tests written, NOT
>   EXECUTED; standalone rustfmt edition-2024 PARSE-ONLY on touched
>   files.** Required: `cargo test -p libredev-server` incl.
>   `workspace_cancel_policy_pg`, `provisioner_jobs_api_pg`,
>   `job_control_pg`, `templates_control_pg` + fmt/clippy.
>   **MAIN SIGN-OFF DECISIONS (recorded, dated 21:54):**
>   1. **PENDING EXCEPTION on both surfaces ACCEPTED** as the intended,
>      previously requested design difference (pending unclaimed jobs
>      have no started provider work); the one-line removal remains
>      documented if policy ever changes — **do NOT dispatch a
>      duplicate fix.**
>   2. Existing terminal-409 shape, fail-closed 503-vs-500 mapping, and
>      response-message wording **ACCEPTED as pre-existing compatibility
>      contracts for this wave — no change lane.**
>   3. **NOT ACCEPTED:** the generic ceiling remaining only
>      `provisioner_job` update while Coder additionally requires
>      workspace update ⇒ **GATE 68 DISPATCHED to close it.**
>   **NEW GATE 68 DISPATCHED — `reports/workspace-cancel-generic-
>   ceiling.md` (ACTIVE, report pending, qwen):** user-facing generic
>   `workspace_build` cancellation must require BOTH the existing
>   `provisioner_job` update AND authoritative PARENT WORKSPACE update
>   before policy/mutation, parent derived from the path-pinned job/
>   build row; preserve the generic credential/PAT ceiling and intersect
>   applicable workspace scope/resource allowlist; document the exact
>   credential-literal decision from current contracts/Coder behavior.
>   Non-workspace kinds byte-identical; trusted internal reaper/system
>   paths unchanged; `templates/control.rs` untouched. Preserve 404/403
>   hiding, terminal 409, the ACCEPTED pending exception, flag true/
>   false, owner-role-only override, fail-closed 503, zero-side-effect
>   denial. Owns `provisioners/jobs.rs`, directly related auth/query
>   helpers, minimal shared policy only if required, focused test
>   extensions/report. **No generated/OpenAPI/authz-core/boot/config/
>   migration or gates 64-67 file edits expected.** Tests: generic-job-
>   update-without-workspace-update denial, both ceilings, scope/
>   resource intersections, owner-role rule, pending after ceilings,
>   foreign/hiding, 409, orphan honesty, other kinds/internal paths —
>   written, NOT executed. **Joint FINAL review gates 60/61/63/68
>   required.** Chain re-audited at this entry: 60 files, unique
>   contiguous 0001-0060, zero duplicates ⇒ next free 0061 by fresh
>   claim-time re-audit only.
>      **UPDATE 22:05 — GATE 68 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`workspace-cancel-generic-ceiling.md`, 198
>   lines); dual-ceiling enforcement verified in-tree (record at waits
>   68). **JOINT STATUS 60/61/63/68:** the main-rejected single-ceiling
>   gap is now CLOSED IN CODE; gates 60/61/63 keep their dated
>   postures (holds resolved in code, truth table settled, wording
>   superseded) but **the entire cancellation family is NOT cleared**
>   until the joint review of the actual diffs (owner-role-only truth
>   table, gate-61 management wording, enforcement order) lands AND all
>   written tests execute green. MAIN ACCEPTANCES extended this pass:
>   fail-closed 503 now covering PENDING ORPHANS (no authoritative
>   parent/policy resolvable ⇒ no mutation) is an honesty invariant —
>   accepted, no duplicate fix lane; terminal-409 ordering remains
>   accepted compatibility; any new standard-403 envelope on the
>   generic route is existing-route behavior for surface-docs review;
>   **no new route/schema/migration expected.**
>   2. **`reports/template-lifecycle-policy-management.md` (gate 61) —
>      management surface.** Audit baseline VERIFIED: timing columns
>      `failure_ttl_ms`/`dormant_after_ms`/`auto_delete_when_dormant_ms`
>      /`activity_bump_ms` (`0001_baseline_core.sql:351-354`, bump
>      default 3600000) exist and ARE consumed by the scheduler
>      (`scheduler/runner.rs:311-324/:395-403` verified) and activity
>      bump (`workspaces/usage.rs:230-266` verified), while
>      templates/store.rs + create/schedule + shared DTOs OMIT them
>      (clean greps). The lane adds optional non-negative timing fields
>      with **explicit zero-means-disabled + omitted/sparse-null
>      semantics**, default-true allow-flag compatibility, transactional
>      SPARSE updates with existing audit/outbox behavior, a typed Rust
>      client (NEW `template_policies.rs` + minimal registration), and
>      accessible Svelte template settings/schedule controls with
>      zero-disabled help + query invalidation. It **must explicitly
>      define and test whether changes propagate to EXISTING workspaces
>      or only NEW ones, including dormant/failed cases — no silent
>      assumption.** Reuses existing routes; invents NO management
>      endpoints. Owns: templates/store.rs, related handlers/scheduling,
>      `libredev-types` templates.rs/template_extra.rs, the client
>      module, Svelte/tests/report; **does NOT edit build-cancellation
>      enforcement.**
>   Expected surface: **CONTENT-ONLY** on existing template/create/
>   update/schedule operations + shared schemas; exact fields/
>   registration/counts decided ONLY from actual handlers, the registry,
>   and the machine drift probe. **Zero new paths/operations and zero
>   migrations are expected, NOT assumed** (chain re-audited at this
>   entry: 58 files, unique contiguous 0001–0058, zero duplicates; next
>   free 0059 only after a fresh claim-time re-audit). Gates 60/61 are
>   reviewed **JOINTLY** when both reports land: flag truth-table
>   compatibility, default true, sparse-update semantics, and
>   enforcement-versus-management test coverage. **Distinction recorded
>   from the old form-input-only handoff** (`lifecycle-automation-
>   notifications-lane.md:116-119` — verified: it deferred UI because
>   the settings form exposed NO lifecycle gate inputs, server-side
>   validation alone being authoritative); **server and Rust API
>   contracts are now assigned to gates 60/61.**
>      **UPDATE 21:51 — GATE 61 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`template-lifecycle-policy-management.md`);
>   independently verified:** **NO migration — none added and none
>   needed:** all five columns pre-exist at `0001_baseline_core.sql:
>   351-358` (timings default 0/0/0/3600000, `allow_user_cancel_
>   jobs` default true — verified at this entry's chain re-audit: 58
>   files, unique contiguous 0001–0058 ⇒ next free 0059 only by fresh
>   claim-time re-audit). **Propagation DECISION documented + pinned
>   (not assumed):** scheduler sweeps and usage pings JOIN the template
>   live (`scheduler/runner.rs`, `workspaces/usage.rs` — both verified
>   at gate-60/61 dispatch), so writes apply to EXISTING workspaces at
>   next evaluation; nothing is copied per workspace. Honest caveats
>   recorded: dormancy is ONE-WAY; zeroing `auto_delete_when_dormant_ms`
>   stops future deletions but the deletion instant is a point of no
>   return. **Server verified in-tree:** `templates/store.rs` record/
>   new/patch fields + columns + INSERT + COALESCE UPDATE + in-memory
>   parity + schema-default constants + four unit tests (field presence
>   verified `:61-78`; file carries 7 `#[test]` incl. pre-existing);
>   `templates/handlers.rs` strict create keys, present-key
>   non-negative validation (verified `:586`), create-audit snapshot
>   coverage; `templates/lifecycle.rs` PATCH validation + sparse
>   mapping (`:311`), error message enumerates ALL SEVEN lifecycle
>   knobs (`:339` verified), snapshot extended, `with_template_ttl_diff`
>   generalized (`:421`); `workspaces/scheduling.rs` schedule view/PUT
>   gains five keys through a ROUTE-LOCAL point read (`:744/:758`
>   verified) — hot shared `TemplateRow` in `workspaces/store.rs`
>   deliberately untouched (policy-free by design, per handoff).
>   **`tests/templates_lifecycle_pg.rs`: the FOUR new lane tests
>   verified by exact name** — `create_applies_schema_defaults_keeps_
>   explicit_zero_and_refuses_negatives` (`:2384`),
>   `sparse_policy_patch_keeps_omitted_values_and_audits_only_changes`
>   (`:2497`), `schedule_contract_reads_merges_and_refuses_lifecycle_
>   policies` (`:2582`), `lifecycle_policies_live_on_the_template_and_
>   reach_existing_workspaces` (`:2635`) incl. auto-delete gate flip —
>   **written, NOT executed** (honest note: file holds 21 tokio tests
>   total; the remainder belong to other lanes; file untracked like all
>   lane work). Shared types `templates.rs`/`template_extra.rs` carry
>   **tolerant rollout semantics: absent ≠ disabled; 0/false are real
>   facts** + wire-contract tests (31/10 field matches counted). NEW
>   `libredev-client/src/template_policies.rs` + one-line registration
>   (verified `lib.rs:53`) — sparse `TemplatePolicyPatch`, policy
>   projection, typed PATCH + schedule-PUT methods, wiremock tests;
>   existing schedule wire tests fixed for the new required keys. Site:
>   API types/templateKeys.schedule/query options, NEW pure
>   `template-policies.ts` (+test) seed/validate/sparse-diff/zero-
>   disabled-help, Lifecycle policies card with loading/error/empty/
>   pending/success states, single `templateKeys.all` invalidation,
>   route-level contract test. **ALL tests WRITTEN, NOT EXECUTED.
>   Required validation (exact, from report :159-161, re-run when the
>   tree compiles): `cargo test -p libredev-types`; `cargo test -p
>   libredev-client`; `cargo test -p libredev-server --test
>   templates_lifecycle_pg`; `pnpm -C site test -- template-policies
>   settings/route` — plus standing fmt/clippy obligations.**
>   **Content-only regen handoff recorded (report :166-171):** added
>   properties `Template`/`CreateTemplateRequest`/
>   `UpdateTemplateRequest` (+5 each), `TemplateScheduleView` (+5
>   required), `UpdateTemplateScheduleRequest` (+5 optional); NO route
>   changes ⇒ route inventory untouched; `openapi.json`/`types.gen.ts`/
>   inventory snapshots regeneration owed ONLY after clearance.
>   **JOINT-REVIEW FLAG (explicit, not silently accepted):** the
>   report's enforcement handoff wording (`:174`) — restricts only
>   *non-owner cancellation of running jobs* — is **NOT sufficient to
>   resolve gate 60's workspace-owner widening versus Coder's owner-
>   role-only behavior**. Gate 63 is actively reviewing/aligning that
>   policy; **gates 60/61/63 MUST reconcile the 'non-owner' terminology
>   and the final override truth table** rather than ship contradictory
>   semantics. Management writes DO hit the same live `templates`
>   column enforcement reads per-request (verified same stored column;
>   PATCH audit key `allow_user_cancel_jobs` recorded). **Gate 61
>   STAYS OPEN** for handler/registry/drift-probe review + all
>   validation; joint 60/61/63 review stands.
>      **UPDATE 21:54: gate 63's owner-role-only revert is the FINAL
>   truth table — the enforcement-handoff wording above ('non-owner')
>   is SUPERSEDED by that explicit rule; management writes already hit
>   the same live column read per request. Joint review is now
>   60/61/63/68; schema counts still from handlers + registry + probe
>   only.**
> - **Security-hardening wave (three lanes) — WRITE-ONLY lanes ACTIVE,
>   none filed as of 21:50; ownership is disjoint and boot.rs
>   belongs to gate 62 — NO lane here may touch it:**
>   1. **`reports/agent-credential-lifecycle.md` (gate 64, qwen)** —
>      workspace-agent rotation/retirement exclusion + the INERT
>      `agent.token_ttl`/`disconnect_grace` config (`token_ttl` key
>      existence verified `libredev-config:1396`). Must count
>      `workspace_agents` in sequence retirement; propagate the durable
>      token_hash ring to AgentService/projector/minting and RE-HASH
>      live rows before old material clears; enforce grace old-token
>      refusal/replacement success, token TTL in `AuthenticatedAgent`/
>      rotation, disconnect grace in status/ghost reaping with explicit-
>      close/never-connected behavior and HA/restart safety. Owns authn/
>      rotation store/service, server agent auth/keyring/minting/service/
>      projector, builds/store status, realtime/stream, scheduler/
>      membership, focused tests/report. **MUST NOT edit `boot.rs`
>      (gate 62 owns it) and OWES the exact minimal ring/service/
>      projector/TTL/grace boot-wiring handoff.** No gate-57 runtime,
>      gate-62 mesh, or gate-66 email files. Expiry migration OPTIONAL
>      only after fresh prefix re-audit; coordinate any gate-66
>      migration via first-claimer actual-prefix record with the other
>      lane taking the next free slot (chain last known 0001–0058/next
>      0059 — re-audited at this entry, never assume).
>      **UPDATE 22:04 — GATE 64 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, **NOT CLEARED** (`agent-credential-lifecycle.
>   md`, 254 lines); implementation verified (durable ring, SQL union,
>   TTL/grace wiring, 5 PG tests — full record at waits 64). The boot
>   wiring handoff LANDED with gate 62's support-dial lines preserved.
>   **OPEN EVIDENCE CONTRADICTION (ledger-verified, see waits 64):
>   report :212-216 + `agent_credentials_pg.rs:588-599` prove original
>   tokens STILL VERIFY post-retirement while report :230-232 claims
>   they FAIL after retirement and 'pg test 3 pins both directions'.
>   Gate 64 must not clear on this; GATE 73 dispatched to the same
>   owner to reconcile sequence-versus-secret semantics with honest
>   evidence.**
>      **UPDATE 22:07: gate 73 RECONCILIATION LANDED —
>   contradiction resolved (invariant bullet corrected, test 3 exoner-
>   ated, new dual-handle `deletes_at` gate verified); family posture
>   unchanged: NOT CLEARED pending main review of three documented
>   proof gaps + full test execution (waits 64/73).**
>   2. **`reports/http-canonicalization-timeouts.md` (gate 65, nano)**
>      — enforce the EXISTING `redirect_to_access_url` + `tls.
>      redirect_http_to_https` plus HTTP read/write/idle timeouts: outer
>      exact access_url host/scheme canonicalization with trusted-proxy
>      handling (cross-check gate 44's `ProxyTrust`) and health/mesh/
>      relay/wildcard-app/WebSocket exceptions; **no forwarded-host open
>      redirect**; redirect-only plain-HTTP listener if dual stack
>      required; PRESERVE TLS cert/ALPN/client-auth/shutdown (cross-
>      check gate 45's acceptor floors). Selective header/body/write/
>      idle deadlines with SSE/WebSocket/upload/long-stream protections
>      or EXPLICIT boot refusal for unsupported keys — never inert
>      config. Owns `server/src/lib.rs`, NEW focused middleware/timeout
>      modules, directly related CLI listener construction only if
>      required, tests/report. No boot.rs (gate 62), rotation/agent/
>      email files, generated/OpenAPI/authz-core, or config unless
>      strict validation is reported. No route/migration expected.
>      Tests: hostile Host/forwarded host, schemes, exceptions, slow
>      clients, healthy realtime on plain+TLS — written, NOT executed.
>      **UPDATE 22:03 — GATE 65 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, **TRAILER HANDOFF EXPLICITLY OPEN**
>   (`http-canonicalization-timeouts.md`); implementation verified
>   in-tree (canonicalization/timeouts middleware exist; policy
>   projected at `router.rs:55`; `HttpTimeouts::from_config` at
>   `lib.rs:831`; `serve_with_redirect_listener` `lib.rs:722` + CLI
>   wiring `:4577/:4605`). **OPEN BLOCKER: the dependency-free
>   data-stream deadline wrapper does NOT propagate HTTP trailers
>   (report :107-109/:166-167) and no in-code caveat marker exists in
>   `timeouts.rs` (ledger-checked) — needs a trailer-preserving
>   implementation or explicit main-agent acceptance; gate CANNOT be
>   cleared on this point. Full verified record at waits 65.**
>   3. **`reports/verified-email-change-revocation.md` (gate 66, nano)**
>      — remove email from ordinary self-service PATCH; add an owner-
>      authorized, recently-reauthenticated verified-email workflow:
>      normalized/unique address, bounded expiring single-use HASHED
>      new-address challenge, resend throttling, honest unconfigured-
>      delivery failure, and ATOMIC verified email change + target
>      credential revocation + audit/outbox. Defines delegated-admin
>      authority/reauth and subsequent recovery behavior; preserves
>      break-glass and unchanged-email login/recovery. Owns
>      `backfill/users.rs`, `users/users_handlers.rs`, related authn/
>      handlers recovery, NEW focused email challenge/store modules,
>      required DTO/client/Svelte/tests/report. **DO NOT edit authn/
>      rotation files (gate 64) or boot.rs (gate 62)**; reuse existing
>      revocation primitives or a new focused module, leaving a precise
>      handoff if atomic integration requires otherwise. Pending-state
>      migration optional only after fresh re-audit + contention
>      coordination with gate 64. **Route/DTO/migration impact
>      UNDECIDED until actual diffs — no content-only assumption here;
>      this lane plausibly carries a real surface delta; counts from
>      mounted handlers + drift probe.** Tests written, NOT executed.
>      **UPDATE 22:02 — GATE 66 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`verified-email-change-revocation.md`); the
>   anticipated real surface delta CONFIRMED: three routes mounted —
>   verified `users/mod.rs:81-88` `put(email_change::start)
>   .post(email_change::confirm)` on `/users/{user}/email-change` +
>   `post(email_change::resend)` on the `/resend` path => expected
>   **+2 paths / +3 operations**, final handler + drift-probe
>   confirmation; start/resend 202 with only challenge_id/expires_at,
>   confirm 204, plaintext challenge only by email, Debug redacts.
>   Full verified record at waits 66.
> **Correction 21:51 (ledger self-repair):** four stray
> leading `"` characters that had fused to wave-block quote lines
> (`"> …`, insertion artifacts from the dotfiles/template-policy/
> security additions at the shared anchor) were stripped this pass;
> the only remaining line-start `"` is legitimate prose (the
> `"123 → 144 / 12 content diffs"` continuation) and was preserved.
> No content lines were lost — counts re-verified after repair.
> - **Lifecycle/devcontainer audit wave — FIVE latest-audit findings
>   dispatched as FOUR WRITE-ONLY lanes (gate 69 intentionally COMBINES
>   the suspended-owner autostop + autostart-aware-TTL findings); none
>   filed as of 22:02:**
>   1. **`reports/scheduler-suspension-autostart-ttl.md` (gate 69,
>      nano)** — adds an `owner_suspended` snapshot fact + candidate
>      disjunct and immediate stop for a succeeded start build WITHOUT
>      a deadline; preserves failed/dormant exclusions; `lock_autostop`
>      interaction explicitly DECIDED + tested, not assumed. Creates
>      ONE shared deadline-target calculation for `builds/enqueue.rs` +
>      `workspaces/usage.rs` selecting workspace/template TTL by
>      `allow_user_autostop`, the next allowed autostart via the
>      EXISTING timezone/block-day policy, next-autostart+TTL only on
>      the appropriate crossing, monotonicity + max_deadline honored.
>      Owns scheduler/rules.rs/runner.rs, builds/enqueue.rs,
>      workspaces/usage.rs, NEW shared deadline module/tests/report.
>      **No public route/migration expected**; no gates 64/65/67/68 or
>      70/71 files. Tests written, NOT executed.
>      **UPDATE 22:07 — GATE 69 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`scheduler-suspension-autostart-ttl.md`, 99
>   lines); verified in-tree (waits 69 carries the full record):
>   `owner_suspended` snapshot fact + immediate-stop disjunct
>   (`scheduler/rules.rs:197/:261`), and the NEW shared
>   `workspaces/deadline.rs` verified called IDENTICALLY from initial
>   enqueue (`builds/enqueue.rs:269-272` `load_policy_tx` +
>   `initial_deadline_target`) and activity usage
>   (`workspaces/usage.rs:234-239` `load_policy_tx` +
>   `activity_deadline_target`) — the no-drift requirement holds BY
>   SHARED FUNCTION, not by duplicated logic.
>   **MAIN COORDINATION ACCEPTANCE (dated decision, 22:07):
>   SUSPENSION OVERRIDES `lock_autostop` as a deliberate SECURITY
>   measure — per the report's justification (:22-23) Coder's
>   suspended-owner rule is unconditional with no lock gate, so a
>   suspended owner's started workspace stops immediately even when
>   locked, while ordinary deadline stops + reminders remain locked;
>   the interaction is test-pinned — **ACCEPTED; no duplicate fix
>   lane.** No public route/migration expected — actual diff verified
>   zero route/migration files touched.
>   2. **`reports/configssh-workspace-shape.md` (gate 70, nano)** —
>      audit finding VERIFIED by this ledger: `configssh.rs:180/:186`
>      reads a NONEXISTENT top-level `row["agents"]`. Lane parses the
>      ACTUAL `items[].latest_build.resources[].agents[]` from the
>      mounted WorkspaceView; emits validated root+child
>      `agent.workspace.owner` hostnames + correct `agent_count`;
>      preserves stopped-workspace fallback through the most recent
>      SUCCESSFUL start's resources using BOUNDED existing client
>      queries; wildcard/no-wildcard/ambiguity/empty/error behavior
>      pinned. Owns `configssh.rs` + directly related CLI query/client
>      helpers only if required + real-shape fixtures/tests/report.
>      **DO NOT edit `cli/ssh.rs`/`portforward.rs`/`lib.rs` or Svelte
>      (gate 71 owns those)**; document the resolver handoff if needed.
>      No server route/migration/generated edits.
>      **UPDATE 22:08 — GATE 70 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`configssh-workspace-shape.md`, 66 lines); the
>   ledger-verified phantom read is GONE — `configssh.rs` now reads
>   the mounted `Page.items[].latest_build.resources[].agents[]`
>   (verified `start_agent_roster` `:204-209`, nested `resource.get(
>   "agents")` `:225`) and a unit test PINS 'agents are nested,
>   not top-level' (`:1230`). Full record at waits 70; **joint 70/71
>   contract review remains OPEN** — the shared `agentresolve.rs` is
>   active mid-edit by gate 71 (retain-all-children verified `:8-10`,
>   `ssh.rs` consumes it `:30`); a transient mid-edit state is NOT a
>   new gap.
>   3. **`reports/devcontainer-child-agent-workflows.md` (gate 71,
>      qwen)** — audit baseline VERIFIED: `ports-panel.svelte:42`
>      `rootAgents = agents.filter(a => !a.parent_id)` is today's sole
>      usable set. Shared CLI resolver RETAINS all latest-build agents
>      including `parent_id` children for explicit SSH/TCP child
>      name/ID selection — grouping/default explanations/ambiguity
>      INSTEAD of filtering children; root defaults preserved; server
>      connect/scope/template caps keep enforcing. Svelte ports-panel:
>      accessible child SSH/port-forward/share controls with ready/
>      loading/error/empty states + existing child terminals. Owns
>      `cli/ssh.rs`/`portforward.rs`, NEW resolver + minimal `cli/
>      lib.rs` registration, `ports-panel.svelte`/
>      `agent-devcontainers.svelte`/direct site tests/report. **DO NOT
>      edit `configssh.rs` (gate 70), scheduler (69), `devcontainers/
>      mod.rs` (72), generated/OpenAPI/authz-core/boot/config/
>      migrations.** Supplies the resolver-shape JOINT NOTE to gate 70.
>      Tests written, NOT executed.
>      **UPDATE 22:10 — GATE 71 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`devcontainer-child-agent-workflows.md`, 187
>   lines); verified in-tree (full record at waits 71): NEW
>   `cli/agentresolve.rs` RETAINS all latest-build agents
>   (`:8-10`, gate-70 joint-contract note `:23-28`), `ssh.rs`/
>   `portforward.rs` delegate to it, site child controls landed. The
>   resolver-shape joint note to gate 70 LANDED and configssh emission
>   MATCHES ⇒ no configssh edit required. **JOINT 70/71 STATUS:
>   contract alignment recorded both sides; final actual-diff/contract
>   review STAYS OPEN** pending validation + gate 74. Out-of-scope
>   display heuristic (`vscode_display_app_url` root-count in `lib.rs`)
>   intentionally UNCHANGED — display-only, not a connect path —
>   recorded, no fix lane. **CRITICAL HANDOFF FOUND + LEDGER-VERIFIED
>   VERBATIM: `diagnostics.rs:261-267` and `support_bundle.rs:392-398`
>   STILL discard non-empty `parent_id` before selection/diagnostic
>   tables ⇒ GATE 74 DISPATCHED (waits 74, report
>   `diagnostics-support-bundle-child-agents.md` pending).**
>   4. **`reports/devcontainer-watch-reauthorization.md` (gate 72,
>      nano)** — audit finding CONSISTENT with the tree: the SSE watch
>      authorizes ONLY at opening (`watch_target`; file docs verified —
>      the stream keeps the parent's authorized half) and can emit
>      full DTOs for up to 300 polls AFTER read/PAT revocation. Carry
>      AuthContext/Authorizer/credential scope/original workspace
>      resource into the pump; **EVERY poll re-resolves the parent and
>      rechecks read BEFORE list_by_parent/read/emission.** Close the
>      EXISTING resync vocabulary on denial/workspace-move/parent-
>      deletion/backend-failure; fresh auth on reconnect; preserve the
>      initial 401/403/hiding/PAT-ceiling/frame/poll/byte/backpressure
>      contracts and emit NO post-revocation image/folder/status/error
>      DTOs. Owns `devcontainers/mod.rs` + direct store helpers/tests/
>      report; reuse the adjacent `agents/detail.rs` pattern without
>      broad edits. No new route/migration/generated/authz-core/boot/
>      config or gates 69-71 files. Tests written, NOT executed.
>      **UPDATE 22:10 — GATE 72 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`devcontainer-watch-reauthorization.md`, 144
>   lines); per-poll re-authorization verified IN CODE (pump carries
>   authorizer/credential/resource `devcontainers/mod.rs:305/:315/
>   :318`, fresh `Authorizer::from_context` each poll, prior one only
>   a continuity check — report `:34/:47-49`); post-row-read authz
>   gate before ANY DTO emission; shared resync vocabulary closed on
>   denial/move/deletion/backend-failure with `stream-overflow` byte
>   budget; lineage-pinned reads; 300-poll bound explicitly NOT a
>   revocation grace (`:71-73`). Full record at waits 72. NO new
>   route/migration/schema claimed — verify actual diff (resync/byte-
>   budget frames) rather than assuming zero wire impact.**
> - **Organization/target-resolution audit wave — FOUR findings
>   dispatched as THREE WRITE-ONLY qwen lanes with DISJOINT ownership
>   (gate 75 COMBINES the two CLI findings because both edit
>   `cli/lib.rs`); none filed as of 22:32:**
>   1. **`reports/cli-organization-safe-resolution.md` (gate 75)** —
>      BOTH findings ledger-VERIFIED VERBATIM: `find_template_id`
>      (`cli/lib.rs:5038-5053`) GETs `/api/v1/templates` UNFILTERED
>      and takes the FIRST exact-name match with NO configured org;
>      `resolve_workspace_id` (`:2732-2756`) returns any UUID-shaped
>      input AS an ID with zero request/404 fallback and matches bare
>      names across all visible workspaces without `owner=me`. Root
>      cause confirmed at `0001_baseline_core.sql:376`
>      `templates_org_name_active ON templates (organization_id,
>      lower(name))` — duplicate names ARE VALID across orgs. Lane
>      must add ONE shared org-safe template resolver (configured/
>      default org via `resolve_organization_id` `:2908-2915` first,
>      `GET /templates?organization=<id>` on existing scoped support,
>      exactly one case-insensitive match, explicit UUID direct-ID,
>      NEVER cross-org fallback, same scoped lookup after create/409
>      reconciliation `:4862-4888`) and route push/plan (`template.rs:
>      505-519`)/pull (`:93-120`, today org-filters ONLY on multiple
>      matches — accepts a unique wrong-org row)/modify/delete/preset/
>      version through it, replacing the cross-org-gathering resolver
>      `:2706-2711/:2799-2848`; PLUS one shared BOUNDED workspace
>      resolver (explicit owner/name first; bare name `owner=me`;
>      `GET /workspaces?owner=…&name=…&limit=2` with identity
>      verification; UUID-shaped = ID read then NAME RETRY ONLY on
>      404 when the input is a valid workspace name — server allows
>      UUID-shaped names (`workspaces/mod.rs:299-307`); non-404 errors
>      preserved) replacing `support_bundle.rs:278-328`'s duplicated
>      first-bare-match + 40x25/1,000-row scan despite the server's
>      EXACT owner/name filters (`mod.rs:1439-1449`, `store.rs:
>      222-249`). Optional NEW `libredev-client/src/
>      workspace_resolution.rs` + minimal client `lib.rs` ONLY if
>      practical — gate 77 OWNS `endpoints.rs` and possibly client
>      `lib.rs`, so ANY conflict leaves a precise optional SDK
>      handoff instead of concurrent edits. Owns `cli/lib.rs`/
>      `template.rs`/`support_bundle.rs` + NEW resolver modules/tests/
>      report. CLI/client-only; zero server route/migration/OpenAPI
>      change expected — verify actual diff.
>      **UPDATE 16:27 — GATE 75 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, NOT CLEARED (`cli-organization-safe-
>   resolution.md`, 143 lines); ledger-verified in tree: NEW
>   `cli/src/resolution.rs` (private `mod resolution` `lib.rs:18`,
>   13 unit tests counted) with the scoped template resolver — docs
>   + test prove `GET /api/v1/templates?organization=<resolved id>`
>   ONLY (`:272/:482`), and the bounded workspace resolver — one
>   `?owner=…&name=…&limit=2` (`:18/:143`), name-retry gated on the
>   server's own `^[a-z][a-z0-9-]{0,63}$` (`:15/:60`); `lib.rs:2702`
>   thin re-exports with the old unscoped template/workspace paths
>   DELETED; push create/409 carries `organization_id` filters
>   (`:1239/:1271`); support_bundle scan replaced by bounded
>   `get_bytes` + `tokio::time::timeout` with the explicit old-scan
>   comment (`:288`) — >1,000-row named targets now resolve (report
>   `:64/:112`); `client/src/workspace_resolution.rs` public API
>   verified (`is_workspace_name:52`, `split_workspace_reference:64`,
>   `resolve_workspace:84`, `resolve_workspace_id:129`) registered at
>   client `lib.rs:63`; **`endpoints.rs` ZERO diff in git status ⇒
>   gate 75 untouched (77's version intact)**. Full record at waits
>   75. **JOINT 75/76/77 (16:27): all three org-aware lanes
>   are now RECEIVED — the joint review is a single actual-diff/
>   contract read (request-order changes here vs 76's cache identity
>   vs 77's owner-picker migration) + full CLI/client/Svelte test
>   execution. Family still NOT cleared.** Gate 75 has RELEASED the
>   shared CLI/client files (see refined gate-85 dependency at waits
>   85).**
>   2. **`reports/svelte-template-organization-identity.md` (gate 76)**
>      — finding ledger-VERIFIED: `templateByNameQueryOptions`
>      (`site/src/lib/api/queries/templates.ts:61-77`) runs
>      unscoped `listTemplates()` + `items.find` FIRST match and its
>      query key `templateKeys.byName(name)` OMITS org; server list
>      spans member orgs (admins: all) at `templates/handlers.rs:
>      526-544`. Org identity must flow through the query (org ID
>      param or org-qualified segment), into `byName` AND every
>      dependent query key for CACHE ISOLATION, with existing
>      `listTemplates(organization)` + exactly one case-insensitive
>      match, accessible missing/ambiguous/loading/error/empty states,
>      NEVER cross-org fallback. Preserve org identity in template-
>      list (`templates/+page.svelte:84-100`)/workspace-creation link
>      (`workspace/+page.svelte:424`, propagating to
>      `new-workspace:51-76`, `settings:43`, version/docs/insights/
>      variables/prebuild/permission pages) and org switching;
>      ID-based routes unchanged; every mutation keeps its intended
>      template ID. Owns site query/API modules + directly related
>      routes/components/tests/report; frontend-only, zero server/
>      migration/generated/OpenAPI change — any PROVEN server/generated
>      need leaves a handoff instead of editing.
>      **UPDATE 16:21 — GATE 76 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, NOT CLEARED (`svelte-template-organization-
>   identity.md`, 121 lines); ledger-verified: the ONLY remaining
>   `templateByNameQueryOptions(` call site on the lane is the strict
>   identity module itself (`template-identity.svelte.ts:89`, org +
>   `expectedTemplateId` pinned) — zero bare consumer calls remain;
>   consumers converted across settings layout/variables/permissions/
>   prebuilds/insights + workspace detail; templates list gains an
>   Organization column (`:90`) with `?organization=<id>&template=<id>`
>   row links (`:22` comment); BOTH post-create landings
>   (`templates/new`, `new/builder`) import `withTemplateIdentity`
>   (`:24`) and land WITH org identity (`:158-160`). Full record at
>   waits 76. The `new-workspace` corruption repair ledger-checked:
>   `{#if}`/`{/if}` balanced 6/6, ZERO duplicated attribute fragments
>   — recorded as a REVIEW FIX needing real Svelte validation, NOT
>   executed validation. No server/generated handoff needed (existing
>   `?organization=` scoping + id-targeted mutations cover the flow);
>   tests written NOT executed.**
>   3. **`reports/available-owners-organization-resolution.md` (gate
>      77)** — finding ledger-VERIFIED: `fetch_template_by_ref`
>      (`workspaces/store.rs:425-452`) UUID fast path is correct but
>      the name branch is bare `WHERE lower(name) = lower($1) AND
>      deleted_at IS NULL` — NO org predicate, NO order, NO ambiguity
>      check, then `fetch_optional`; `available_owners`
>      (`workspaces/mod.rs:1650+`) then TRUSTS the selected row's org
>      for the membership/owner list; client `endpoints.rs:1720-1733`
>      exposes id-or-name. Required: preserve UUID fast path/authz/
>      hiding; name calls gain an org ID/name query OR org-qualified
>      route resolving `(organization_id, lower(name))`, at most two
>      candidates + honest ambiguity error, NEVER cross-org fallback;
>      authorize membership BEFORE the owner list; preserve
>      deployment-owner/outsider behavior and the no-existence-leak
>      contract. Compatibility: unscoped name succeeds ONLY when a
>      single authorized visible candidate exists; ambiguous unscoped
>      refused honestly — otherwise org required. Update client
>      `endpoints.rs` with the org-aware method + compatibility
>      refusal. **Do NOT change the intentionally different delegated-
>      create owner-list scope (`delegated-workspace-create-lane.md:
>      21-25`).** Owns server `workspaces/store.rs`/`mod.rs`/direct
>      helpers + client `endpoints.rs`/tests/report; **DO NOT edit
>      client `lib.rs`/NEW `workspace_resolution.rs` (gate 75), CLI,
>      or Svelte (gate 76).** **Surface delta UNDECIDED: possible
>      existing-operation query content OR a new org-qualified route
>      (+1/+1 ONLY if actually mounted) — final handler + drift probe;
>      no migration/generated edits expected.** Joint 75/77 review
>      REQUIRED for client-file ownership + safe-resolution contracts;
>      gate 76 frontend must consume the FINAL org-aware contract with
>      no first-match fallback. All three: tests written NOT
>      executed.
>      **UPDATE 16:18 — GATE 77 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, **READY FOR JOINT SURFACE REVIEW — NOT
>   CLEARED** (`available-owners-organization-resolution.md`, 189
>   lines). Ledger-verified in tree: unsafe `fetch_template_by_ref`
>   REMOVED (zero server-src references); new bounded resolvers
>   verified (`store.rs:431` org+name LIMIT 2 `:443`; `:465`
>   visibility-prefiltered LIMIT 2 `:482`); handler carries
>   `AvailableOwnersQuery { organization: Option<String> }` with
>   unknown-key tolerance; SDK adds
>   `available_workspace_owners_in_organization` (`endpoints.rs:1742`).
>   **Surface expectation: operation-CONTENT documentation of one
>   optional query param on the EXISTING mounted route — NOT
>   +1/+1, NOT a new schema; response `AvailableWorkspaceOwners`
>   byte-identical; final handler + machine drift probe decides;
>   `surface.rs` row + doc assertion stay OWED until clearance.**
>   **JOINT 75/76/77 (16:18): gate 77 lands the org-aware
>   CONTRACT the other two must consume — 76's owner picker should
>   migrate to the qualified SDK method once its flow knows the org
>   (unqualified calls now honestly 400 on ambiguity); 75's
>   client-file ownership vs gate 77's `endpoints.rs` ownership held
>   clean (ledger checkpoint scan: 8f01e5a touches
>   `client/src/lib.rs` ONLY with other lanes' module registrations —
>   no available-owners hunk; `workspace_resolution.rs` absent).
>   Family still NOT cleared pending joint diff/contract review +
>   all tests.**
>      **UPDATE 16:21: gate 76 RECEIVED — the FINAL
>   org-aware contract is now consumed site-side with zero bare
>   name-lookup calls; joint 75/76/77 narrows to gate 75's CLI/client
>   resolution + the owner-picker migration + all validation.
>   Family still NOT cleared.**
> - **Group-membership audit wave — TWO findings dispatched as TWO
>   WRITE-ONLY lanes, 50/50 model mix, DISJOINT ownership; none filed
>   as of 16:20:**
>   1. **`reports/group-membership-organization-validation.md` (gate
>      78, qwen)** — ALL findings ledger-VERIFIED VERBATIM:
>      `replace_members` (`groups_handlers.rs:275+`) calls
>      `store::require_live_users` (`:291`), whose query is
>      `SELECT count(*) FROM users WHERE id = ANY($1) AND deleted_at
>      IS NULL` (`users/store.rs:1025+`) — GLOBAL liveness only, ZERO
>      org predicate; the replacement statement (`:1043-1069`) also
>      lacks one. `tests/orgs_groups.rs` `og_03_group_lifecycle`
>      (`:587+`) seeds org 2020 + bob/carol and ASSERTS PUT
>      `.../members` => 200 — today's suite PINS the cross-org
>      insertion policy. Svelte `groups/[name]/settings/+page.svelte:
>      255+` add-member flow is client-gated only (bypassable).
>      ACL engine `:176-190` independently requires org membership
>      ('Cross-organization sharing is impossible') — **no ACL bypass
>      claimed; do NOT edit that core.** Required: SAME-transaction
>      group-row lock + validate the ENTIRE resulting member set
>      against `organization_members` for the group's
>      `organization_id` with live/status rules; compare distinct
>      requested IDs to eligible rows and reject with an
>      existing-shaped `users` validation error BEFORE
>      delete/insert/audit/outbox; final-set validation permits
>      LEGACY OUTSIDER REMOVAL by omission; duplicates + concurrent
>      membership changes race-free; valid replacement RBAC/PAT/
>      hiding/success/audit semantics and mixed-request atomicity
>      preserved. og_03 updated to policy-consistent members +
>      explicit outsider refusal. GET members (`:249-264`) and
>      replacement response (`:316-318`) projections inspected so
>      legacy cross-org FULL PROFILES are not exposed — filter/
>      redact in the existing shape preserving authorized removal,
>      or leave a precise legacy-read handoff. Owns
>      `users/groups_handlers.rs`/`users/store.rs`/direct queries/
>      `orgs_groups.rs`/NEW `group_membership_organization_pg.rs`/
>      report; NO route/schema/migration change expected — actual
>      validation-error/read-projection diff REQUIRES review. No
>      authz-core/generated/OpenAPI/boot/config/migration or gates
>      75-77 edits.
>      **UPDATE 16:24 — GATE 78 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, NOT CLEARED (`group-membership-organization-
>   validation.md`, 190 lines); ledger-verified in tree: NEW
>   `lock_group_organization` (`users/store.rs:1048`, `... FOR UPDATE`
>   `:1053`), `require_organization_member_ids` (`:1080`, eligible
>   rows `FOR SHARE OF om, u` `:1093`), `group_member_ids_in_
>   organization` (`:1019`); handler verified as begin→lock→eligibility
>   →replace→audit in ONE transaction with refusals before effect;
>   `require_live_users`/`replace_group_members` retained unchanged;
>   `authorization/` ZERO diff in `git status`. og_03 now seeds
>   Bob/Carol into org 2020 policy-consistently (security cases
>   REPLACED, not deleted). NEW `group_membership_organization_pg.
>   rs`: SIX real-PG tests counted (GM-01..GM-06 by name). Full
>   record at waits 78; wire impact = new `users`-field detail string
>   ONLY, flagged for surface review; joint 78/79 still owed.**
>   2. **`reports/svelte-group-canonical-resolution.md` (gate 79,
>      nano)** — BOTH first-match sites ledger-VERIFIED VERBATIM:
>      `groups/[name]/+page.svelte:21` and `groups/[name]/settings/
>      +page.svelte:46` both run `groupList.find(item => item.name ===
>      name || item.display_name === name)`. Canonical name is unique
>      ONLY per org (`0001_baseline_core.sql:127`
>      `groups_name_active ON groups (organization_id, lower(name))`),
>      display_name is unconstrained, and the list is `ORDER BY
>      g.name` (`users/store.rs:973-987`) — a display name equal to
>      another group's canonical name selects the WRONG row for
>      identity (`:165-195`), quota (`:197-218`), membership
>      (`:226-253`) and delete (`:303-318`), and the `.find` is
>      case-SENSITIVE despite case-insensitive canonical lookup.
>      Required: resolve ONLY canonical name case-insensitively
>      within the ACTIVE org, exactly one match; NEVER display_name
>      as route identity or first row; org identity preserved in
>      detail/settings links + `?organization=` deep links + org
>      switching; display aliases search-only (if accepted for
>      compatibility: exactly one eligible match + accessible
>      ambiguity error); identity/quota/membership/delete mutations
>      use the VERIFIED canonical group ID; missing/ambiguous yields
>      accessible states with NO mutation request; direct-ID server
>      routes and valid canonical deep links preserved; org-aware
>      query/cache keys if shared. Owns the two group pages + direct
>      group-specific API/query/link/components/tests/report;
>      frontend-only, zero generated/OpenAPI/server/migration change.
>      FORBIDDEN: gate-76 template files, gate-75 CLI/client, gate-78
>      server, generated/OpenAPI/authz-core/boot/config/migrations.
>      **UPDATE 16:26 — GATE 79 REPORT FILED: RECEIVED,
>   VALIDATION PENDING, NOT CLEARED (`svelte-group-canonical-
>   resolution.md`, 112 lines); ledger-verified: the original
>   `name === || display_name ===` first-match reads are GONE from
>   BOTH pages; `group-admin.ts` carries the strict resolver —
>   canonical-only + org-scoped + case-insensitive (`:37`
>   `item.organization_id === organization && item.name.toLowerCase()
>   === needle`), fail-CLOSED with no org (`:34`), explicit found/
>   not-found/ambiguous outcomes (`:17`, `>1 => ambiguous` `:40`);
>   `GROUP_ORGANIZATION_PARAM` shared constant; settings page
>   canonicalizes SLUG deep links while canonical org identity loads
>   (`:45-47`), gating the query until resolution; report verifies
>   stale-target rejection + delete-confirmation target retention
>   across navigation/org switches (`:46/:73`). All 10 dispatched
>   files verified present. Full record at waits 79; joint 78/79
>   review still owed.**
>   Both: tests written but NEVER compiled or executed.
> - **Feature-finder workflow wave — FIVE missing workflows
>   dispatched as FIVE WRITE-ONLY domain lanes (2 qwen: 80/82; 3
>   nano: 81/83/84), inside the five-per-model cap; plus QUEUED gate
>   85 integration; none filed as of 16:26:** records at
>   waits 80-85. Gate 75 STILL OWNS shared CLI registration files, so
>   80/81/82/84 implement domain logic now with UNREGISTERED CLI
>   modules and leave precise registration handoffs — **those known
>   handoffs are NOT new gaps.** **Ownership fences: active gate 75
>   CLI/client files are off-limits to new lanes; completed-lane files
>   — gate 76 template Svelte, gate 77 workspaces/client endpoints,
>   gate 78 server groups, gate 79 group Svelte — are forbidden to
>   new lanes except directed integration.** Gate 85 (QUEUED, not
>   dispatched) will own cli.rs/cli lib.rs/client lib.rs SOLELY for
>   registration after gate 75 releases them; gate 83 needs no client-
>   lib registration.
>      **UPDATE 16:32 — gate 83 REPORT FILED: RECEIVED,
>   validation-pending, NOT cleared — route verified mounted at
>   `users/mod.rs:85`; **actual expected delta +1 path/+1 GET**
>   reusing `OidcClaimsResponse`, no new schema; full record at
>   waits 83. Gates 80/82/84 remain unfiled; >   gate 81 filed in the immediately following dated update.**
>      **UPDATE 16:33 — gate 81 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — unregistered preflight module +
>   read-only DB helpers verified (pg_locks observation without
>   acquisition; ledger confirmed zero registration refs); CLI/boot
>   registration remains the documented handoff feeding gate 85. Full
>   record at waits 81. Gates 80/82/84 remain unfiled.**
>      **UPDATE 16:34 — gate 84 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — default-enabled independent flags
>   with strict unknown-key refusal, wake/dispatcher gates, effective-
>   state surfacing via EXISTING routes + reused client deployment
>   module, required boot edit verified (`boot.rs:438`); unregistered
>   CLI module with verbatim registration handoff; NO new route
>   expected (content additions pending drift probe). Full record at
>   waits 84. Gates 80/82 remain unfiled.**
>      **UPDATE 16:34 — gate 82 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — single-tx rotate under the VAPID
>   advisory lock (delete-all + encrypted upsert + epoch bump +
>   record_tx audit, all-or-rollback), config refusal payload-free,
>   public-only outcome, NEW `ha/vapid_keys.rs` listener + REQUIRED
>   boot spawn verified, unregistered CLI module with confirm gate
>   (registration owner corrected to QUEUED gate 85). Full record at
>   waits 82. Gate 80 remains unfiled.**
>      **UPDATE 16:40 — gate 80 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — offline SSRF-guarded discovery
>   seam, continuity accept-only-identical-jwks/sior, dry-run default
>   + `--confirm-issuer`, all-or-nothing apply with `sessions_revoked:
>   0` as a TESTED fact, unregistered CLI module (ledger count 23 vs
>   reported 25 unit tests — recorded). ALL FIVE workflow reports now
>   FILED (80/81/82/83/84) ⇒ **dependency SATISFIED — GATE 85 IS NOW
>   ACTIVE** for registration. Full record at waits 80.**
> - **Feature-finder ROUND 2 — NINE findings ASSIGNED as gates
>   86-93 (3 qwen: 86/87/92; 5 nano: 88/89/90/91/93) plus QUEUED
>   integration gates 94/95; records at waits 86-95. The follow-up
>   claim that all nine remain 'unassigned' is STALE — they ARE
>   assigned; do NOT dispatch duplicates. With gate 85 the wave is 4
>   qwen + 5 nano, WITHIN the five-per-model cap. At this check NO
>   final reports for gates 85-93 existed and the process check found
>   NO cargo/rustc/pnpm/vitest/playwright processes — nothing
>   compiled/run.** **Fences: gate 85 exclusively owns `cli/cli.rs`+
>   `cli/lib.rs`; gate 86 owns `libredev-config/src/lib.rs`, so gates
>   87-90 MUST NOT edit config lib.rs/boot.rs and leave registration
>   to queued gate 95; gates 91/92 MUST NOT edit cli/lib.rs or
>   cli/cli.rs and leave registration to queued gate 94 after gate 85;
>   gate 92 must not touch client/lib.rs, gate-75 resolver files or
>   server files; no lane touches generated/OpenAPI inventory,
>   authz-core or migration SQL outside gate 86's audited forward
>   migration (fresh prefix audit first: current 0001-0060, 0061
>   NEVER assumed).** Active lanes finish and report before any fresh
>   feature-finder audit; do not duplicate assignments.
>      **UPDATE 16:48 — gate 85 REPORT FILED: REGISTRATION
>   COMPLETE / validation-pending / ZERO API BLOCKERS — all four
>   modules registered exactly once, preflight-before-hidden-Migrate
>   ordering + run_url-only arm verified, raw OIDC tail + EXIT_USAGE
>   verified, VAPID pure delegation verified, offline bundle decode
>   verified, 16 registration tests counted (NOT compiled), client
>   lib.rs verified-ONLY (7-line diff = gate 75's hunk). Registers
>   gates 80/81/82/84; shared files now RELEASED for queued gate 94.
>   Gate 80's 25-vs-23 unit-test discrepancy stays PINNED for final
>   execution.**
>      **UPDATE 16:52 — gate 91 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — unregistered `prebuilds.rs`
>   verified (exact typed `put_prebuild_reconciliation` request,
>   returned-state render, 8 inline tests incl. never-render-success
>   on 403/transport; registration handoff at report `:84` feeds
>   queued gate 94). Gate 92 module now exists untracked (in
>   progress; report missing) — gate 94 STAYS QUEUED. Full record at
>   waits 91/94.**
>      **UPDATE 16:53 — MIGRATION-CHAIN STATUS: chain
>   grows to **61 files, unique contiguous 0001-0061** — gate 86
>   landed `0061_template_browser_only.sql` (default-FALSE additive
>   `templates.browser_only`, fresh-audit claim honored, Down mirror
>   documented, mirrored into `migration-coordination.md`). **Next
>   free prefix is 0062, only by fresh claim-time re-audit.** Every
>   earlier 'chain 0001-0060 / next 0061' statement is superseded by
>   this dated line; history preserved.**
>      **UPDATE 16:55 — gate 90 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — NEW `middleware/csp.rs` verified
>   (4-directive additive grammar, `'none'` broadening a TYPED
>   refusal, baseline/report-uri/hash guards, byte-identical defaults
>   mandate, 7 unit tests counted, NONE executed); config/boot
>   registration owner corrected to QUEUED gate 95 (gate 85 complete,
>   gate 86 active). Ledger proves zero csp refs in config/boot
>   diffs. Full record at waits 90/95.**
>      **UPDATE 16:59 — gates 92 + 88 REPORT FILED: both
>   DOMAIN COMPLETE / validation-pending, independently verified
>   (92: 2,037-line unregistered module, 22 tests counted, bounded
>   5-page keyset + honest truncation + secret discipline; 88:
>   no-cache fresh-token connector, stock-path AWS refusal via
>   `AwsIamRdsRequiresConnector`, Cargo.toml verified unchanged).
>   **GATE 94 NOW ACTIVE** for 91/92 registration (cli lib/cli only);
>   **GATE 96 NOW ACTIVE** test-only review of gate-75 downcast
>   assertions (resolution.rs tests + report only; NOT a proven
>   production bug). Gate 95 STAYS QUEUED (87/89 outstanding; gate 86
>   report pending). Full records at waits 88/92/94/95/96.**
>      **UPDATE 16:59 — gate 93 REPORT FILED: COMPLETE /
>   validation-pending — all embed files verified present (route/
>   view/helpers/3 tests/Embed tab/SVG), forced-manual Test verified
>   in the VIEW (`embed-view.svelte:52-54`), credential regex +
>   required org/id pinning verified in `embed.ts`, identity modules
>   ledger-proven untouched. Gate 93's OWN handoff (new-workspace
>   destination consumption of `mode`/`param.*` unchecked; NOT a
>   proven bug) spawned **ACTIVE GATE 97** — destination review only
>   (page + related tests + report; no embed/identity edits). Full
>   records at waits 93/97.**
>      **UPDATE 17:00 — gate 87 REPORT FILED: DOMAIN
>   COMPLETE / validation-pending — `oidc/pki.rs` (1,197 lines) +
>   9-test verification-oracle suite verified (single-use RS256
>   assertions, 128-bit CSPRNG jti, byte-for-byte pairing, hard x5t
>   config error, additive provider seams with defaulted `refresh`
>   fallback, disclosure proofs via PEM marker); zero Cargo.toml
>   changes; handoff owner corrected to QUEUED gate 95, which now
>   awaits ONLY gate 89 + gate 86's final report. Full records at
>   waits 87/95.**
>      **UPDATE 17:06 — gates 86 + 96 REPORT FILED: gate 86
>   COMPLETE (browser_only stack verified config→migration 0061→
>   connection_policy→ssh/portforward/terminal→manifest projection;
>   owner-role Connect filtering via latch+collect_grants with
>   engine.rs ZERO-diff; new PG suites written-not-run; boot.rs
>   proven gate-86-clean) / gate 96 CONFIRMED TEST-CODE FIX (both
>   downcast sites now chain()-based, outer checks preserved, 14-field
>   Context builder verified, anyhow 1.0.105 pinned — production
>   untouched, no tests run). **GATE 95 NOW ACTIVE** — gate 86
>   released config lib.rs and all 87-90 domain inputs verified
>   present (gate 89's report + notify mtls module confirmed at this
>   check; its detailed waits-89 integration follows). Full records at
>   waits 86/95/96.**
>      **UPDATE 17:06 — gate 94 REPORT FILED: REGISTRATION
>   COMPLETE / validation-pending / ZERO API BLOCKERS — both root
>   variants + pub-mod registrations + dispatch arms verified
>   verbatim in-tree (`cli.rs:159-163`, `lib.rs:16/:22/:1147-1154`);
>   23 registration tests counted (not compiled); client/lib.rs and
>   generated untouched; `has_external_agent=true` filter remains
>   unassigned; §6 watch-items cross-linked to gate 96's confirmed
>   test-only fix (compiler verdict still owed). Gate 94 RELEASES
>   cli/cli.rs + cli/lib.rs. Full record at waits 94/96.**
>      **UPDATE 17:09 — gate 89 REPORT FORMALLY INTEGRATED:
>   DOMAIN COMPLETE / validation-pending — `notify/src/mtls.rs`
>   verified (zeroize-on-drop key, static-only errors, both-or-neither
>   pair validation, native+custom roots with hostname verification
>   kept, `with_no_client_auth` default parity, crate-visible
>   `send_smtp` behind `ensure_delivery_allowed`, 7 loopback P-384
>   fixture tests counted, Cargo.toml unchanged); boot/email_change
>   call sites VERIFIED unwired — registration assigned to ACTIVE
>   gate 95, which now has all four domain inputs final with zero
>   report dependencies left. Full records at waits 89/95.**
>      **UPDATE 17:24 — gate 95 REPORT FILED: REGISTRATION
>   COMPLETE / validation-pending — all four config integrations
>   verified in-tree (config registrations + 16-test config suite,
>   refreshing SQLx pool adapter seams, boot CSP-refusal/SMTP-pair/
>   aws_iam_pool_setup/AwsCliRdsTokenSigner boot refusal,
>   csp_additions Extension mirroring HSTS, /healthz byte-identical
>   baseline pin, OIDC flow-cookie guard + credential matrix,
>   email_change SMTP parity; 3 read-back fixes verified as
>   text-level, NOT compiler validation; timeouts.rs 'two spreads'
>   claim OVERCOUNT recorded — tree shows one; 'three new test
>   files' maps to two standalone + in-module tests, no third name
>   invented). **GATE 98 NOW ACTIVE** for the security-config CLI
>   help surface (report's gate-94 note stale — gate 94 complete,
>   scope never covered these flags; cli lib/cli only). Full records
>   at waits 95/98.**
>      **UPDATE 17:25 — gate 97 REPORT FILED: CONFIRMED
>   STATIC INTEGRATION BUG FIXED IN CODE / validation-pending —
>   destination consumption of gate-93 `mode`/`param.*` verified
>   in-tree (processed-set dedup, credential/sensitive/ephemeral
>   refusals, gate-76 strict org+ID-pin identity preserved, state
>   reset effect, explicit Confirm-and-create with code-comment
>   guarantee, generated reviewable auto-name); 154-line focused
>   route.test.ts present but UNEXECUTED and partly source-contract
>   only; gate-93 files and identity modules verified untouched.
>   Joint 93/97 + 75/76/77 reviews STAY OPEN pending runtime green.
>   Full records at waits 93/97.**
>      **UPDATE 17:33 — gate 98 REPORT FILED: COMPLETE
>   WITH JUSTIFIED NO-CODE-CHANGE / validation-pending — inventory-
>   driven help ledger-proven (zero hardcoded security strings in
>   cli files, flag_names fold verified, diffs +198/-16 byte-
>   identical to gate-85/94 release, zero CSP logic; 11 flag/env/
>   TOML rows recorded; 735-line test file present but dispatch's
>   '13 tests' vs ledger-counted 15 PINNED, compiler decides;
>   support-bundle wiring verified unwired, NOT regressed). **GATE
>   99 NOW ACTIVE** for RDS support-bundle diagnostics (SupportBundle
>   Metadata-only projection, honest-unknown rule, redactor second
>   layer, gate-84 invariants preserved; joint 88/95/98 review open).
>   Full records at waits 88/95/98/99.**
>      **UPDATE 17:44 — gate 99 REPORT FILED: COMPLETE /
>   validation-pending — closed password|awsiamrds projection +
>   no-echo unknown rule ledger-proven IN CODE (`:45/:53`), zero
>   RdsToken/ConnectionCredentials refs in both CLI files, additive
>   server.json/manifest/netcheck placement in EXISTING files,
>   production None-passing honest-unavailable proven by code
>   comments (`:49/:92`), legacy operations.rs verified untouched;
>   test totals 21+15 recorded as mixed-lane (runner splits).
>   **GATE 100 NOW ACTIVE** for the production metadata source +
>   legacy-renderer handoff (existing-transport preference, no
>   invented route, gate-99 shapes frozen, joint 88/95/98/99 open).
>   Full records at waits 95/98/99/100.**
>      **UPDATE 17:58 — gate 100 REPORT FILED: COMPLETE /
>   validation-pending — authenticated deployment-config transport
>   verified (buildinfo rejected for NO auth `router.rs:170`),
>   closed-mode server projection through the connector's own seam
>   (`boot.rs:1267`, never hardcoded), meta additive keys gated
>   (`:569-577`), CLI resolver None-on-every-failure + legacy
>   support() byte-parity through the SHARED gate-99 projection,
>   wrapper-only ownership exception with seams untouched; rustfmt
>   PARSE-ONLY claimed, not compilation. **DISCOVERED: untracked
>   gate-86 `connection_policy.rs` mid-edit with parse errors
>   (ledger-confirmed paren drift `:79-99`) — GATE 101 NOW ACTIVE**,
>   syntax-only repair under stop-on-conflict rules; dated
>   cross-link added at waits 86. Full records at waits 86/100/101.**
>      **UPDATE 18:03 — VALIDATION AUTHORIZATION CHANGED
>   (user allows builds/tests/generators; commits/pushes/deploys
>   still probe-forbidden; regeneration still clearance-gated;
>   feature finder strictly read-only). First authorized offline run
>   FAILED at libredev-types: E0271 `deployment.rs:244` (ledger-
>   verified type error) + unused-doc-comment `profiling.rs:15-19`;
>   `--locked` client check never compiled (stale Cargo.lock, now M
>   uncommitted); no tests run, no client check passed. **GATES 102
>   (boolean-option fix, closed false-semantics, no unwrap_or(true))
>   + 103 (doc-comment placement, wire contract frozen) NOW ACTIVE**
>   with offline type-crate check/test authorization; gate 101 told
>   it may check+test after repair, no duplicate server build. HOLD
>   STANDS — regeneration/full suite beginning, not complete. Full
>   records at waits 101/102/103 + consolidated-HOLD UPDATE.**
>      **UPDATE 18:06 — gate 101 REPORT FILED: SYNTAX
>   REPAIR COMPLETE / validation-pending — two closing parens at
>   `:92/:99`, ledger delimiter scan 34/34 (was 34/32), policy
>   wording/keys/enforcement preserved in-place, 141-line static
>   contract test not executed, no rustfmt/type/test claims, no
>   concurrent conflict. **GATE 104 NOW ACTIVE (nano)** — live-
>   inbox Svelte follower over mounted-but-unconsumed
>   `/notifications/stream` (backend + typed client ledger-verified
>   present, ZERO site consumers); pnpm site check/test authorized,
>   regeneration not. **BUILD ORDER pinned: 102/103 type fixes
>   first, then 101's server validation; no duplicate audit while
>   102–104 active.** Full records at waits 101/104 + HOLD UPDATE
>   addendum.**
>      **UPDATE 18:21 — MODEL GUIDANCE recorded: all new
>   subagents use `odu-cs/nemochonk-nano-95b`; interrupted qwen
>   Utoipa lane superseded by gate 106 (Nano). **Gate 102 COMPLETE**
>   (boolean fix source-verified, 4-test suite, lane-reported
>   no-default PASS 4/4; default-feature breakage outside owned
>   files) / **gate 103 COMPLETE** (doc moved inside wire_enum!,
>   targeted warning gone per lane; remaining type errors outside
>   owned file). **Gate 105 COMPLETE** (pool.rs `:1565` brace
>   present; ledger heuristic scan imbalance PINNED, compiler
>   decides; remaining E0277 at idle_reaper `:79` feeds gate 109).
>   Gate 101 post-repair check results recorded — VALIDATION
>   PENDING, policy file NOT claimed parse-broken. **GATES 106/107/
>   109 ACTIVE (Nano), gate 108 QUEUED-not-dispatched.** Build
>   order: 106/107/109 report before 108 and before any fresh
>   audit; 104 active independently. Full records at waits
>   101/102/103/105-109 + HOLD MODEL GUIDANCE UPDATE.**
>      **UPDATE 18:22 — WRITE-ONLY RESTORED by user:
>   all lanes forbidden from cargo/rustc/pnpm/vitest/playwright/
>   builds/compilation/tests/generators/compiling formatters/
>   migrations; gates 104/106/107/109 told to stop build/test/
>   generator commands and continue code/report edits only; gate
>   108 stays queued (not dispatched for building); feature finder
>   strictly read-only; process check reported no active build
>   processes; earlier validation results + discrepancies preserved
>   with NO new validation claimed; OpenAPI/SDK regeneration still
>   forbidden under the consolidated HOLD; no commits/pushes/
>   deploys. Full record at the consolidated-HOLD UPDATE.**
>      **UPDATE 18:25 — RENEWED WRITE-ONLY + stop
>   acknowledgments recorded (106/109: no commands running; 107:
>   foreground cargo completed pre-stop; fresh process check
>   reported clean). **Gate 106 INVESTIGATION COMPLETE** (root cause:
>   literal-type-name aliasing in utoipa 6 derives; field-level
>   schema(value_type) migration; lockfile resolution unchanged;
>   lane changed report only) with lane-reported PASS matrix
>   (check all-targets, test 222/0, no-default + no-default
>   all-targets). **Gate 107 TEST-ONLY REPAIRS COMPLETE** (dotfiles
>   json!, agents as_ref verified; deployment.rs NOT edited — E0382
>   not reproducible, handed to gate-102 owner; exact report matrix
>   recorded). **Gate 109 PAUSED / validation-pending, NOT
>   complete** — no build dispatch or completion claim without
>   report inspection + explicit authorization. Gates 102/103 dated
>   results preserved and superseded ONLY by 106/107 passing
>   evidence; gate 101 remains VALIDATION PENDING (no server
>   rerun); gate 105 history preserved (no DB-suite-pass claim);
>   gate 104 active for non-compiling edits only; gate 108 QUEUED.
>   Full records at waits 102/103/106/107/109 + consolidated-HOLD
>   UPDATEs.**
>      **UPDATE 18:26 — **Gate 104 IMPLEMENTATION AND
>   REPORT COMPLETE / validation-pending with pre-existing
>   blockers**: focused 11/11 + 33/33 tests and targeted ESLint/
>   Prettier PASS recorded (lane-reported, not re-run); full
>   site check/test entry points BLOCKED by the pre-existing
>   reserved `external-auth/[provider]/+page.test.ts` route file;
>   full lint/format retain unrelated pre-existing failures — no
>   full-suite-pass claim, no build dispatch under the no-build
>   rule. Write-only restriction reiterated; 106/107 results
>   preserved, 109 PAUSED, 108 QUEUED, 105/101 dated history.
>   Full record at waits 104 + consolidated-HOLD UPDATE.**
>      **UPDATE 18:57 — **GATE 110 NOW ACTIVE (Nano,
>   WRITE-ONLY)**: missing live mesh-coordinator debug view
>   ledger-verified (debug routes health/profile only; no existing
>   debug/coordinator; coordinator nodes/tunnels state present);
>   route/scope/sanitization/empty-vs-unavailable/client/Svelte
>   contract + owner fence recorded; expected +1 path/+1 GET with
>   drift probe deciding. **Statuses preserved: gate 108 QUEUED
>   (no build authorization); gate 109 PAUSED (idle_reaper.rs/
>   report edits, no running commands); gate 104 COMPLETE with
>   focused 11/11 + 33/33 passes but full checks blocked by the
>   pre-existing external-auth +page.test.ts and unrelated
>   lint/format failures; gates 106/107 passing results are dated
>   history, NOT permission to build.** Temporary TPS benchmark
>   runs are PAUSED and are NOT feature work (Flash 3.03 and Nano
>   2.32 end-to-end words/sec proxies; Qwen not started). No
>   duplicate audit while active lanes finish; write-only
>   restriction stands.**
>      **UPDATE 19:05 — **Gate 110 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — mounted route,
>   Action::Read deployment authorization with authn/authz before
>   mesh existence, honest 503 UNAVAILABLE vs available-empty
>   200, no-store on success AND error responses, sanitized
>   snapshots, closed DTO + typed client method (no lib.rs
>   registration edit), manual browser types + Monitoring view,
>   types.gen.ts verified untouched; tests written-not-executed;
>   expected +1 path/+1 GET with drift probe deciding; joint 83/
>   43/100 reviews open. **Statuses preserved: gate 108 QUEUED;
>   gate 109 PAUSED; gate 104 focused passes with pre-existing
>   full-check blockers; TPS benchmark proxies (Flash 3.03/Nano
>   2.32) paused, not feature work. Write-only restriction
>   stands; no regeneration, commits, pushes or deploys.**
>      **UPDATE 19:44 — **LATEST FLASH AUDIT: FIVE
>   FINDINGS RECORDED as gates 111-115.** FOUR WRITE-ONLY lanes
>   ACTIVE with a 50/50 mix — qwen gates 111 (schedule bulk-scope
>   preservation; server paths refined to `workspaces/`) + 112
>   (CLI identity/global flags A/B/C, all gaps ledger-verified) and
>   nano gates 113 (SSH regeneration confirmation; direct PUT
>   call verified) + 114 (deployment-local CLI installation;
>   not-found/install-link/static-absence verified). **Gate 115
>   QUEUED — NOT DISPATCHED** (known dependency on 112+114 final
>   reports, not a new gap). **Do not launch a duplicate audit
>   while active lanes finish.** Audit inventory re-counted at
>   this check: **191 reports** (matches the latest audit
>   inventory). **Statuses preserved: gate 108 QUEUED; gate 109
>   PAUSED; gate 110 COMPLETE / validation-pending with actual
>   +1/+1 coordinator route and drift review open; gate 104
>   focused passes with pre-existing full-check blockers; gates
>   106/107 passing results are dated history, NOT permission to
>   build. Temporary TPS benchmarks remain PAUSED, not feature
>   work (Flash 3.03/Nano 2.32 proxies; Qwen not started).
>   Publication is forbidden alongside commits/pushes/deploys;
>   write-only restriction stands.**
>      **UPDATE 19:50 — **Gate 113 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — direct
>   regenerate trigger replaced by an accessible confirmation
>   dialog (guarded single PUT, public-only cache metadata,
>   focus return/Escape/pending verified statically); all four
>   new files + report present; no install files or invented
>   URLs; tests unexecuted under the write-only rule; joint
>   112/113/114 reviews open. **Report inventory re-counted: 192
>   reports** (was 191). **Statuses preserved: active gates
>   111/112/114; queued 115 and 108; paused 109; gate 110
>   COMPLETE / validation-pending (+1/+1, drift review open);
>   gate 104 focused passes with pre-existing blockers; TPS
>   proxies (Flash 3.03/Nano 2.32) paused, not feature work.
>   Active lanes should finish and report before any fresh audit
>   is launched. Write-only restriction stands; no regeneration,
>   commits, pushes, deploys or publication.**
>      **UPDATE 19:54 — **Gate 111 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — root cause
>   (serde(default) whole-row overwrite) recorded; server
>   present_* sparse-merge + exclusion validation + transactional
>   merge verified (`schedule_policy.rs:477/:532/:571`,
>   `scheduling.rs:1117/:1329-1338`); PG tests present incl.
>   omitting-client merge; site complete-GET seeding + atomic
>   four-field PUT + new tests verified. **GATE 116 NOW ACTIVE
>   (Nano)** for the Rust client explicit-clearing defect
>   (skip_serializing_if at types `workspaces.rs:120-130`
>   ledger-verified; presence-aware serialization required, no
>   silent-clear regression). **Report inventory re-counted: 194
>   reports.** Statuses preserved: active 112/114; queued 115/108;
>   paused 109; gate 110 COMPLETE / validation-pending; gate 104
>   focused passes with blockers; TPS proxies paused. Active
>   lanes should finish and report before any fresh audit;
>   write-only restriction stands.**
>      **UPDATE 19:55 — **Gate 114 REPORT FILED: SOURCE
>   COMPLETE / validation-pending; publication and validation
>   still required** — post-CI six-platform artifact builds +
>   SHA-256 sidecars with CI-gating/immutable-tag requirements
>   preserved; four public routes verified (`router.rs:93/:177`,
>   `embedded.rs:256-303`); install.sh source template with
>   origin/version/commit placeholders + checksum-before-
>   execution verified; Install CLI account link `app-shell.
>   svelte:200`; **actual expected surface 4 paths / 4 GET
>   operations** (supersedes +2/+2) with drift probe deciding.
>   **Gate 115 dependency updated: part 1 satisfied (114 final),
>   part 2 outstanding (112 final) — STAYS QUEUED.** Report
>   inventory re-counted directly at this check: **194 reports**.
>   Statuses preserved: active 112/116; queued 115/108; paused
>   109; gate 110 COMPLETE / validation-pending; gate 104
>   focused passes with blockers; TPS proxies paused. Active
>   lanes should finish and report before any fresh audit;
>   write-only restriction stands; no publication.**
>      **UPDATE 20:00 — **Gate 112 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — publickey
>   confirmation + hostile-body private-half test verified,
>   SELF-only oidc-claims with sorted table/redacted passthrough,
>   shared rustls config across reqwest + WebSocket dial sites,
>   verbose redaction block, CODER_* aliases and intentional
>   refusals all ledger-verified; **16-vs-17 test-count
>   discrepancy PINNED**; rcgen dev-dep + lockfile update
>   verified; nothing compiled. **GATE 115 NOW ACTIVE** (both
>   dependencies satisfied: 112 + 114 final) for installation CLI
>   help/version/flag integration, cli lib/cli only, no duplicate
>   clap registration. **GATE 117 NOW ACTIVE (qwen)** for the
>   typed-client custom-CA seam (client transport + cli/src/
>   client.rs only; cli lib/cli forbidden while 115 active).
>   **GATE 118 QUEUED — NOT DISPATCHED** (verbose injected-stream
>   integration after 115 final; known dependency). Report
>   inventory re-counted: **196 reports**. Statuses preserved:
>   queued 108; paused 109; gate 110 COMPLETE / validation-
>   pending; gate 104 focused passes with blockers; TPS proxies
>   paused. Active lanes should finish and report before any
>   fresh audit; write-only restriction stands; no publication.**
>      **UPDATE 20:05 — **Gate 115 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — opt-in
>   `version --install`, BuildInfo identity, credential-free
>   cli-install metadata handling with canonical-origin/checksum/
>   skew validation verified (`cli.rs:187-189/:2380`, `lib.rs:
>   :700/:725/:918/:942/:1993`); lane ran only `git diff
>   --check`; full cargo validation deferred. **Gate 118
>   dependency REFINED: part 1 satisfied (115 final) but gate 118
>   STAYS QUEUED until gate 117 ALSO files final** — shared
>   `cli/src/client.rs` concurrent-edit avoidance; delay is not a
>   new gap. Report inventory re-counted: **197 reports**.
>   Gate-112's 16-vs-17 test-count discrepancy preserved. Statuses
>   preserved: active 117; queued 118/108; paused 109; gate 110
>   COMPLETE / validation-pending; gate 104 focused passes with
>   blockers; TPS proxies paused. Active lanes should finish and
>   report before any fresh audit; write-only restriction stands;
>   no publication.**
>      **UPDATE 20:10 — **Gate 117 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — SDK tls seam
>   (`lib.rs:181/:434/:521/:484/:524`), typed_client handoff
>   (`cli/src/client.rs:380/:957-962`), client_tls +
>   gate117 test files present, six remaining Client::new sites
>   recounted exactly 5+1; account.rs probe siting noted as
>   report-claimed; nothing compiled. **GATE 118 NOW ACTIVE as a
>   COMBINED CLI transport/diagnostics lane (qwen)** — verbose
>   injected-stderr routing (package A) + six typed_client call-
>   site swaps (package B) share cli/lib.rs, so no separate gate
>   119; both dependencies (115 + 117 final) satisfied. Report
>   inventory re-counted: **198 reports**. Statuses preserved:
>   queued 108; paused 109; gate 110 COMPLETE / validation-pending;
>   gate 104 focused passes with blockers; TPS proxies paused;
>   gate-112 16-vs-17 discrepancy and gate-115 completion
>   preserved. **Gate 118 should finish and report before any
>   fresh audit is launched.** Write-only restriction stands; no
>   publication.**
>      **UPDATE 20:18 — **Gate 118 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — VerboseSink
>   seam verified (`client.rs:403-453`, `lib.rs:651-652/:729/
>   :736-737`); six-site rewiring verified with `Client::new`
>   hits being COMMENTS ONLY; NEW gate118 test file present;
>   TWO ownership exceptions kept visible (gate94 test pin +
>   tokio-rustls 0.26 dev-dep `Cargo.toml:71`); gate-117
>   account.rs probe-siting honesty note PRESERVED as
>   report-claimed. Still-required cargo/TLS validation
>   deferred; joint 112/117/118 review open. Report inventory
>   re-counted: **199 reports**. **No implementation lane or
>   prior audit is active after gate 118's report — the main
>   agent MAY launch the next read-only audit.** Statuses
>   preserved: queued 108; paused 109; gate 110 COMPLETE /
>   validation-pending; gate 104 focused passes with blockers;
>   TPS proxies paused. Write-only restriction stands; no
>   commits/pushes/deploys/publication.**
>      **UPDATE 20:25 — **RETRY AUDIT: THREE FINDINGS
>   RECORDED as gates 119-121.** TWO WRITE-ONLY lanes ACTIVE with
>   a 50/50 mix — nano gate 119 (loadtest CLI registration; zero
>   loadtest refs in libredev-cli Cargo.toml/cli.rs verified,
>   stream_fanout e2e instruction verified) + qwen gate 120 (live
>   AgentControl; default-None + fake-only capability verified) —
>   with the joint rule that registration alone does NOT make live
>   scenarios operational. **Gate 121 QUEUED — NOT DISPATCHED**
>   (file logging sink; dependency on gate 119 releasing cli/lib.
>   rs; path/line refinements recorded for guard_log_file
>   `:5204/:5359`). **The stalled prior audit was CANCELLED and
>   this retry succeeded; do not duplicate its assignment; no
>   duplicate audit while active lanes finish.** Report inventory
>   re-counted directly: **199 reports**. Statuses preserved: gate
>   108 QUEUED; gate 109 PAUSED; gate 110 COMPLETE / validation-
>   pending (+1/+1, drift open); gate 104 focused passes with
>   blockers; gates 106/107 passing results are dated history, NOT
>   permission to build; TPS benchmarks remain PAUSED (Flash
>   3.03/Nano 2.32 proxies; Qwen not started), not feature work.
>   Active lanes should finish and report before any fresh audit;
>   write-only restriction stands; no commits/pushes/deploys.**
>      **UPDATE 20:29 — **Gate 119 REPORT FILED:
>   REGISTRATION COMPLETE / validation-pending** — loadtest
>   dependency + lock entry + experimental Command::Loadtest +
>   ScenarioId/run_cli dispatch all ledger-verified (`cli/Cargo.
>   toml:38`, `cli.rs:143-144`, `lib.rs:1196/:1201`), NEW
>   registration test file present (9 attrs); live scenarios
>   remain dependent on gate 120 — registration alone is NOT
>   operational. **GATE 121 NOW ACTIVE (nano)** for the log.file
>   sink now that gate 119 released cli/lib.rs; guard_log_file
>   refinement `:5204/:5359` and all evidence preserved; boot
>   refusal removal only after a working end-to-end sink.
>   Report inventory re-counted: **200 reports**. Statuses
>   preserved: active 120/121; queued 108; paused 109; gate 110
>   COMPLETE / validation-pending; gate 104 focused passes with
>   blockers; TPS proxies paused; waits range 1–121 with the
>   formatting artifact repaired (count 121/max 121/no missing/no
>   duplicates). Active gates 120 and 121 should finish and report
>   before any fresh audit; write-only restriction stands.**
>      **UPDATE 19:57 — **Gate 116 REPORT FILED:
>   COMPLETE / validation-pending, NOT cleared** — sparse DTO
>   verified (`workspaces.rs:405-434`, incl. `ttl_ms:
>   Option<Option<i64>>` null-vs-absent semantics), additive
>   `DefaultSchedulePutRequest` trait preserving legacy call
>   syntax (`endpoints.rs:190-192/:1888-1903`), new client test
>   file present; behavioral migration documented (clearing
>   requires the NEW sparse DTO); drift review REQUIRED, no-drift
>   assumption withheld. **Gate 115 remains QUEUED (part 1
>   satisfied via 114, part 2 gate 112 final outstanding).**
>   Report inventory re-counted: **195 reports**. Statuses
>   preserved: active 112; queued 115/108; paused 109; gate 110
>   COMPLETE / validation-pending; gate 104 focused passes with
>   blockers; TPS proxies paused. Active lanes should finish and
>   report before any fresh audit; write-only restriction stands;
>   no publication.**
> **Verified zero-route lanes (documented, not assumed):** batch secret
> import rides the pre-existing, already-documented
> `POST /users/{user}/secrets/batch`, and Git SSH agent delivery rides the
> pre-existing, already-snapshotted `GET /agent/gitsshkey` — neither adds
> a route unless the agent lane later proves otherwise.
>
> **Queued / substrate-received (updated 19:50)**: prebuild-reinit P0-1
> is **DONE** (see gate above) with zero routes. **IdP-sync store
> substrate RECEIVED** (`runtime-idp-sync-store-lane.md`): took
> **`0053_idpsync_settings.sql`** because 0052 was occupied — chain
> discipline held; `(organization_id, kind)` keyed JSONB documents with
> nil-UUID deployment sentinel, revision CAS with conflict revisions,
> closed kind vocabulary, transactional PG + mutex-memory parity;
> **zero routes / zero shared-RBAC edits** ⇒ no table entry today. Its
> **API slices join only when mounted**, gated on stable build + slice-1
> RBAC dependencies. **Next free migration prefix was 0054 at that
> writing; UPDATE 20:35 — actual chain now 0054 connection-audit → 0055
> appearance → next free 0056** (verified read-only; re-audit again at
> every claim/regeneration).
>
> **UI-only lanes — verified no-wire-change** (reports landed 11:48–11:51:
> `workspace-parameters-dashboard.md`, `group-administration-ui-lane.md`,
> `workspace-settings-controls-lane.md`): the route scan found **zero new
> mounts** from them — the only parameter-flavored hits are the
> pre-existing, already-snapshotted `…/parameters/evaluate[-ws]` pair.
> Classified verified no-wire-change, contributing zero rows to the delta.
>
> **Recorded, not acted on (queued elsewhere):**
> `security_secret_inventory::every_secret_named_column_is_classified_in_the_inventory`
> is red on **other lanes'** new columns — `coder_attachments.key_version`,
> `coder_chat_runs.*`, `mcp_credentials.*`, `mcp_oauth_states.*`,
> `mcp_oauth_tokens.*`, `ai_provider_credentials.key_version`,
> `user_ai_provider_credentials.key_version` — each needing an ALLOWLIST
> rationale. Queued for a free Nano inventory owner; this lane adds none of
> those columns to the contract (provider credential responses stay
> redacted-summaries-only) and will not touch that classification table
> beyond its own MANIFEST router entries. **Update: the coder-agents
> store-hardening owner reports STABLE implementation** (`Option<Arc<
> Keyring>>` fix, sealed runtime imports, lease/OAuth/attachment
> encryption, state hashing, lease-owner validation, fail-closed
> refresh-token ciphertext/key-version mismatch handling) with stable
> checks (store 4, store_pg 4, rbac_pg 6, crypto 54, types 14, focused
> security 4). **Inventory gate STAYS OPEN:** lib-test/all-target and
> workspace fmt remain blocked (authn/rotation, provisioner jobs,
> template files), the inventory test is unedited, and the successful
> rerun awaits the notified owners + the inventory owner.
>
> **This HOLD now waits on — each must land a FINAL report, or integration
> documents handler-verified proof of zero wire changes:**
>
> 1. **GitHub-conversion** — report **received, READY FOR SURFACE
>    CLEARANCE; NOT cleared** — final rerun needs a compiling tree; the
>    sole current breakage is the health-probe lane (21 errors, 13:05
>    re-check; stale coder_agents attribution retired).
> 2. **Agent-external-auth** — implementation complete; report **BLOCKED/
>    NOT READY** — owner reruns server checks + `notify_pg` once the tree
>    compiles (and fixes `tests/notify_pg.rs`'s own `.execute(pool)`).
> 3. **Scope discovery** — **DONE**; row + registration ruling recorded,
>    lands at integration.
> 4. **Bulk template-version cleanup** — **READY** (+1 path/+1 op inline
>    audit row recorded); only the lib-test-profile cfg(test) blocker
>    (other lanes) keeps its confirmation open.
> 5. **Prebuild-reinit** — **DONE** (P0-1 owner-confirmed; zero routes;
>    final hermetic results logged).
> 6. **Access/WebSocket health** — newly assigned, no report yet (23-error
>    mid-flight tree at last check is this lane's, stabilizing).
> 7. **Account-activity retention** — maintenance wave, no report yet.
> 8. **Prebuild Prometheus** — maintenance wave, no report yet.
> 9. **Notification/firewall retention** — maintenance wave, no report
>    yet.
> 10. **Quota owner-PAT authorization** — authz wave, no report yet.
> 11. **Audit-search PAT ceiling** — authz wave, no report yet.
> 12. **Inventory PAT ceilings** — authz wave, no report yet.
> 13. **System-notification catalog** — **RECEIVED**, mount contradiction
>     resolved, content-only posture; gate open pending the owner's
>     focused route/store regression.
> 14. **Flat-token fleet authorization** — no report yet.
> 15. **Passkey step-up authorization** — no report yet (earlier reported
>     as the `mfa/handlers.rs` churn owner).
> 16. **Token-key rotation security** — no report yet.
> 17. **Provisioner-tag workflows** — no report yet.
> 18. **IdP-sync API slices** — store substrate **RECEIVED** (0053, zero
>     routes); slices gated on stable build + slice-1 RBAC; next prefix
>     **0054**.
> 19. **App-host-token contract** — no report yet.
> 20. **Workspace port-share clients** — no report yet.
> 21. **Provisioner job filtering + owner-precheck** — no report yet.
> 22. **OAuth2 consent/secret lifecycle** — no report yet.
> 23. **External identity authz contracts** — no report yet.
> 24. **Versioned preset enumeration** — no report yet.
> 25. **Template version source comparison** — no report yet.
> 26. **Workspace operations Rust SDK** — no report yet.
> 27. **Loadtest log-follower contract** — no report yet.
> 28. **Usage-ping + historical agent-log retention** — no report yet.
> 29. **App-status ingestion safety** — no report yet.
> 30. **Provisioner job timeout reaper** — report **RECEIVED**;
>     config/boot mapping handoff **CODE-COMPLETE in source** (verified
>     in-tree; 4+4 tests written, NOT executed). Gate stays OPEN for
>     cargo test/clippy/fmt + operator-docs/generated-usage-text
>     regeneration.
> 31. **Connection audit lifecycle** — report **RECEIVED**; ALL
>     sub-gates now RECEIVED / **CODE-COMPLETE**: migration 0054, compat
>     (a) DTO mirror + accepted site-mirror review, compat (b) insights
>     NULL-user, label fix, and **aggregation fix** (`LEFT JOIN` +
>     `unknown_users_visible` verified in-tree; BF-09/10/11 written).
>     **Every test in this family is written, NOT executed — gate 31
>     stays OPEN for validation and the consolidated delta.**
> 32. **Domain SDK modules: account recovery** — report **RECEIVED**
>     (contract/wiremock tests written, NOT executed; zero new routes and
>     no migration claimed); linked to gate 36 — **requires the account
>     owner's reconciliation against the final six palette ids + 8/32/13
>     defaults AND the tri-state-vs-bi-state font-size gap** before the
>     linked DTO diff clears.
> 33. **Endpoint SDK completions** — no report yet.
> 34. **Deployment quiet-hours UI** — no report yet.
> 35. **Settings navigation discoverability** — no report yet.
> 36. **Appearance/accessibility** — report **RECEIVED**, landed
>     `0055_appearance_accessibility.sql` (skipped already-claimed 0054;
>     chain 0001–0055 contiguous, verified); **GATE OPEN — validation
>     unrun**: db migration suites, appearance PG/HTTP, site vitest,
>     svelte-check/prettier, Playwright appearance spec all required;
>     stays linked to gate 32's addendum for ONE consistent DTO diff.
> 37. **Deployment policy config-root** — report **RECEIVED**,
>     validation-pending (9 config + 4 boot tests written, NOT executed);
>     zero-wire posture matches prediction; the reaper timeout-keys +
>     boot mapping handoff is now **CODE-COMPLETE in source** (validated
>     via gate 30); pair still linked to gate 38, all validation
>     outstanding.
> 38. **Deployment policy enforcement** — report **RECEIVED**,
>     validation-pending (tests written, NOT executed); pair 37–38 is
>     BOTH RECEIVED and stays OPEN jointly for real diffs + validation;
>     gate 30's reaper mapping remains separately open/unconfirmed.
> 39. **Autostart parameter preflight** — report **RECEIVED**,
>     validation-pending: exact **+1 path / +1 operation** (route +
>     shared `AutostartPreflight*` DTOs verified in-tree; scheduler-path
>     + carriage rule mirrored from live code; 404-not-403 guard); tests
>     written, NOT executed; surface row + regen owed by the surface
>     owner — until then inventory shows exactly ONE expected drift.
> 40. **Template ACL principal discovery** — report **RECEIVED**,
>     validation-pending: exact **+1 path / +1 operation**, update-gate
>     + disclosure rule handler-recorded, exact bounded params,
>     restricted-projection proof in-tree, `template_principals` modules
>     registered shared (ruling decides schema count), **zero
>     migrations**; cargo test/vitest/svelte-check/regen all REQUIRED.
> 41. **Organization member read** — report **RECEIVED**,
>     validation-pending (tests written, NOT executed; GET verified
>     in-tree on the formerly DELETE-only row): exact **+0 paths / +1
>     operation**; `OrganizationMemberResponse` shared-vs-inline
>     registration decision (+1 schema or content-only) still open.
> 42. **Fleet build-update stream** — report **RECEIVED**, validation-
>     pending: **actual +2 paths / +2 operations** — both
>     `/admin/fleet-build-updates{-ws,}` verified MOUNTED (`realtime/
>     mod.rs:321/:325`) ⇒ owed surface rows + inventory registration;
>     client/loadtest/site layers verified present; PG matrix (incl.
>     deterministic overflow storm) written, NOT executed; gate OPEN.
> 43. **Runtime profile collection** — report **RECEIVED**,
>     validation-pending: **exact +2 paths / +2 operations**
>     (`GET /debug/profile{,/{profile}}` verified mounted; 401-before-
>     state/403/409/413/503 matrix + single-flight/cancel semantics
>     recorded; 20+8 tests written, NOT executed). Owed surface rows +
>     inventory registration land with clearance; gate OPEN.
> 44. **Proxy trusted headers** — report **RECEIVED**, validation-
>     pending, zero-route confirmed; compat default pinned (empty ⇒
>     `Forwarded`→`X-Forwarded-For`; non-empty ⇒ authoritative); shared
>     resolver incl. app-guard parity; tests written, NOT executed;
>     gate open for cargo/clippy/fmt + security validation.
> 45. **Transport pool config — TLS acceptor gate** — report
>     **RECEIVED**, validation-pending: explicit version floor
>     (`rustls_versions_for_min` verified), verifier/provider/ALPN
>     preservation met in source, single `resolve_tls` construction path
>     (**in `lib.rs`, not boot.rs**), legacy 2-arg compat kept; tests
>     written, NOT executed — gate OPEN for cargo/clippy/fmt/CI.
> 46. **Transport pool config — PG idle bounds gate** — report
>     **RECEIVED**, validation-pending: reaper design (sqlx 0.9.1 has no
>     max-idle), `PoolConfig.max_idle_connections` default `None` =
>     pre-lane surface, `InvalidIdleBound` validation before I/O, boot
>     `pool_config`/`connect_pool` carry + fail-fast verified in-tree;
>     tests written, NOT executed — gate OPEN for db+server cargo test
>     (docker-gated incl.), pedantic clippy, CI.
> 47. **HSTS projection** — report **RECEIVED**, validation-pending;
>     **attribution RESOLVED** — HSTS config fields predate the lane
>     (root commit `7a6312ce…` + HEAD contain them; uncommitted config
>     diff has zero HSTS lines). STAY OPEN: line-by-line `meta.rs`
>     allowlist check (untracked impl, no TLS/HSTS entries spotted) +
>     OpenAPI/inventory surface, cargo/clippy/fmt, real TLS/plain-HTTP
>     validation; STS emission = intentional wire-visible header
>     behavior (zero-wire = no schema/route/migration only).
> 48. **Metrics collection switches** — report **RECEIVED**,
>     validation-pending: collectors (2,164 lines, mode refusals +
>     caps + non-leakage verified in-tree), reuse-only visibility
>     widens, both test files written NOT executed; config flags
>     pre-existed (baseline pattern-miss corrected above) but are
>     **runtime-inert until the §6.1 `serve()` boot attachment lands** —
>     that handoff + cargo test/clippy keep the gate OPEN; no schema/
>     route/migration impact.
> 49. **First-party app-status producer** — report **RECEIVED**,
>     validation-pending: agent-api DTO (verified, incl. 160/2048 wire
>     bounds) + `HttpAgentApi` + bounded Unix-socket intake with
>     credential-safe drain all verified in-tree; **agent-api-local DTOs
>     ⇒ no schema delta expected**; fmt-check only — compile/tests/clippy
>     NOT run; no new route/migration; joint classification with gate 29
>     stays OPEN.
> 50. **External-provider compatibility + installations** — BOTH gates
>     **RECEIVED**, validation-pending: config keys + types-plane DTO
>     (registration ruling applies; possible +1 schema + status content
>     at probe), seven-kind policy tables, four named adapters kept,
>     SSRF-pinned bounded transport, client + site layers verified
>     in-tree; compat fixtures + full test suites written, NOT run
>     (cargo/clippy/pnpm/vitest all outstanding); no new routes or
>     migrations; handoffs owed (OpenAPI regen, `token_uses_basic_auth`,
>     one `external-auth.test.ts` fixture field); gate-23 existing-vs-
>     added review stays open.
> 51. **Active-version preset invalidation** — report **RECEIVED**,
>     validation-pending, **route verified MOUNTED** (`handlers.rs:95`)
>     ⇒ actual **+1 path / +1 operation**; lock/bulk-stamp/409/audit-
>     outbox-per-preset single-commit semantics recorded; client+site
>     verified present; 7 PG + 4 wiremock + 3 site tests written NOT
>     run; **zero migrations verified** (0056 still free); surface row +
>     DTO + audit-copy + metrics handoffs owed — gate OPEN.
> 52. **Resource statistics pipeline** — no report yet; **dated UPDATE:
>     `0056_agent_resource_samples.sql` landed 21:21:55 with an in-file
>     0056 claim + steward handoff for this lane** — contention appears
>     resolved in this lane's favor pending its report confirming the
>     claim; **but ~1 min later a SECOND 0056 landed (build digest,
>     21:22:15) — collision recorded as HARD HOLD; per first-claimer
>     rule + mtimes this lane keeps 0056, digest must renumber to 0057.**
>     Still owed: report, route/DTO registration decision, honest-error/
>     last-good DTO verification. **21:23: owner NOTIFIED;
>     must confirm retained 0056 claim in report + this ledger — HARD
>     HOLD until digest renumbers + chain re-audits contiguous.**
>     **21:31: report RECEIVED, validation-pending — all files
>     verified in-tree; **NO-NEW-ROUTE ⇒ +0/+0**; additive shared DTOs
>     under the standing registration ruling (exact schema delta =
>     registry + probe decision); 0056 retention confirmed in report +
>     `migration-coordination.md` ⇒ collision condition met for THIS
>     lane; tests written NOT executed — gate OPEN for full Rust/PG/
>     site validation.**
> 53. **Provisioner daemon retention** — report **RECEIVED**,
>     validation-pending: default-enabled 7 d/64 HA-elected worker
>     verified in-tree incl. NULL-clock `mark_stale_daemons_offline`
>     fix + independent DELETE re-checks; count-only metrics pinned,
>     `endpoints.rs` docs-only (no wire change), site notice + tests
>     all written NOT executed; zero routes, zero migrations verified
>     (58-file chain); **gate OPEN for config-key/boot/`provisionerd_
>     host`-spawn/metrics-registry handoffs + full validation — not
>     deployment-configurable or metrics-installed until they land.**
> 54. **Weekly failed-build digest** — no report yet; **dated UPDATE:
>     migration `0056_weekly_failed_build_digest.sql` landed 21:22:15
>     DUPLICATING prefix 0056 (resource-samples claimed it 20 s earlier)
>     ⇒ HARD HOLD: lane owner must renumber to next free (0057) before
>     any migration run or clearance.** New notify kind must still be
>     reconciled with gate 13's catalog retain filter; no new management
>     route expected. **21:23: owner NOTIFIED — must rename to
>     `0057_weekly_failed_build_digest.sql` (file/header/references),
>     record old→new mapping + reason, re-audit 0001–0057 contiguous,
>     next free 0058; HARD HOLD releases only on report confirmation +
>     directory re-audit.** **21:26: rename LANDED in-tree
>     (`0057_…` @ 21:24:05 with mapping + reason in header; directory
>     contiguous 0001–0057) — hold now OPEN pending the report's
>     confirmation alone.** **21:32: digest report FILED —
>     rename + collision + chain audit confirmed with dated section;
>     collision condition satisfied ⇒ HOLD RELEASED. Gate 54 itself
>     stays OPEN: implementation content not yet ledger-verified;
>     cargo/PG/site validation outstanding.** **21:33: full
>     lane RECEIVED, validation-pending — `report.rs` worker + kind
>     table + boot wiring (`:652`) + 11 PG tests + shared DTOs +
>     generic-route client + site verified in-tree; zero stale digest-
>     0056 refs; chain re-audited 0001–0058; collision HOLD RELEASE
>     stands; schema delta deferred to registry + drift probe; gate
>     OPEN for handler/DTO/router/drift review + full validation.
> 55. **CLI stat + dotfiles** — report **RECEIVED**, validation-
>     pending: CLI `Stat` dispatch + stat/dotfiles modules, dotfiles.tf
>     template + server template tests, site settings page/API/layout
>     all verified present; tests written NOT executed (Rust, HCL,
>     site, real-Git lifecycle all outstanding). **BLOCKING DEPENDENCY:
>     site client targets `/api/v1/users/me/dotfiles` GET+PUT (verified)
>     while the server route is intentionally unmounted (verified
>     absent)** — see gate 56; gate stays open for that route + all
>     validation.
> 56. **Dotfiles server route integration (DISPATCHED, write-only)** —
>     no report yet: inspect users/router/store, then provide or verify
>     owner-scoped `GET`/`PUT /users/me/dotfiles` with personal RBAC/PAT
>     ceilings, bounded URL/branch/path validation, NO shell
>     interpolation, preserved Git host-key verification, confirmed
>     install scripts, `.bak` preservation, shared DTOs + typed Rust
>     client with wire tests. If mounted ⇒ potential +1 path / +2 ops,
>     counts from handler + drift probe only; migration NOT assumed —
>     if proven necessary, wait for HARD HOLD release, then re-audit
>     prefix (never assume 0058). **21:31: lane LIVE —
>     `0058_user_dotfiles.sql` @ 21:29:31 with documented clean
>     dispatch-time re-audit (next free now 0059), and
>     `/users/me/dotfiles` now MOUNTED (`users/mod.rs:67`, `get` handler
>     `users/dotfiles.rs:58`) ⇒ potential +1/+2 confirmed on-track;
>     `reports/dotfiles-server-route.md` still unfiled — gate OPEN for
>     the report + all validation.** **21:32 audit re-audit:
>     dotfiles report STILL unfiled (verified); `0058_user_dotfiles.sql`
>     remains the newest file @ 21:29:31 — it is the ACTIVE lane's own
>     recorded claim, not a new audit finding and not permission for any
>     other lane to claim a prefix; next free 0059 per fresh unique/
>     contiguous listing; gate 56 stays active.**
>     **UPDATE 21:34 — GATE 56 REPORT FILED: RECEIVED,
>   VALIDATION PENDING (`dotfiles-server-route.md`); independently
>   verified:** the route did not exist and is now provided — NEW
>   `users/dotfiles.rs` owner-scoped GET/PUT `/api/v1/users/me/dotfiles`
>   registered in `users/mod.rs` as exactly ONE route line
>   (`get(dotfiles::get).put(dotfiles::update)`) ⇒ **actual expectation
>   +1 path / +2 operations**, final drift-probe confirmation. GET
>   returns the nine-field snake_case site projection (report; exact
>   field set pinned by its wire tests at validation); PUT accepts only
>   `{repository, branch?}` with `deny_unknown_fields`, configuration-
>   only. Credential literals `read_personal`/`update_personal` fail
>   closed BEFORE queries (verified `:63/:84/:107`), then owner-attached
>   `Action::ReadPersonal/UpdatePersonal` engine checks with PAT/plain-
>   scope ceilings; **no caller-supplied user id; foreign addressing is
>   not mounted.** Validators match the CLI's shell-metacharacter/
>   refspec-injection rejection and 2048/255 bounds (DB CHECKs verified
>   `0058:33/:36/:39`); no shell interpolation, no Git env or host-key
>   overrides. Configuration edits preserve lifecycle history, `.bak`
>   conflicts, and the confirmed install-script projection.
>   `0058_user_dotfiles.sql` adds per-owner persistent state with
>   status/length CHECKs — persistent state proven necessary. Chain
>   re-audited HERE: 58 files, unique contiguous 0001–0058 ⇒ next free
>   **0059 only by fresh re-audit at claim.** The report's older
>   “digest report unfiled” statement is superseded by this ledger's
>   formal collision-hold RELEASE — that hold is NOT re-opened. Shared
>   plane: NEW `libredev-types/src/dotfiles.rs` (+ `lib.rs:35`) —
>   `DotfilesStatus` unknown-fallback, `DotfilesConflict`,
>   `DotfilesSettings`, `UpdateDotfilesRequest`, bounds + wire tests ⇒
>   **ToSchema/registry impact decided ONLY by actual registry + drift
>   probe.** NEW `libredev-client/src/dotfiles.rs`
>   (`Client::dotfiles()`/`update_dotfiles()`) +
>   `tests/dotfiles_contracts.rs` (exact paths/methods/body/CSRF + error
>   envelopes); NEW `tests/dotfiles_pg.rs` (401, PAT matrix, owner
>   isolation/foreign 404, validation-persists-nothing, lifecycle
>   projection + `.bak`-preserving edits, success/failure coexistence) —
>   **ALL tests WRITTEN, NOT EXECUTED.** Required validation: types
>   tests, client contracts, server `dotfiles_pg` + units, libredev-db
>   tests + `migrations/validate.sh` incl. 0058, cargo check/clippy
>   types/client/server, site vitest/svelte-check/browser E2E against
>   the LIVE route. **OpenAPI/inventory regeneration owed after
>   clearance** (+1/+2 rows + DTO registration). Audit-event ruling:
>   appearance-style NO-AUDIT chosen for personal configuration —
>   **flagged for policy review.** Gate 56 STAYS OPEN.
> 57. **Agent runtime debug logs (ACTIVE lane, write-only)** — no report
>     yet; local-only Unix-socket contract fixed (`GET
>     /api/v0/debug/logs?after=<RFC3339>`, raw text/plain, truncated
>     header every success, 10/100 MiB ceilings, honest 400/missing-
>     errors, root/symlink confinement); NOT a control-plane route; no
>     shared DTO/migration expected — verify from diffs; tests to be
>     written, NOT executed.
>     **UPDATE 21:50: report **FILED — RECEIVED**, validation-
>     pending: `debuglogs.rs` 1,492 lines + all seven markers + localapi
>     contract constants verified (21 `#[test]` counted vs reported 18 —
>     reconcile at validation); tracing composition + boxed-layer trap
>     fix + per-epoch wiring verified; rustfmt-parse only, NOTHING built
>     or run; local-only, no DTO/migration; **joint 57/58/62 review
>     open — contract compatibility must be verified, not assumed.**
> 58. **Support-bundle agent diagnostics (ACTIVE lane, write-only)** —
>     no report yet; consumes gate 57's contract via workspace-read
>     `GET /agents/{agent_id}/debug/logs` proxy (authz-before-dial,
>     isolation, redaction, truncation propagation, no token disclosure,
>     honest older-agent `unavailable`) ⇒ potential +1/+1 ONLY if
>     mounted; manifest fix PREFERS existing agent-detail GET + shared
>     Agent DTO (zero route) — live-manifest proxy only if provably
>     insufficient, never the `/agent/manifest` credential plane
>     (`surface.rs:3107`); another potential +1/+1; jointly classify
>     with gate 57; zero migrations expected.
>     **UPDATE 21:44: report **RECEIVED**, validation-pending,
>     production wiring OPEN — `debug_proxy.rs` 1,209 lines/20 tests
>     verified; route mounted via `routes_with` ⇒ **actual +1/+1, no new
>     DTO**; honest `UnwiredAgentLocalApiDial` 503 default ⇒ NOT
>     operational; manifest fix consumes agent-detail read (zero route);
>     SDK/CLI/`logs.txt` redaction verified; gate-57 code landed, report
>     still absent; rustfmt-parse only, nothing executed; joint review
>     blocked on gate 57's report; stays OPEN for gate 62 + validation.
> 59. **Dotfiles lifecycle ingestion (ACTIVE lane, write-only)** — no
>     report yet; prefers existing authenticated agent metadata/report
>     path (clean baseline verified), honest `never` until valid
>     ingestion, agent-ownership-derived owner (never caller user id),
>     stale-overwrite prevention, replay/monotonic protection, redaction
>     + allowlist + `.bak` preservation, older-agent honesty; server
>     never clones/symlinks/executes; NO migration expected (0058
>     columns exist); possibly content-only, no new user route;
>     jointly reviewed with gate 56.
>     **UPDATE 21:45: report **FILED — RECEIVED**, validation-
>     pending. Exact route resolved from the router: **`POST
>     /agent/dotfiles-state`** (agent-credential plane, unrowed ⇒ actual
>     **+1/+1 owed**, probe final); agent-api-local DTOs ⇒ no schema
>     delta expected (registry/probe confirms); shared plane gains only
>     a non-schema const; NO migration (58-file chain verified); tests
>     written NOT executed; joint 56/59 review stays OPEN.
> 60. **Cancel-policy enforcement (ACTIVE lane, write-only)** — no
>     report yet; makes `allow_user_cancel_jobs` real in the cancel path
>     (verified inert today — `builds/mod.rs:724+` never reads it);
>     truth-table incl. owner override + pending-job exception explicit
>     + tested; ceilings/hiding/ordering preserved; no route/schema/
>     migration expected — verify diff; tests to be written, NOT
>     executed; joint review with gate 61.
>     **UPDATE 21:46: report **RECEIVED**, validation-pending,
>     NOT CLEARED — `cancel_policy.rs` sole consumer verified (6 unit
>     tests, 8 PG tests written NOT executed, last-gate-before-mutation
>     at `builds/mod.rs:774`); truth table incl. NEVER-default-on-missing-
>     template verified. **Two holds: (a) the workspace-owner override
>     widening is NOT main-agent approved — gate 63 re-evaluates against
>     Coder parity; (b) confirmed generic `POST|PATCH
>     /provisioner-jobs/{job}/cancel` bypass can reach `workspace_build`
>     without the flag ⇒ gate stays OPEN for gate 63 + joint 61 review.**
>     **UPDATE 21:54: both holds resolved in code by gate 63
>     (parity revert + shared-policy gate on the generic route, verified
>     `jobs.rs:244`); open state narrowed to validation + joint
>     60/61/63/68 review + gate 68's second ceiling.**
>     **UPDATE 22:05: gate 68 RECEIVED — the second ceiling is
>     landed in code; gate 60's open state is now purely joint-diff
>     review + validation.**
> 61. **Template lifecycle-policy management (ACTIVE lane, write-only)**
>     — no report yet; exposes the four existing timing columns + allow
>     flag across store/DTO/client/Svelte (scheduler consumption
>     verified, DTO omission verified); zero=disabled + sparse-null
>     semantics, default-true compat, existing routes ONLY ⇒
>     **content-only expectation**, counts from handler + registry +
>     probe only; existing-vs-new workspace propagation explicit +
>     tested; zero migrations expected; joint review with gate 60.
>     **UPDATE 21:51: report **FILED — RECEIVED**, validation-
>     pending: NO migration verified (all five columns pre-exist
>     0001:351-358); propagation PINNED to live-JOIN ⇒ applies to
>     existing workspaces at next evaluation (one-way dormancy + point-
>     of-no-return caveats recorded); store/handlers/lifecycle/
>     scheduling verified in-tree, hot `TemplateRow` untouched; FOUR
>     new PG tests verified by name (`:2384/:2497/:2582/:2635`), all
>     tests written NOT executed (exact commands recorded in wave
>     entry); client/site verified; expected surface **content-only**
>     (+5 shared-schema field groups, route inventory untouched) —
>     counts ONLY from handlers + registry + drift probe. **JOINT
>     60/61/63 REQUIRED: reconcile 'non-owner' wording + final override
>     truth table — report's handoff wording is insufficient for gate
>     60's unapproved workspace-owner widening; management writes must
>     hit the same live column read per request (verified).
>     **UPDATE 22:05: gate 68 RECEIVED; owner-role-only truth
>     table holds end-to-end (test-asserted) — management wording
>     reconciliation completes at the joint 60/61/63/68 diff review.**
> 62. **Support-bundle dial wiring (ACTIVE lane, write-only)** — no
>     report yet; production `AgentLocalApiDial` + boot `set_shared` via
>     existing authenticated agent/mesh connectivity + composition root;
>     workspace-READ-backed grants, NOT connect-scoped app dial; authz/
>     cursor validation before dial, bounds, fidelity, truncation/
>     redaction, token non-disclosure preserved; consumes gate 57's
>     fixed local contract without touching agent-owned files; provider
>     installed exactly once, honest 503 paths retained; **no new
>     route/migration/OpenAPI path expected** (gate 58 route already
>     mounted); tests written NOT executed; jointly classify 57/58/62
>     at clearance.
>     **UPDATE 21:53: report **RECEIVED**
>     (`support-bundle-dial-wiring.md`), validation-pending, **NOT YET
>     OPERATIONAL END-TO-END** — verified in-tree: fixed
>     `agent-local.v1` mesh dial scopes with NO host/port repointing
>     (`mesh-proto/src/dial.rs:11/:46-48` const verified);
>     `MeshAgentLocalApiDial` (`local_api_dial.rs:30/:92`) over the
>     existing authenticated mesh connection + live coordination nonce;
>     workspace-READ-backed grant minting with connect-scoped app dials
>     unchanged (`terminal_auth/authorizer.rs` `DialScope::agent_local_api`
>     + distinct-grants tests `:1300/:1335/:1345/:1376`); provider
>     installed ONCE via `boot.rs:1317-1323` →
>     `runtime.install(pty, app, agent_local, …)` with the HA runtime
>     `agent_local` slot (`ha/mesh_runtime.rs:40/:67/:76`) and honest
>     follower/unwired 503 retained; authz, owner/org isolation,
>     cursor-validation-before-dial, timeouts, token non-disclosure
>     preserved; **proxy cursor handling corrected to the ACTUAL agent
>     contract** (verified `debug_proxy.rs:425-464`: exclusive RFC3339,
>     empty+duplicate-after rejection, percent decoding with literal `+`
>     preserved, malformed escapes rejected honestly, unknown keys
>     ignored); 12 MiB ceiling + honest truncation markers preserved;
>     `# libredev-debuglogs` markers informational while the
>     authoritative header remains the completeness signal; upstream
>     error bodies/mesh messages no longer reflect credentials;
>     `agents_detail_pg.rs` debug tests verified (`:28/:416/:420`).
>     `git diff --check` reported clean; **NO builds/tests executed.**
>     No additional control-plane route/migration/OpenAPI path beyond
>     gate 58's recorded +1/+1. **VERIFIED BLOCKER (report :92-111
>     confirmed by ledger):** `libredev-agent/src/mesh_attach.rs`
>     registers ONLY `TerminalDialHandler` + `AppDialHandler` (`:215/
>     :218`); App requires loopback port ≥9, `agent-local.v1` has no
>     host/port, `DialHost` returns `UnknownService` BEFORE agent dial
>     authorization ⇒ current agents honestly produce public 503.
>     Gate 62 NOT operational until gate 67 lands + joint contract
>     validation.
>     **UPDATE 22:06: gate 67's bridge LANDED (verified in
>     tree, waits 67) — the `UnknownService` blocker is resolved IN
>     CODE. Gate 62 remains **NOT operational** until the joint
>     57/58/62/67 contract/diff review completes and all four gates'
>     written tests execute green; upstream 400/405⇒sanitized-503
>     ruling unchanged.**
> 63. **Generic-cancellation store-policy enforcement (ACTIVE lane,
>     write-only)** — no report yet; closes the `workspace_build` bypass
>     at the shared policy/store boundary; other job kinds and internal
>     timeout/reaper/system paths preserved via an EXPLICIT trusted path;
>     identity from authoritative job/workspace rows; pending exception,
>     fail-closed missing template, terminal 409, no-side-effect denial
>     preserved; must resolve the unapproved workspace-owner-vs-owner-
>     role-only override or record the deviation prominently; owns
>     `provisioners/jobs.rs` + related store modules + shared
>     `cancel_policy.rs`; **no route/migration/generated/OpenAPI/authz-
>     core/boot/config edits expected**; tests written NOT executed;
>     joint review with gates 60/61.
>     **UPDATE 21:54: report **RECEIVED**, validation-pending —
>     generic bypass closed strictly pre-mutation (`jobs.rs:244`, verified
>     ordering comment), authoritative path-pinned identity, fail-closed
>     503, non-workspace kinds byte-identical; `may_override` REVERTED
>     owner-role-only (verified `:66-67/:138`) resolving gate 60's
>     widening; 17 PG tests counted (8+9) written NOT executed; fixture
>     repair verified; rustfmt-parse only. Sign-offs: pending exception
>     ACCEPTED (no duplicate fix), 409/503/messaging ACCEPTED, generic
>     ceiling gap NOT accepted ⇒ gate 68 dispatched. Joint final review
>     60/61/63/68; chain 0001-0060 re-audited here.
>     **UPDATE 22:05: gate 68 RECEIVED — generic route now
>     dual-ceiling with pre-resolved facts (`cancel_policy.rs:232/:259`
>     verified); gate 63's ordering/trust-boundary design held; joint
>     diff review + validation still owed.**
> 64. **Agent credential lifecycle (ACTIVE lane, write-only, qwen)** —
>     no report yet; rotation/retirement exclusion + inert token_ttl/
>     disconnect_grace enforcement; token_hash ring w/ live-row re-hash,
>     grace/TTL/ghost-reaping semantics, HA/restart safety; **boot.rs
>     FORBIDDEN (gate 62) — owes wiring handoff**; optional migration
>     only after re-audit + gate-66 contention record.
>     **UPDATE 21:53 — BOOT EXCLUSION **RELEASED**: gate 62
>     completed its `boot.rs` work (verified wired `:1317-1323`), so
>     gate 64 MAY make its minimal agent-ring/Service/projector/token-
>     TTL/disconnect-grace boot edits — ONLY after re-reading current
>     `boot.rs`, PRESERVING gate-62's support-dial lines, and REPORTING
>     those edits. Gate 66's boot exclusion is UNAFFECTED and stands
>     until separately released. (Also note: 0059 is now claimed by
>     gate 66's lane — gate 64's optional migration takes the next
>     actually free prefix per the 0059 steward handoff.)
>     **MIGRATION UPDATE 21:54: gate 64 EXECERCISED that option
>     — `0060_agent_token_expiry.sql` landed 21:53:17 (token_ttl
>     expiry metadata). Handoff compliance verified by this ledger: its
>     header records a fresh 59-file/0001–0059 pre-claim audit, names
>     gate 66's 0059 as occupied, takes 0060 as the next ACTUALLY free
>     prefix, and continues the steward chain. Fresh re-audit: **60
>     files, unique contiguous 0001–0060, zero duplicates ⇒ next free
>     0061, fresh claim-time re-audit only.** **OBSERVATION (honest
>     gap, not adjudication):** unlike gate 66's claim, this claim is
>     **NOT yet mirrored in `migration-coordination.md`** — gate 64's
>     lane OWES that coordination-log record with its report; the
>     ledger records the claim from the migration header + this
>     directory audit, not as an assumed-duplicate entry. Gate 64's
>     report is still UNFILED; migration impact now concrete, surface
>     delta still waits for report + handlers + probe.
>     **UPDATE 22:03: the owed `migration-coordination.md`
>     mirror for 0060 is **RESOLVED by the lane's own entry** — the
>     0059 section now carries a post-claim concurrency audit naming
>     gate 64's `0060_agent_token_expiry.sql` re-audit + claim and the
>     60-file/0001-0060 chain (verified at coordination log `:198-201`
>     this pass). Gate 64's OWN final report remains **UNFILED**
>     (re-verified this pass) — its report + boot-wiring disclosure
>     obligations are NOT cleared and gate 64 must NOT be marked
>     complete without inspecting its report.
>     **UPDATE 22:04 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, NOT CLEARED (`agent-credential-lifecycle.md`);
>     independently verified:** NEW `DurableAgentKeyRing` over ONE
>     `SharedTokenRing` honoring starts_at/deletes_at with
>     `root_key_any` enabling the sliding re-hash and no key material
>     in Debug (verified `keyring.rs:13/:94/:140/:241`);
>     `TOKENS_BY_SEQUENCE_SQL` now UNION ALLs `api_keys` + LIVE
>     `workspace_agents` excluding soft-deleted/token-less rows
>     (verified `rotation/store.rs:134+` union shape), fixing admin
>     counts and the retirement reference guard; **minimal released
>     boot.rs wiring landed** for the durable ring (`boot.rs:508-510`
>     verified, token_ttl riding the service) + AgentService/
>     BuildProjector TTL + NodeMembership disconnect grace, and gate
>     62's support-dial lines are PRESERVED (verified still present,
>     shifted `:1331-1339`). Migration 0060 adds NULLABLE
>     `workspace_agents.auth_token_expires_at` — NULL preserves legacy
>     rows, re-hash does NOT extend expiry (verified `:23`); TTL
>     stamped on projector INSERT, devcontainer hello upgrade, and
>     instance-id exchange; `AGENT_TOKEN_LOOKUP_SQL` enforces expiry
>     with byte-identical uniform 401 (verified `auth.rs:74`);
>     `AGENT_STATUS_SQL`/`AGENT_LIVE_SQL` share the disconnect_grace
>     interval across builds/services/detail/realtime with explicit-
>     close and never-connected timeout preserved, and the NodeMember-
>     ship every-tick ELECTED ghost sweep uses the same window. NEW
>     `tests/agent_credentials_pg.rs`: **5 PG gates (count verified) +
>     unit tests — ALL WRITTEN, NOT EXECUTED.** Required validation:
>     fmt/clippy/check workspace; rotation gates `token_rotation`,
>     `token_rotation_boot_pg`, `ha_failover_pg`; `agent_credentials_pg`
>     + instance-identity/external-agent/realtime/build-resources/
>     agents suites; libredev-db full-chain up/down/dry-run INCLUDING
>     the never-executed 0060 Down mirror. Coordination mirror for
>     0060 resolved at `migration-coordination.md:198-201`; chain
>     0001-0060 re-audited at this entry (60 files, zero duplicates) —
>     next 0061 only by fresh re-audit.
>     **OPEN EVIDENCE CONTRADICTION (this ledger read both sides):**
>     report :212-216 and `tests/agent_credentials_pg.rs:588-599`
>     (assertions VERIFIED verbatim: post-retirement `hello` with the
>     ORIGINAL tokens returns OK; comment claims 'the slide, not a
>     forced re-issue, is what resolves the grace window') CONTRADICT
>     the preserved-invariants prose at report :230-232 ('old agent
>     tokens ... fail after retirement ... pg test 3 pins both
>     directions'). One of the two is false; the TEST AS CODED supports
>     the :212 side, so the :230-232 invariant wording is the suspect.
>     **Gate 64 is NOT cleared on this contradictory evidence.**
>     Resolution must distinguish re-hashed ORIGINAL SECRETS now stored
>     under sequence 2 from UNMIGRATED credentials still carrying
>     sequence 1 material. **GATE 73 DISPATCHED (same owner).**
>     **UPDATE 22:07: contradiction RESOLVED by gate 73
>     (full record at waits 73): the :230-232 invariant bullet was
>     FALSE for the SLID population and has been corrected; pg test 3
>     was accurate; the genuine old-sequence invariant lives in the
>     NEW `unmigrated_old_sequence_credential_dies_at_deletes_at` gate
>     (verified `:643`, dual-handle 401/200). Gate 64 semantics are
>     RECONCILED — but the gate is **NOT CLEARED**: three named proof
>     gaps remain open for main review and the entire written-test
>     matrix, including the 0060 Down mirror, is still unexecuted.**
> 65. **HTTP canonicalization + timeouts (ACTIVE lane, write-only,
>     nano)** — no report yet; enforce existing redirect keys + read/
>     write/idle timeouts; exact-host canonicalization, no forwarded-
>     host open redirect, exceptions for realtime/relay/wildcards; TLS
>     cert/ALPN/client-auth preserved; protections or explicit boot
>     refusal — never inert; no route/migration expected; tests written
>     NOT executed.
>     **UPDATE 22:03 — GATE 65 REPORT FILED: RECEIVED,
>     VALIDATION PENDING (`http-canonicalization-timeouts.md`, 169
>     lines); independently verified:** files = NEW
>     `middleware/canonicalization.rs` + `middleware/timeouts.rs` +
>     `middleware/mod.rs` + `router.rs` + `server/src/lib.rs` +
>     `libredev-cli/src/lib.rs` + `cli/tests/server.rs` + report —
>     **no boot.rs, no libredev-config, no dependency, no public-route,
>     no generated changes** (behavior on EXISTING listeners; no
>     route/migration/OpenAPI schema change expected).
>     Canonicalization: `CanonicalPolicy` projected ONCE by
>     `router::base_router` from Deployment (verified `router.rs:23/
>     :55`), OUTSIDE the application-proxy guard/dashboard chain;
>     Location built ONLY from access_url host/port/scheme/optional
>     base path — request Host/`X-Forwarded-Host`/`Forwarded`/absolute
>     URI/query NEVER copied (no forwarded-host open redirect);
>     host compare handles case / trailing DNS dot / bracketed IPv6 /
>     default ports; ambiguous/duplicate/malformed/userinfo authorities
>     FAIL CLOSED to redirect; `redirect_to_access_url` = full host+
>     scheme; `tls.redirect_http_to_https` = narrower upgrade for HTTPS
>     access_url, closing the non-canonical-host gap WITHOUT
>     downgrading deliberate HTTP; transport scheme proved by a
>     server-only `HttpsRequest` AFTER TLS handshake; forwarded scheme/
>     host consulted ONLY for `trusted_proxies` peers — untrusted
>     ignored, invalid trusted values fail closed (gate-44 ProxyTrust
>     cross-check holds); redirects are 307 + `Cache-Control: no-store`
>     (verified `:171`). Exceptions: `/healthz`, `/readyz`, `/api/v1/
>     health`, restricted mesh/relay protocol paths, valid wildcard app
>     hosts, configured path-form apps, WebSocket upgrades (a 307 onto
>     a handshake would break the upgrade — file doc verified); the
>     relay exception cannot expose arbitrary dashboard routes.
>     Dedicated TLS address: `primary_listen_address` unchanged; CLI
>     additionally binds `http_address` as redirect-only plain listener
>     ONLY when `tls.address` exists + differs + redirect flag on +
>     access_url HTTPS — no duplicate same-address socket; redirect-
>     only listener NEVER falls through to app routing; without an
>     access URL non-exempt requests get 503 and the flag alone does
>     not create a listener; `serve_with_redirect_listener` (verified
>     `lib.rs:722`) drives the existing bounded `shutdown::drive` ONCE
>     (verified `:843`) and fans completion to both listeners; existing
>     serve APIs preserved; `resolve_tls`/`RustlsListener` cert
>     loading, ALPN `http/1.1`, protocol floor, client auth UNCHANGED
>     (gate-45 preservation holds).
>     Timeouts: `HttpTimeouts::from_config` (verified `lib.rs:831`)
>     consumes the read/write/idle keys — keys are ACTUALLY consumed,
>     never inert, with None/zero as the documented disable semantics.
>     read = absolute read-header + bounded/stalled body + absolute
>     data-stream deadline; write = absolute handler/finite-response +
>     socket write-stall; idle = inactivity between/before requests,
>     SUSPENDED during active request/stream. Per-socket
>     `ConnectionControl` (verified `timeouts.rs:102`), request-ID-
>     independent overlapping HTTP/2, phases header/active-body/active-
>     no-body/idle/exempt; make-service installs controller +
>     ConnectInfo. WebSocket + long-lived event streams EXCLUDED after
>     response established; uploads NOT excluded but separately
>     bounded; finite known Content-Length preserved, unknown streams
>     streamed; all-unset passes through unchanged. **OPEN CORRECTNESS
>     HANDOFF (explicit, does NOT clear): while the body-deadline
>     wrapper is active, HTTP TRAILERS ARE NOT PROPAGATED (report :107-
>     109/:166-167; ledger-checked that no caveat comment exists in
>     `timeouts.rs` itself). Resolution required: trailer-preserving
>     implementation OR explicit main-agent acceptance. Do NOT claim
>     full parity or clear the gate on this point; validation must
>     include a trailer-bearing request/response check.**
>     **ALL tests WRITTEN, NOT EXECUTED** (hostile hosts/forwarding/
>     schemes/trusted proxies/redirect-only/no-access-URL/exceptions;
>     every timeout projection + zero/slow headers/bodies/idle/writes/
>     finite+stream; loopback plain+TLS SSE/WebSocket/upload/long
>     streams; CLI dedicated-TLS selection + same-address cases).
>     Report states NO build/test/formatter/clippy/live command run.
>     Required: `cargo test -p libredev-server
>     middleware::canonicalization`; `… middleware::timeouts`;
>     `cargo test -p libredev-cli --test server
>     dedicated_tls_address_gets_a_redirect_only_plain_listener`;
>     `cargo test --workspace --locked`; `cargo fmt --all -- --check`;
>     `cargo clippy --workspace --all-targets --locked -- -D warnings`;
>     real loopback plain/TLS redirect pair + hostile inputs + slow
>     clients + healthy streams; trailer-bearing check; graceful
>     shutdown across BOTH listeners; TLS ALPN/client-auth regression.
>     **Gate 65 STAYS OPEN** for the trailer decision, actual listener/
>     router diff review, and all validation.
> 66. **Verified-email change + revocation (ACTIVE lane, write-only,
>     nano)** — no report yet; email off self-service PATCH; reauth-
>     gated verified-email change with hashed single-use challenge,
>     throttling, honest unconfigured delivery, atomic change +
>     credential revocation + audit/outbox; delegated-admin + break-
>     glass semantics; **authn/rotation files (64) and boot.rs (62)
>     forbidden**; surface delta UNDECIDED until diffs — no content-only
>     assumption; migration only after re-audit + contention record;
>     tests written NOT executed.
>     **MIGRATION-CHAIN UPDATE 21:53 (verified at this session's gate-61
>     pass; originally caught 21:51:57 mid-turn):**
>     `0059_verified_email_change.sql` **landed** — this is GATE 66's
>     lane making its pending-state migration CONCRETE. Claim verified
>     clean by this ledger: header carries a fresh 58-file/0001–0058
>     pre-claim audit, explicit 0059 claim, steward handoff telling
>     gate 64's agent-expiry lane to re-audit and take the NEXT
>     actually free contiguous prefix if 0059 is occupied, and a
>     no-rename-to-adjudicate policy; claim also recorded at
>     `migration-coordination.md:184` (cross-verified). Fresh re-audit
>     after landing AND again at this entry: **59 files, unique
>     contiguous 0001–0059, zero duplicates ⇒ next free 0060, only by
>     fresh claim-time re-audit.** No collision, no adjudication
>     needed. Consequence: gate 66's migration impact is no longer
>     'undecided-migration' — the migration exists; route/DTO counts
>     still wait for the report + handlers + drift probe. The gate-61
>     entry's '0001–0058 / next free 0059' audit was accurate AT ITS
>     TIMESTAMP and is preserved as dated history, not rewritten.
>     **UPDATE 22:02 — GATE 66 REPORT FILED: RECEIVED, VALIDATION
>     PENDING (`verified-email-change-revocation.md`, 178 lines);
>     independently verified:** ordinary `PATCH /users/me` AND
>     `PATCH /users/{user}` no longer accept email replacement,
>     **including explicit JSON null**; the legacy email member stays
>     DECODABLE (verified `model.rs:62-63` `deserialize_present_email`
>     + 'use the verified email-change workflow' doc) but receives an
>     honest VALIDATION_FAILED while other profile fields keep their
>     behavior. **Three routes verified at `users/mod.rs:81-88`:**
>     `PUT /users/{user}/email-change` (start/replace), `POST
>     /users/{user}/email-change` (verify/commit), `POST
>     /users/{user}/email-change/resend` (rotate/resend); the
>     `{user}` slot accepts me/id/username WITHOUT extra routes =>
>     **expected +2 paths / +3 operations**, final handler +
>     drift-probe confirmation; start/resend return 202 carrying ONLY
>     challenge_id/expires_at (verified `:668/:764`), plaintext
>     challenge ONLY by email, confirm 204 (verified `:919`), Debug
>     redacts the challenge (verified `:72`). Authority: self-change
>     requires `update_personal` + owner-attached `Action::UpdatePersonal`
>     + FRESH primary proof (password/OTP/WebAuthn/OIDC within 600 s;
>     token-only/PAT => existing-shaped 428 email_change); another
>     account requires `user:manage` + `Action::Update` + site-owner
>     role + the same fresh proof — **ordinary delegated admin cannot
>     redirect recovery**; authority RECHECKED on resend/confirm;
>     service accounts + memory-only assemblies refused honestly.
>     Challenge: 32-byte OS-random (verified `random_base64url::<32>`
>     `:616/:715`); DB stores DOMAIN-SEPARATED SHA-256 bound to
>     challenge id/target/normalized address; conservative trim/
>     lowercase syntax + uniqueness at start AND confirmation; 15-min
>     expiry, one unused row/target, single-use; resend at least 60 s
>     apart and max THREE sends (verified `MAX_SEND_COUNT:51`),
>     rotating the hash; existing SMTP transport/config — missing
>     config 503 BEFORE insert, delivery failure rolls back pending
>     state; the SMTP-accept-then-DB-commit-failure caveat is
>     documented honestly. Confirmation locks target/challenge and in
>     ONE PostgreSQL transaction rechecks actor/initiator/old-address/
>     expiry/unused/hash/normalized-address/uniqueness, updates
>     `users.email`, revokes EVERY unrevoked target `api_keys` row
>     (sessions/PATs/provisioner/OAuth), marks password_reset OTPs +
>     unused email challenges used, and writes the user audit diff via
>     `AuditRecorder::record_tx` with the audit-export outbox on the
>     SAME connection; any failure rolls back ALL. Recovery re-reads
>     the account by id/current email with transactional durable OTP
>     issuance/redemption; break-glass password reset + unchanged-
>     email behavior preserved. **Fence compliance:** no authn-
>     ROTATION (gate 64) or boot (gate 62) edits required for the
>     implemented path — files touched are `backfill/users.rs`,
>     `users/users_handlers.rs`/`model.rs`/`mod.rs`, NEW
>     `users/email_change.rs`, `authn/handlers.rs`/`mod.rs` + NEW
>     focused `authn/account_credentials.rs` (within the new-focused-
>     module allowance), NEW `tests/verified_email_change.rs`,
>     migration/report/coordination — **no generated/UI files edited**;
>     generated OpenAPI/inventory/client/Svelte updates remain
>     surface-owner handoffs. Migration 0059 verified with
>     `email_change_challenges`; gate 64's subsequent 0060 claim
>     recorded above; chain 60 files unique contiguous 0001-0060,
>     next 0061 by fresh re-audit only; `migration-coordination.md`
>     records 0059 + the observed handoff. **ALL tests WRITTEN, NOT
>     EXECUTED** (coverage: normalization/hash/redaction/authority/
>     freshness/expiry/replay/resend/delivery/revocation/recovery/
>     break-glass/forced-audit-failure rollback). Required:
>     `cargo test -p libredev-server email_change`; `cargo test -p
>     libredev-server --test verified_email_change`; `cargo test -p
>     libredev-db`; `cargo check -p libredev-server`; `cargo clippy -p
>     libredev-server --all-targets`; `cargo fmt --check`; `bash
>     crates/libredev-db/migrations/validate.sh`. **Gate 66 STAYS
>     OPEN** for handler/registry/probe review (+2/+3 expected, no
>     shared-schema delta claimed — the probe has the final word) +
>     all validation.
> 67. **Agent-local debug-log bridge (ACTIVE lane, write-only, qwen)**
>     — no report yet; agent-side fixed `agent-local.v1` handler beside
>     terminal/app + `DialHost`→existing-dial-authorizer path + mesh→
>     LocalApi Unix-socket bridge with bounded head/body/metadata/time/
>     backpressure; identity/nonce/exact agent+workspace scope
>     validation; no host/port repointing or arbitrary socket path;
>     preserves raw text/plain + header semantics + real cursor
>     semantics + honest local non-success + header-bearing empty
>     future window + epoch/terminal-app regressions; 100-vs-12 MiB
>     ceiling difference INTENTIONAL; older agents honest unavailable;
>     owns agent `mesh_attach.rs` + NEW bridge module + tests/report;
>     no server boot / gate-64 / gate-65 / gate-66 / generated /
>     OpenAPI / authz-core / config / migration edits expected; tests
>     written NOT executed; unblocks gate 62's operational classification.
>     **UPDATE 22:06: report **FILED — RECEIVED**, validation-
>     pending, full verified record + joint 57/58/62/67 status in the
>     support-diagnostics wave entry. Headline ledger verifications:
>     construction-time socket path + never-consulted Host (no
>     repointing by construction); pre-socket 400/404/405/413 gates;
>     constants 16 KiB/64/30 s head, 100 MiB+1 MiB body, 50 s vs proxy
>     60 s; verbatim header/marker forwarding; peer-death race watcher;
>     authorizer reused, not changed; server/mesh trees clean of bridge
>     refs; TEN e2e tests written NOT executed (rustfmt-only touched-
>     file check). Unblocks gate 62's operational classification
>     PATHWAY only — the family stays NOT CLEARED pending joint review
>     + validation.**
> 68. **Generic-cancel second ceiling (ACTIVE lane, write-only, qwen)**
>     — no report yet; generic `workspace_build` cancel must ALSO require
>     authoritative parent-workspace update (both ceilings, parent from
>     path-pinned row) before policy/mutation; intersect workspace scope/
>     resource allowlist; credential-literal decision documented from
>     contracts/Coder; preserves hiding, 409, ACCEPTED pending exception,
>     owner-role-only override, fail-closed 503, zero-side-effect denial,
>     byte-identical other kinds + trusted internal paths; no generated/
>     OpenAPI/authz-core/boot/config/migration or gates 64-67 edits;
>     tests written NOT executed; joint final review 60/61/63/68.
>     **UPDATE 22:05 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING; independently verified:** `provisioners/jobs.rs::cancel`
>     now extracts `AuthContext` directly (same `require_session`
>     identity as the prior `Authorizer` extractor; verified `:61/
>     :232/:619`) and builds the `Authorizer` via `from_context`
>     (verified `:235`). For `workspace_build`: unchanged
>     `provisioner_job` 404/403 ceiling ⇒ unchanged terminal 409 ⇒
>     NEW parent-workspace update ceiling — verified
>     `require_scope("workspace:update")` literal +
>     `resolve_workspace_actor` + `evaluate` (`:622-623`) with
>     owner/org/ACL resource and roles ∩ credential scope ∩ resource
>     allow-list ∩ owner floor — then template policy, ALL strictly
>     before `cancel_provisioner_job` (module docs verified `:33/:45`).
>     Denial = generic 403, zero side effects; non-workspace kinds and
>     trusted internal paths byte-identical. `builds/cancel_policy.rs`
>     minimal shared changes verified: `BuildWorkspaceFacts` (`:232`)
>     + `resolve_build_workspace` with full parent facts and
>     byte-identical fail-closed 503 wording (`:259`), `pub(crate)`
>     kind const (`:123`), policy fn now takes PRE-RESOLVED facts;
>     owner-role-only override + accepted pending exception remain —
>     **owner role bypasses NEITHER ceiling** (test-asserted, `:1295`).
>     **Test counts by this ledger:** `workspace_cancel_policy_pg.rs`
>     21 tokio tests (+4 functions from the 17 counted at gate 63:
>     running/pending parent-ceiling denial `:1167` — the
>     409-precedes-ceiling expectation rides this function rather than
>     a fifth new one, reconcile names at validation —; allow-list-pin
>     intersection `:1243`; owner-role-does-not-bypass `:1295`;
>     internal store-level cancel outside the route gate `:1334`);
>     `provisioner_jobs_api_pg.rs` 7 (dual-ceiling cancel, import-kind
>     unchanged, orphan-503, cooperative state-machine re-granted).
>     Self-review fixes recorded as REVIEW (not executed validation):
>     ungranted-actor 409 expectation → site owner; `pat()`
>     return-type misuse; mislabeled gate-64 references (this lane is
>     gate 68). **ALL tests WRITTEN, NOT EXECUTED; no cargo
>     build/test/clippy run.** Required: `cargo test -p
>     libredev-server` esp. `workspace_cancel_policy_pg`,
>     `provisioner_jobs_api_pg`, `job_control_pg`,
>     `templates_control_pg`; `cargo fmt --check`; clippy. Report pins
>     enforcement order, the credential-scope decision against
>     LibreDev/Coder contracts, preserved contracts, and behavior
>     changes (`:120`: a `workspace_build` job no longer cancels on
>     the job ceiling alone, pending or running). **ACCEPTED MAIN
>     DECISIONS (dated): fail-closed 503 covering PENDING ORPHANS is
>     an honesty invariant (no authoritative parent/policy ⇒ no
>     mutation possible) — no duplicate fix lane; terminal-409
>     ordering accepted compatibility; new standard-403 envelope is
>     existing-route behavior for surface-docs review; no new
>     route/schema/migration.** Gate 68 stays open for the joint
>     60/61/63/68 diff review + all validation; the cancellation
>     family as a whole is NOT cleared until then.
> 69. **Suspension autostop + autostart-aware TTL (ACTIVE lane, write-
>     only, nano)** — no report yet; COMBINES two audit findings;
>     `owner_suspended` fact + disjunct + no-deadline succeeded-start
>     stop; failed/dormant exclusions kept, `lock_autostop` interaction
>     explicitly decided + tested; ONE shared deadline-target fn for
>     enqueue + usage (allow_user_autostop -> next allowed autostart
>     via existing tz/block-day policy, crossing rule, monotonicity/
>     max_deadline); no public route/migration expected; no 64/65/67/
>     68/70/71 files; tests written NOT executed.
>     **UPDATE 22:07 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING; independently verified:** snapshots/candidate discovery
>     add `owner_suspended` (verified `rules.rs:197`); suspended owner
>     ⇒ immediate autostop at existing autostop priority for a NON-
>     DORMANT STARTED workspace whose latest succeeded start lacks a
>     deadline (verified disjunct `:261`); exclusions PRESERVED per
>     report :17-18 — failed jobs, active/in-flight jobs, succeeded
>     stops, dormant workspaces, stopped, prebuilds do NOT take the
>     suspension arm (prebuild deadline targets remain disabled, :51).
>     `lock_autostop` interaction: SUSPENSION OVERRIDES lock as
>     security (report :22-23 rationale), ordinary deadline stops +
>     reminders stay locked — MAIN-ACCEPTED decision, test-pinned, no
>     duplicate fix lane. NEW `workspaces/deadline.rs` registered
>     (`workspaces/mod.rs:23`) and SHARED by `builds/enqueue.rs:269-
>     272` + `workspaces/usage.rs:234-239` (verified same entry
>     points): workspace/template TTL selection via
>     `allow_user_autostop`, timezone/block-day-aware next autostart,
>     STRICT autostart-crossing refinement, max-deadline cap,
>     monotonic activity updates; pinned case verified in report :55 —
>     8 h TTL + 30 min autostart ⇒ 8.5 h activity target, not the
>     ordinary one-hour window. Files verified present: rules.rs,
>     runner.rs, enqueue.rs, usage.rs, NEW deadline.rs, mod.rs,
>     `tests/scheduler_pg.rs` + `tests/workspace_usage_pg.rs` (both
>     touched, deadline/suspension references counted). Focused unit +
>     PG tests **WRITTEN, NOT EXECUTED; no builds/tests/formatters/
>     linters/PostgreSQL suites run** (report states the PG tests
>     'must not be treated as validated by this report'). Required
>     (exact, report :88-96): `cargo test -p libredev-server --lib
>     workspaces::deadline::tests`; `… --lib scheduler::rules::tests`;
>     `… --test scheduler_pg`; `… --test workspace_usage_pg`;
>     `cargo check -p libredev-server --lib`; `cargo clippy -p
>     libredev-server --lib --tests -- -D warnings`; `cargo fmt --all
>     -- --check` on the real test-Postgres harness.
>     **JOINT REVIEW WITH GATE 61 REQUIRED:** gate 61's live template-
>     policy writes propagate to existing workspaces via the live
>     JOIN, so the shared deadline calculation MUST honor those live
>     TTL/`allow_user_autostop`/`activity_bump_ms` semantics with zero
>     drift between enqueue and usage — the shared-function call sites
>     verified above are the mechanism, but the semantics review +
>     test execution are owed. **Family not cleared** until that joint
>     diff review and all tests land green. Chain re-audited at this
>     entry: 60 files, unique contiguous 0001-0060, zero duplicates ⇒
>     next 0061 by fresh claim-time re-audit only.
> 70. **configssh real-shape parse (ACTIVE lane, write-only, nano)** —
>     no report yet; phantom top-level `row["agents"]` fix VERIFIED as
>     finding (`configssh.rs:180/:186`); parses `items[].latest_build.
>     resources[].agents[]`, validated owner hostnames + agent_count,
>     stopped fallback via bounded existing queries, wildcard/ambiguity/
>     empty/error pinned; gate-71 files FORBIDDEN, resolver-handoff doc
>     if needed; no server route/migration/generated edits; tests
>     written NOT executed; joint resolver-shape note with gate 71.
>     **UPDATE 22:08 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING; independently verified:** root + devcontainer CHILD
>     agents now count in the real roster and emit sorted, validated
>     `agent.workspace.owner` host stanzas; the bare workspace stanza
>     is RETAINED for compatibility + existing SSH ambiguity handling;
>     workspace/owner/agent components are checked BEFORE
>     interpolation — unsafe names are never emitted and final block
>     validation stands. Fallback (latest build carries no start
>     agents) uses EXISTING `ControlPlane`/remote build-list +
>     build-resources routes, selects the most recent SUCCESSFUL start
>     at/before the workspace snapshot, requires the SAME template
>     version when known, and fetches resources only for the selected
>     build; **history cursor traversal capped at FOUR pages**
>     (verified `MAX_BUILD_HISTORY_PAGES:287` with the explicit anti-
>     unbounded-loop comment `:292`) — no unbounded loop, no server
>     route/auth change; `resolve_build_id` + `workspace_recovery`
>     inspected, the latter's cursor loop NOT reused precisely because
>     it is unbounded; no client API change/handoff required. Honest
>     empty/error behavior: empty workspace pages fail `--no-wildcard`
>     honestly; a workspace with no usable agents keeps its bare host;
>     malformed list/fallback failures surface as ERRORS, never
>     invented hosts; wildcard mode performs no workspace-host lookup.
>     NEW fixture `tests/fixtures/configssh_workspace_shape.json`
>     verified REAL-SHAPED by direct parse: top-level `agents` ABSENT,
>     `resources` is an array carrying 2 agents incl. a `parent_id`
>     child. **13 unit tests counted** covering nested root/child
>     emission + count, latest-without-agents fallback to the most
>     recent successful start, stopped/no-successful-start, empty
>     pages, wildcard, unsafe-hostname rejection, existing
>     multiple-root ambiguity, malformed responses, and the four-page
>     bound. **ALL tests WRITTEN, NOT EXECUTED; `git diff --check`
>     reported clean; no build/test/formatter/live command run.**
>     Required: `cargo test -p libredev-cli --lib configssh`;
>     `cargo check -p libredev-cli --all-targets`; `cargo clippy -p
>     libredev-cli --all-targets -- -D warnings`; `cargo fmt --all --
>     --check`; real mounted-payload smoke for `GET /api/v1/workspaces`
>     including root+child and stopped fallback. **Gate-71 contract:**
>     the report inspected gate 71's mid-flight `agentresolve.rs`
>     (ledger-verified: RETAINS all agents, `parent_id` used only for
>     grouping/selection `:8-10`, never bypasses the server `:18`;
>     `ssh.rs` shared-resolver use verified `:30`: root-only default —
>     one root bare, multiple roots ambiguous, explicit child by
>     name/id; `ResolvedTarget::host` qualifies children/multi-root)
>     and configssh emission MATCHES that contract ⇒ **no additional
>     resolver edit required once gate 71 lands**; if gate 71 were
>     absent, the recorded handoff is: retain `resources[].agents[]`
>     children, explicit child name/id selection, root-only
>     bare-target ambiguity — and the server must still authorize
>     EVERY agent/connect operation. **No gate-71/server/
>     authorization/client-API/generated files edited by this lane**
>     (cross-checked: changes confined to CLI configssh + fixture);
>     no server route/migration/OpenAPI schema change — CLI behavior
>     only. **Joint 70/71 final diff/contract review stays OPEN until
>     gate 71's report + tests land; family not cleared.**
>     **UPDATE 22:10: gate 71 REPORT FILED (waits 71) — its
>     `AgentCandidate` contract matches configssh emission exactly, so
>     NO configssh edit is required; joint 70/71 review narrows to the
>     final actual-diff read + executed validation, and now EXTENDS to
>     70/71/74 once gate 74 lands. Family still NOT cleared.**
>     **UPDATE 22:17: gate 74 RECEIVED (waits 74) — family
>     code-complete across all four surfaces; joint review is now a
>     single 70/71/74 actual-diff/contract read + full CLI/Svelte
>     validation, still NOT cleared.**
> 71. **Devcontainer child-agent workflows (ACTIVE lane, write-only,
>     qwen)** — no report yet; CLI resolver RETAINS parent_id children
>     (selection/grouping/ambiguity, no filtering; root defaults kept;
>     server caps still enforce) — baseline `rootAgents` filter verified
>     `ports-panel.svelte:42`; accessible child SSH/port-forward/share
>     site controls + existing child terminals; owns cli/ssh.rs/
>     portforward.rs + NEW resolver + site files; configssh (70)/
>     scheduler (69)/devcontainers mod (72)/generated FORBIDDEN; tests
>     written NOT executed.
>     **UPDATE 22:10 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING; independently verified:** NEW `cli/agentresolve.rs`
>     registered by ONE private mod line — `AgentCandidate{id,name,
>     parent_id}` (`:40`), empty parent normalizes to None, idless
>     rows skipped, `collect_agents` (`:67`); `parent_id` drives ONLY
>     the root-only default and under-parent name annotations;
>     explicit id-or-name selection with ID WINNING; unknown/
>     ambiguous/no-agents/no-root errors carry command-specific
>     `specify_hint`; `describe_agent` resolves parent names from the
>     FULL set with raw-id orphan fallback (self-review fixed a child
>     hint looking up the parent in a child-only subset and a
>     `&&AgentCandidate` iterator mismatch — both now full-set).
>     `ssh.rs` DELETES its local filter/selector and uses the shared
>     resolver (verified `:198-199` delegation); `ResolvedTarget.child`
>     (verified `:95`) makes `host()` emit an agent-qualified host
>     whenever a child is selected — bare host ONLY for one root +
>     not-child, so a ProxyCommand cannot re-resolve the root; root
>     default unchanged; child name/id + qualified hosts tested; 403
>     verbatim. `portforward.rs` delegates `resolve_agent` to
>     `latest_build_agents`+`select_agent` (verified `:470`); ports
>     list reports child listeners; tests cover defaults/child name/
>     id/no-build/no-agents/--agent hint/403-nothing-written/mixed
>     root+child JSON. Site: `ports-panel.svelte` renders child
>     `AgentListeningPorts` cards under Dev-container agents + child
>     share optgroup, PRESERVES root `draftAgentName`/default + pinned
>     strings, disables the select ONLY at zero agents, full-agents
>     empty state + no-root placeholder; `agent-ports.svelte` optional
>     note provenance; `agent-devcontainers.svelte` gains `workspaceId`
>     prop (verified `:36/:44`), Copy-SSH/Copy-port-forward EXACT CLI
>     commands with clipboard status, inline port-share row through
>     `upsertPortShareMutationOptions` with server refusals as
>     `role=alert`, missing-child disables controls with 'No agent in
>     latest build', Terminal running+ready gate preserved;
>     `devcontainers-panel.svelte` + workspace route thread
>     `workspaceId`. **No server route/store/DTO/`types.gen` change
>     needed or made.** Tests: `ports-panel.test.ts`/`agent-ports.
>     test.ts` extended + NEW `components/agent-devcontainers.test.ts`
>     (existence ledger-verified) pinning commands/gates/refusal/
>     loading/empty states. **ALL tests WRITTEN, NOT EXECUTED; no
>     build/test/lint/format command run.** Required: cargo test/check/
>     clippy/fmt for the CLI + `pnpm -C site check|test|lint|format
>     --check`; E2E type checks only (no specs reference the panels).
>     Gate-70 joint note: `AgentCandidate` contract MATCHES configssh
>     emission — no configssh edit. **Server authority UNCHANGED: SSH
>     handshake/scope/resource allowlist, listen-tunnel dial, and
>     port-share workspace-update + template-cap + foreign-agent
>     checks still decide EVERY denial; no new route/migration/OpenAPI
>     schema.** Out-of-scope: `vscode_display_app_url` root-count
>     usage in `lib.rs` (verified `:2609/:2626`) remains intentionally
>     display-only — exclusion recorded, no fix lane. **Out-of-scope
>     filter evidence VERIFIED VERBATIM by this ledger: `diagnostics.
>     rs:261-267` + `support_bundle.rs:392-398` still drop non-empty
>     `parent_id` ⇒ gate 74 dispatched. Joint 70/71 actual-diff/
>     contract review + validation REMAIN OPEN; family NOT cleared.**
>     **UPDATE 22:17: gate 74 RECEIVED — both filter sites
>     verified GONE, replaced by shared `agentresolve` reuse
>     (first-root default preserved via the additive `first_root_agent`
>     helper); the 70/71/74 family is code-complete but NOT cleared
>     pending the joint diff/contract review + all tests.**
> 72. **Devcontainer watch re-authorization (ACTIVE lane, write-only,
>     nano)** — no report yet; SSE pump must carry AuthContext/
>     Authorizer/scope/original resource and re-resolve parent + recheck
>     read EVERY poll before any emission (finding consistent: today
>     auth happens only at `watch_target` open — file docs verified);
>     closes existing resync vocabulary on denial/move/deletion/
>     backend-failure; fresh auth on reconnect; initial 401/403/hiding/
>     PAT/frame/poll/byte/backpressure contracts preserved; NO
>     post-revocation DTOs; owns devcontainers/mod.rs + direct store
>     helpers; reuses agents/detail.rs pattern; no route/migration/
>     generated/authz-core/boot/config or 69-71 files; tests written
>     NOT executed.
>     **UPDATE 22:10 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING (`devcontainer-watch-reauthorization.md`, 144 lines);
>     independently verified:** the watch pump now carries the
>     request authorizer, refreshed credential, and the ORIGINAL
>     authorized workspace `Resource` (verified `mod.rs:305/:315/
>     :318`); EVERY poll checks plain `read` scope and REBUILDS
>     `Authorizer::from_context` — the previous authorizer is ONLY a
>     continuity check, the fresh one decides the upcoming read
>     (report `:34/:47-49`); a post-row-read authorization gate runs
>     BEFORE emitting changed DTOs, so a bare row read cannot leak
>     image/workspace-folder/status/errors after revocation.
>     Closure uses the SHARED existing resync vocabulary: denial,
>     workspace movement and parent deletion emit the shared `event:
>     resync` frame (`:67`), backend failure emits `listener-reset`
>     and closes (`:70`); reconnect requires FRESH authorization. The
>     300 timed-poll bound remains but queued DTO emissions are also
>     re-authorized and byte-bounded, and the bound is EXPLICITLY NOT
>     a revocation grace (`:71-73`); exceeding the NEW bounded DTO
>     byte budget emits `stream-overflow` resync instead of growing
>     unboundedly (`:77`). Devcontainer queries are PINNED to the
>     AUTHORIZED WORKSPACE LINEAGE — `list_by_parent` retained as a
>     current-lineage wrapper pinning the latest-build lineage in SQL,
>     blocking move-time races and cross-workspace reads (`:80-83`;
>     single-place lineage constructor verified `mod.rs:173`).
>     Initial 401/403/404 behavior, SSE DTO frames, timed-poll bounds
>     and backpressure preserved; currently authorized root/child
>     reads remain supported. Files verified: `devcontainers/mod.rs`,
>     `devcontainers/store.rs`, `tests/devcontainers_pg.rs` (8 tokio
>     tests), NEW `tests/devcontainers_watch_pat_pg.rs` (2 SSE PG
>     gates verified by name: `pat_scope_narrowing_closes_stream_and_
>     refuses_reconnect` `:419`, `pat_resource_revocation_closes_
>     stream_and_refuses_reconnect` `:461`, with shared harness
>     `assert_no_post_denial_dto` `:397`) + mod.rs lib tests. Unit/
>     PG/SSE coverage spans mid-stream revocation, PAT narrowing/
>     resource revocation, reconnects, movement, deletion, backend
>     failure, bounds, authorized reads. **ALL written, NOT EXECUTED;
>     no build/compile/test/formatter/linter/live integration command
>     run.** Required (report `:118-126`): `cargo test -p
>     libredev-server --lib devcontainers::tests`; `… --test
>     devcontainers_pg`; `… --test devcontainers_watch_pat_pg` (real
>     Postgres availability required); `cargo check -p
>     libredev-server`; `cargo clippy -p libredev-server
>     --all-targets`; `cargo fmt --check`; real SSE/PG integration
>     including reconnect + mid-stream mutation timing. Existing
>     watch-route behavior only — NO new route/migration/OpenAPI
>     schema claimed, but VERIFY the actual diff (new resync reasons/
>     byte-budget frames) rather than assuming zero wire impact.
>     **JOINT REVIEW WITH GATE 71 REQUIRED:** prove authorized child
>     reads/work controls still function while revoked watches close;
>     no post-revocation DTO emission is considered validated until
>     tests execute. Gate 74 (diagnostics/support-bundle child
>     visibility) remains a SEPARATE active lane. NOT cleared.**
> 73. **Retirement-evidence reconciliation (ACTIVE follow-up to the
>     gate-64 owner; same report + focused test updates, NO new prefix)**
>     — reconcile exact sequence-versus-secret semantics: if original
>     secrets INTENTIONALLY remain valid after re-hash under the new
>     sequence, CORRECT the false invariant wording (:230-232) and
>     SEPARATELY prove old SEQUENCE MATERIAL cannot verify after
>     deletes_at/retirement. Add explicit integration evidence for an
>     UNMIGRATED old-sequence credential at/after grace/deletes_at
>     answering uniform 401 while replacement/current-sequence creds
>     work, plus intended correctly re-hashed live-row behavior, with
>     restart/shared-ring/HA adoption where fixtures permit. **Do NOT
>     weaken retirement guards or clear material early to construct a
>     test; if the state machine makes the scenario unreachable,
>     document the invariant + nearest reachable boundary + remaining
>     proof gap honestly.** Correct report/test comments/names so
>     assertions and prose agree; no semantic weakening without main
>     review. All tests remain unexecuted; **gate 64 stays OPEN for
>     gate 73 + full validation.**
>     **UPDATE 22:07 — GATE 73 RECONCILIATION COMPLETED (same
>     report + focused test updates, no new prefix, as dispatched):
>     RECEIVED, VALIDATION PENDING. Independently verified:** precise
>     semantics now stated in the report's NEW 'Sequence versus secret
>     — what retirement actually ends' section (verified `:75`): a
>     stored agent credential is `seq(4BE) || HMAC_seq(secret)`; the
>     wire token carries ONLY the secret and verification resolves the
>     sequence from the stored row (`:77`). SLID rows (authenticated
>     inside the keep-old window) re-store the SAME secret's HMAC under
>     the signing sequence (`:85`), so original tokens keep verifying
>     through/beyond sequence-1 retirement because verification lands
>     on sequence-2 material — **the old invariant bullet ('all old
>     tokens fail after retirement') was WRONG for that population;
>     pg test 3 was accurate.** UNMIGRATED rows that never
>     re-authenticate keep the sequence-1 stored hash and die with that
>     material at `deletes_at` — a wall-clock schedule ANNOUNCED by
>     rotate, independent of admin `retire()` — that is the real
>     old-sequence-fails/current-replacement-works invariant.
>     Reachability (`:109`): minting always uses the signing sequence
>     and the retirement guard counts live rows by STORED PREFIX
>     regardless of key state ⇒ a live unmigrated row + cleared
>     material is UNREACHABLE through the service (guard keeps refusing
>     TokensExist even past `deletes_at` until the row drains); **NO
>     guard weakening, NO early material clearing, and NO
>     implementation change was required** — prose/test-only
>     reconciliation. NEW pg gate
>     `unmigrated_old_sequence_credential_dies_at_deletes_at` verified
>     at `agent_credentials_pg.rs:643` (file now 6 tokio tests, 5+1):
>     stranded seq-1 row verified in-window at CANDIDATE level WITHOUT
>     HTTP (deliberately avoiding a slide), guard refusal before
>     schedule, harness time-travel to the schedule, uniform byte-
>     identical 401 through BOTH a fresh `load_into_shared` restart/
>     replica (`:730`) AND the `refresh_shared` live handle driven by
>     the exact `spawn_ring_listener` path (`:737-738`), current-
>     sequence credential 200 on both, row never rewritten at the
>     boundary, guard STILL refusing past schedule, soft-delete drains
>     it, and `encryption_keys.secret` NULL only after the drain
>     commit. Test-3 comments + file coverage map (`:24/:609`)
>     corrected; test names were already accurate. Report adds the new
>     test item, per-population preserved invariants, the validation
>     list naming the new gate, and a 'Proof gaps for main review'
>     section (verified `:326`). ALL prior validation requirements
>     RETAINED; **ALL tests remain UNEXECUTED.**
>     **REMAINING PROOF GAPS — OPEN HANDOFFS, NOT silently cleared:**
>     (1) the boundary uses harness TIME-TRAVEL of the `deletes_at`
>     row value (state-identical to wall-clock expiry, avoids an hour
>     sleep); (2) NO test drives a stranded agent through a LIVE
>     re-mint path post-deadline — the replacement population is a
>     signing-sequence credential and mint paths are pinned separately;
>     **consider adding live re-mint post-deadline coverage during
>     validation if feasible — do NOT claim it exists**; (3) the
>     unreachable unmigrated+cleared-material state is DELIBERATELY
>     not fabricated — nearest reachable boundary + `root_key`/guard
>     refusal pinned instead (`:341`). **MAIN COORDINATION DECISION
>     (22:07): no duplicate implementation lane is dispatched
>     absent a discovered code defect, but the three gaps remain
>     explicit validation/review handoffs; gates 64/73 CANNOT clear
>     until main reviews them AND the full matrix — including the new
>     focused gate, restart/HA, rotation suites and the never-executed
>     0060 Down mirror — executes green.**
> 74. **Diagnostics/support-bundle child agents (ACTIVE lane,
>     write-only, nano; report `diagnostics-support-bundle-child-
>     agents.md` PENDING)** — closes the filter evidence gate 71
>     surfaced and THIS ledger verified verbatim (`diagnostics.rs:
>     261-267`, `support_bundle.rs:392-398` drop non-empty
>     `parent_id`). REUSE `agentresolve` — do NOT create a third
>     resolver; retain root+child with explicit child name/id
>     selection, id winning, honest unknown/ambiguous/orphan
>     explanations. PRESERVE surface-specific defaults: diagnostics
>     one-root default + multiple-root ERROR; support_bundle
>     FIRST-ROOT default even with multiple roots — do NOT silently
>     introduce a new ambiguity error there and never let children
>     hijack defaults. Preserve server authz/PAT ceilings, 403
>     propagation with NO output on denial, support-bundle
>     environment/credential REDACTION for every child, archive/byte
>     bounds, manifest/log behavior, honest collection issues. Owns
>     `diagnostics.rs`/`support_bundle.rs` + minimal agentresolve
>     helper docs/tests/report; configssh stays compatible and
>     UNTOUCHED unless an essential correction is reported; vscode
>     display heuristic unchanged. FORBIDDEN: gate-72/
>     devcontainers/server/generated/OpenAPI/authz-core/boot/config/
>     migrations. Tests cover explicit children/defaults/multi-root
>     differences/orphans/malformed/idless/403/redaction/bounds/
>     issues — written NOT executed. **Joint final 70/71/74 review
>     required before the child-agent CLI family clears.**
>     **UPDATE 22:17 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING (`diagnostics-support-bundle-child-agents.md`, 127
>     lines); independently verified:** the ledger's two verbatim
>     parent-dropping filter sites are GONE — `parent_id` now appears
>     in `diagnostics.rs`/`support_bundle.rs` ONLY inside test
>     fixtures; `diagnostics.rs:222-223` and `support_bundle.rs:
>     471-473` delegate to the SHARED resolver (reuse honored, NO
>     third resolver). `first_root_agent` is an ADDITIVE agentresolve
>     helper (docs `:12/:15`; report `:26-27`): support bundles use
>     `select_agent` for explicit requests and `first_root_agent` for
>     no-request behavior, preserving the historical FIRST-ROOT choice
>     even with multiple roots — no new ambiguity error and children
>     cannot hijack defaults; diagnostics keeps its one-root default +
>     multi-root error. Id-first selection and honest unknown/
>     ambiguous/orphan errors preserved; skip semantics verified IN
>     CODE: rows without a non-blank id are skipped (`agentresolve.
>     rs:70`), malformed non-string/non-null `parent_id` skipped
>     rather than guessed (`:72`), missing/malformed name falls back
>     to the usable id. `diagnostics.rs` netcheck/ping/speedtest share
>     resolution; explicit child name/id works; 401/403 from resource
>     reads propagate BEFORE diagnostic output renders (report `:40/
>     :86`). `support_bundle.rs`: denied reads are now DELIBERATELY
>     FATAL to full-bundle output — first denial retained by
>     `BundleBuilder`, checked before finalization, returned WITHOUT
>     writing a ZIP or summary (report `:68-73`, an intentional
>     change from recording a forbidden section as a successful
>     best-effort bundle); NON-denial failures remain best-effort
>     exactly as before (missing build-resources falls back + records
>     an issue; unavailable debug logs still produce an issue, never
>     an empty `agent/logs.txt`); child environment/credential/
>     manifest/fallback/log data stay redacted; archive bounds and
>     collection-issue behavior preserved. Test counts BY THIS
>     LEDGER: 13 tests in diagnostics.rs, 16 in support_bundle.rs, 12
>     in agentresolve.rs covering child selection, id collisions,
>     defaults (first-root with children + multiple roots), malformed/
>     idless rows, 403 propagation (empty diagnostics output; no
>     summary + no ZIP), redaction, archive bounds, manifest/log
>     issues. **ALL written, NOT EXECUTED — no builds/tests ran.**
>     Required (report `:120-126`): `cargo test -p libredev-cli`;
>     `cargo check -p libredev-cli`; `cargo clippy -p libredev-cli
>     --all-targets`; `cargo fmt --all -- --check`; focused smokes
>     `cargo test -p libredev-cli diagnostics::tests` +
>     `support_bundle::tests`. Files changed ONLY cli/agentresolve.rs,
>     cli/diagnostics.rs, cli/support_bundle.rs + report (ledger
>     cross-check: configssh/lib.rs/server/generated/OpenAPI/
>     authorization/boot/config/migration/gate-72 files untouched);
>     no server route/migration/OpenAPI schema change — CLI behavior
>     only. **JOINT 70/71/74 (22:17): the family is now CODE-
>     COMPLETE across configssh emission, SSH/TCP/Svelte child
>     workflows, diagnostics and support bundles — but remains NOT
>     CLEARED pending the actual diff/contract review (AgentCandidate
>     shape, id-first selection, root defaults, parent annotations,
>     redaction/denial behavior) and ALL CLI + Svelte tests executing
>     green. Gate 72 stays a SEPARATE received/validation-pending gate
>     with its own joint child-read review.**
> 75. **CLI org-safe template + workspace resolution (ACTIVE lane,
>     write-only, qwen)** — no report yet; COMBINES both CLI findings
>     (both edit `cli/lib.rs`); template finding VERIFIED (`find_-
>     template_id` `:5038-5053` unfiltered first-match) against the
>     per-org uniqueness at `0001:376`; required shared resolver =
>     configured/default org first (`resolve_organization_id`
>     `:2908-2915`), `?organization=` scoped list, exactly one
>     case-insensitive match, UUID direct-ID, never cross-org, same
>     lookup after create/409; push/plan/pull/modify/delete/preset/
>     version all routed through it (pull `template.rs:93-120` today
>     accepts a UNIQUE WRONG-ORG row). Workspace finding VERIFIED
>     (`:2732-2756` UUID passthrough, no owner=me): shared bounded
>     resolver = explicit owner/name, bare-name owner=me,
>     `?owner=…&name=…&limit=2` + identity verification, UUID-shaped
>     ID-read then name-retry ONLY on 404, non-404 preserved;
>     `support_bundle.rs:278-328` scan replaced. Optional client
>     `workspace_resolution.rs` ONLY if no gate-77 conflict — else
>     precise SDK handoff, NO concurrent client `lib.rs` edits. Owns
>     cli/lib.rs/template.rs/support_bundle.rs + new modules; CLI/
>     client-only, zero route/migration/OpenAPI expected (verify diff);
>     tests: duplicates/wrong-org/default-org/409/all commands + own-
>     vs-shared workspaces/UUID-shaped names/non-404/>1,000 rows —
>     written NOT executed. Joint 75/77 review owed.
>     **UPDATE 16:27 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, NOT CLEARED; independently verified:** template
>     resolver `find_template_row`/`find_template_id`/`resolve_
>     template_id` in NEW `cli/src/resolution.rs` — explicit UUID
>     direct-ID with NO list; configured/default org via
>     `resolve_organization_id` (UUID env short-circuits at ZERO
>     requests); `GET /api/v1/templates?organization=<resolved-id>`
>     ONLY (verified `:272/:482`); client RE-VERIFIES exactly one
>     case-insensitive name whose `organization_id` matches (legacy
>     rows missing org id retained); zero/multiple/malformed bodies
>     are ERRORS, never misses/guesses; no pagination; push create/
>     409 reconciliation uses the same scoped lookup (verified
>     `organization_id` filters `lib.rs:1239/:1271`); pull
>     `select_version`, plan/versions/preset all route through this
>     ONE resolver — no second name path. Workspace
>     `resolve_workspace_id`: explicit owner/name (both nonempty) or
>     bare name ⇒ `owner=me`; malformed refs fail LOCALLY before
>     wire; UUID-shaped = ONE `GET /workspaces/{id}`, retry as name
>     ONLY on 404 when `^[a-z][a-z0-9-]{0,63}$` passes (digit-leading/
>     uppercase UUID-shaped ids return 404 VERBATIM — regex verified
>     `:15/:60` mirroring `workspaces::validate_workspace_name`);
>     every non-404 propagates unchanged; name lookup is ONE
>     `?owner=…&name=…&limit=2`, NEVER a cursor scan (`:18/:143`);
>     client re-verifies case-insensitive name + explicit-owner row
>     metadata (missing owner metadata REFUSED for explicit owners);
>     zero/two/contract-violating bodies ⇒ honest errors.
>     `support_bundle` old 40-page×25 first-match scan DELETED
>     (constant gone; comment at `:288`); bounded variant preserves
>     response-size ceiling + per-request timeout via `get_bytes` +
>     `tokio::time::timeout` (verified `:152-154`); named target now
>     costs ONE filtered request and works beyond the old 1,000 rows
>     (report `:64/:112`). Implementation verified: 13 unit tests in
>     `resolution.rs`; `lib.rs:18` `mod resolution` + `:2702` thin
>     re-exports; old unscoped `find_template_id`/local
>     `resolve_template_id`/page-scan `resolve_workspace_id` deleted;
>     `list_rows`/`resolve_organization_id`/`is_uuid` pub(crate); ws
>     schedule validates durations LOCALLY before resolver traffic;
>     `template.rs` select_version/plan scoped; ssh/portforward fakes
>     answer the bounded query; `client/src/workspace_resolution.rs`
>     public `resolve_workspace`/`resolve_workspace_id`/
>     `split_workspace_reference`/`is_workspace_name` (verified
>     `:52/:64/:84/:129`) using ONLY existing public primitives,
>     registered at client `lib.rs:63`; **`endpoints.rs` untouched —
>     ledger git-status: zero diff.** Tests WRITTEN, NOT EXECUTED:
>     NEW `cli/tests/resolution.rs` (wiremock case variants/
>     duplicates/malformed scoped listing/malformed refs NO WIRE/
>     owner-scope ambiguity + wrong-row rejection); `cli/tests/cli.
>     rs` scoped organization query + unscoped decoy `expect(0)`,
>     pagination-cycle replaced by single-request/no-cursor, foreign-
>     org template never targeted, foreign rows rejected, bare
>     `owner=me`, UUID-shaped-name 404 fallback, non-404 verbatim;
>     administration/job_control/sharing_state/workspace_contract/
>     workspace_lifecycle id-verification read bumps + mount_id_read
>     helpers + no-wait exact resolver read+enqueue POST; NEW
>     `client/tests/workspace_resolution_contracts.rs` (8 tests
>     counted; proven `workspace_view` shape with `dormant_at`, no
>     invented fields) covering limit=2/identity/ambiguity/UUID id-
>     read/both 404 paths/non-404 verbatim. **Static review only:
>     brace/paren/bracket balance clean across 15 touched files per
>     the lane's char-aware tokenizer — this is NOT compilation or
>     test execution; earlier flags were checker artifacts.** 17
>     lane files changed (13 modified + 4 NEW), ALL UNCOMMITTED.
>     User-visible: foreign-only template name ⇒ 'no template in
>     searched org'; ambiguous names hard-error pointing to IDs;
>     bare name not owned ⇒ 'no workspace for owner me'; every
>     workspace ID reference costs ONE existence read (verbose logs/
>     mock counts); bundle works past 1,000 rows. SDK notes: Go
>     `ResolveWorkspace` contract reproduced 1:1, `OWNER_SELF`
>     exported, full `types::Workspace` vs `types::Id`, module-owned
>     `WorkspaceResolutionError` with `#[from] crate::Error`; no
>     endpoints/SDK behavior changes. Required: `cargo fmt --check`
>     cli+client; `cargo clippy --all-targets` both (review
>     too_many_lines-style lints); `cargo test -p libredev-cli` + `-p
>     libredev-client` (bumped expect counts encode request order);
>     dev-server smoke for cross-org duplicate template names,
>     bare-name stop on a shared workspace, support bundle `-w
>     owner/name`. Expected CLI/client-only: ZERO server route/
>     migration/OpenAPI schema change; additive public client module,
>     no endpoint changes. **Gate 75 has RELEASED the shared CLI/
>     client files. Joint 75/76/77 remains OPEN: final org-aware
>     contract, gate-77 owner-picker migration, cache/mutation
>     identity, resolver request-order changes, ALL tests. Family
>     NOT cleared. This ledger integration is uncommitted — DO NOT
>     commit or push under the current probe.**
> 76. **Svelte template org identity (ACTIVE lane, write-only, qwen)**
>     — no report yet; finding VERIFIED (`templates.ts:61-77`
>     unscoped first-match + org-less query key; server list spans
>     member orgs `handlers.rs:526-544`). Org identity into query +
>     `templateKeys.byName` + ALL dependent keys (cache isolation);
>     `listTemplates(organization)` exactly-one case-insensitive;
>     accessible missing/ambiguous/loading/error/empty; never cross-
>     org; org preserved through template-list/workspace/version/
>     settings/docs/insights/variables/prebuild/permission/creation
>     links + org switching; ID routes unchanged; mutations keep
>     intended IDs. Frontend-only; proven server/generated needs leave
>     handoffs. Tests: two-org duplicates/navigation/org switching/
>     cache isolation/accessible ambiguity/ID compat/mutation target —
>     written NOT executed. Must consume gate 77's FINAL org-aware
>     contract, no first-match fallback.
>     **UPDATE 16:18: gate 77 FILED with the FINAL org-aware
>     contract (`?organization=` on the existing route + SDK
>     `available_workspace_owners_in_organization`); gate 76's owner
>     picker should migrate to the qualified SDK method once its flow
>     knows the organization — unqualified calls honestly 400 on
>     ambiguity. Joint 75/76/77 review + validation still owed.**
>     **UPDATE 16:21 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, NOT CLEARED; independently verified:** strict identity
>     lookup converted ALL remaining consumers — settings variables,
>     prebuilds (banner plus suppressed loading/empty flags for the
>     id-gated pool queries), permissions, insights, settings
>     layout/section links (ledger file-set check confirms each page
>     imports `template-identity`); entry links pin identity:
>     templates list adds an Organization column and row links carry
>     `?organization=<org>&template=<id>`, workspace detail/workspaces
>     list/both post-create landings (`templates/new`,
>     `templates/new/builder`) carry the exact row org+id (verified
>     `withTemplateIdentity` import `:24` + intent comment `:158-
>     160`), and version/back/rename/creation links use
>     `identity.withIdentity` (files verified: versions list/detail/
>     edit, settings pages, new-workspace). **A corrupted block in
>     `templates/[name]/new-workspace/+page.svelte` from a failed
>     edit (duplicated attribute fragments) was REPAIRED — ledger
>     structure check: `{#if}` 6 / `{/if}` 6 balanced, zero duplicate
>     attribute fragments remain; eslint-disable placements at rule
>     reports. Recorded as a REVIEW FIX requiring ACTUAL Svelte
>     validation — not executed validation.** Tests WRITTEN, NOT
>     EXECUTED: NEW `site/src/lib/template-identity.test.ts` (strict
>     resolution + link builders); extended `api/queries/templates.
>     test.ts` (two orgs sharing a name, correct row per org, NO
>     cross-org fallback, 404/409-`AMBIGUOUS_TEMPLATE_NAME`/409-
>     mismatch/400 envelopes — verified `:206/:218` —, enabled
>     gating, cache-key isolation incl. same-name-different-orgs
>     `:238` and recreate-under-same-name `:214`, mutation keys by
>     id); `templates/[name]/route.test.ts` + `templates/route.test.
>     ts` source contracts proving no bare `templateByNameQueryOptions
>     (` and no identity-free link remain on the lane (both files
>     exist; zero self-calls) with org+id pinned on entry links.
>     Checkpoint 8f01e5a absorbed earlier edits; REMAINING lane work
>     is UNCOMMITTED; unrelated CLI/client changes untouched. **No
>     server/generated-code handoff needed** — existing `?organization=`
>     server scoping + id-targeted mutations cover the flow.
>     Required: `pnpm -C site check`/`test`/`lint`/`format --check`,
>     E2E TypeScript checks, runtime org-collision deep-link/switcher
>     scenarios (exact details in report). **Joint 75/76/77 remains
>     OPEN: final org-aware contract, gate 77 owner-picker migration
>     to `available_workspace_owners_in_organization`, gate 75 CLI/
>     client resolution, cache/mutation identity, ALL tests. Gate 76
>     code complete but the FAMILY IS NOT CLEARED. This ledger
>     integration is uncommitted — DO NOT commit or push under the
>     current probe.**
> 77. **available-owners org resolution (ACTIVE lane, write-only,
>     qwen)** — no report yet; finding VERIFIED (`store.rs:425-452`
>     name branch org-less/no-ambiguity-check; `mod.rs:1650+` trusts
>     row org; `endpoints.rs:1720-1733` id-or-name). Keep UUID fast
>     path/authz/hiding; org ID/name query OR org-qualified route on
>     `(organization_id, lower(name))`, ≤2 candidates + honest
>     ambiguity, never cross-org; membership authorized BEFORE owner
>     list; deployment-owner/outsider + no-existence-leak preserved;
>     unscoped only when ONE authorized visible candidate, ambiguous
>     refused, else org required; client gets org-aware method +
>     compatibility refusal. Delegated-create owner scope untouched
>     (`delegated-workspace-create-lane.md:21-25`). Owns store.rs/
>     mod.rs/direct helpers + endpoints.rs; client lib.rs/
>     workspace_resolution.rs (75), CLI, Svelte (76) FORBIDDEN.
>     Surface delta UNDECIDED — query content vs possible +1/+1 org-
>     qualified route ONLY if mounted; handler + drift probe final;
>     no migration/generated expected. Tests: members both orgs/
>     deployment owners/outsiders/case-insensitive/cross-org
>     duplicates/unique-vs-ambiguous unscoped/org-qualified/UUID/no-
>     leak/SDK wiring — written NOT executed; joint 75/77 review owed.
>     **UPDATE 16:18 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, READY FOR JOINT SURFACE REVIEW, NOT CLEARED;
>     independently verified:** design = optional `organization`
>     query param on the EXISTING mounted `GET /api/v1/templates/
>     {template_id}/available-owners` — NO new path/DTO/status/
>     migration, response `AvailableWorkspaceOwners` byte-identical;
>     expected surface = operation-content docs for ONE optional
>     query param (NOT +1/+1, NOT a new schema) — final handler +
>     drift probe has the final word; `xtask/src/surface.rs` row and
>     doc assertion remain OWED post-clearance (NOT edited this
>     pass). Store verified: `fetch_template_by_ref` REMOVED (only
>     caller was this handler; ledger grep: zero server-src refs);
>     UUID fast path reuses untouched `fetch_template`; NEW
>     `fetch_template_by_org_and_name` (`:431`) on
>     `(organization_id, lower(name))` + deleted-at filter + LIMIT 2
>     (`:443`) with defensive same-org-duplicate 409; NEW
>     `fetch_visible_templates_by_name` (`:465`, LIMIT 2 `:482`)
>     pre-filters to caller DISCLOSURE visibility via EXISTS
>     membership mirroring `is_org_member` with deterministic
>     `ORDER BY created_at,id` — hidden third rows can create neither
>     false ambiguity nor a wrong 404. Handler matrix (query struct +
>     tolerance verified in `workspaces/mod.rs`): UUID no-org
>     unchanged; UUID+matching org allowed; UUID+mismatching org 404
>     with NO cross-org fallback even for site owners; org-qualified
>     name authorizes membership in the NAMED org BEFORE any template
>     fact, resolves within that org; unscoped name: zero visible =>
>     plain 404, exactly one => serve, two => 400 VALIDATION_FAILED
>     naming `organization`, NEVER a guess; post-resolution membership
>     404, authz 403, deployment-owner vs member listing + 256 limit
>     preserved; foreign-only-name 404 BYTE-IDENTICAL to
>     never-existed; ambiguity reachable only after membership in
>     multiple candidate orgs. SDK verified: `AvailableOwnersQuery`
>     (`endpoints.rs:136`) + `available_workspace_owners_in_
>     organization` (`:1742`, disambiguation doc `:1763`); retained
>     `available_workspace_owners(template)` omits the key and
>     refuses ambiguous unscoped names with the 400 envelope.
>     **Ledger checkpoint cross-check (read-only `git show`): 8f01e5a
>     DOES touch `client/src/lib.rs`, but the hunks are other lanes'
>     module registrations (`agent_events`/`autostart`/`deployment` +
>     clippy attrs) — NO available-owners content; `workspace_
>     resolution.rs` absent from the checkpoint ⇒ gate 77's
>     client-lib/CLI/Svelte non-edit claim HOLDS.** Tests WRITTEN,
>     NOT EXECUTED: NEW `tests/available_owners_org_resolution_pg.rs`
>     — **6 PG suites COUNTED** (both-org members, deployment owner,
>     outsiders, case-insensitive names/orgs, duplicate names with
>     distinct owner populations, unique-unscoped success, ambiguous-
>     unscoped refusal for member + site owner, org-qualified success,
>     unchanged UUID fast path, cross-org UUID mismatch 404 byte-
>     identical hiding, foreign-only-name 404==never-existed,
>     ungranted member 403); `libredev-client/tests/client.rs` covers
>     qualified query SENT (verified `:830` query_param assertion),
>     compatibility query OMITTED, 400 VALIDATION_FAILED
>     field=organization decoding. Required: `cargo test -p
>     libredev-server --test available_owners_org_resolution_pg` AND
>     `--test delegated_workspace_create_pg` on real PostgreSQL;
>     `cargo test -p libredev-client --test client`; cargo check/
>     clippy/fmt server+client (rustfmt normalization expected on
>     long lines); surface sync for the optional query AFTER
>     clearance. **Handoffs (dated): (1) `delegated-workspace-create-
>     lane.md` §1 stale `fetch_template_by_ref` TABLE CELL refreshed
>     BY THIS LEDGER with dated note; the intentionally different
>     delegated-create owner-list scope (`:21-25` region) PRESERVED
>     untouched. (2) Gate 76 owner picker should migrate to
>     `available_workspace_owners_in_organization` once its flow
>     knows the organization; unqualified picker calls now honestly
>     400 on ambiguity. (3) Joint 75/76/77 review must cover client-
>     file ownership, the FINAL org-aware contract, no-first-match-
>     fallback, and ALL validation.** Gate 77 code/report is included
>     in PUSHED checkpoint 8f01e5a; THIS ledger integration is NEW
>     UNCOMMITTED coordination work — **DO NOT commit or push under
>     the current probe.**
> 78. **Group-membership org validation (ACTIVE lane, write-only,
>     qwen)** — no report yet; findings VERIFIED (`require_live_users`
>     global-only `users/store.rs:1025+`; replacement `:1043-1069`
>     org-less; og_03 `:587+` PINS cross-org 200). Same-tx group lock
>     + ENTIRE resulting set validated against `organization_members`
>     for the group's org (live/status rules), distinct-requested vs
>     eligible compared, existing-shaped `users` rejection BEFORE
>     delete/insert/audit/outbox; final-set semantics permit legacy
>     outsider removal by omission; duplicates/concurrency race-free;
>     RBAC/PAT/hiding/audit/mixed-atomicity preserved; og_03 updated
>     + explicit outsider refusal; GET/replacement projections must
>     not expose legacy cross-org full profiles (filter/redact or
>     precise legacy-read handoff). ACL engine org check is
>     INDEPENDENT — no bypass claim, core untouched. Owns
>     groups_handlers.rs/users store+direct queries/orgs_groups.rs/
>     NEW group_membership_organization_pg.rs/report; no route/schema/
>     migration expected; validation-error + read-projection diffs
>     need review. Tests: two orgs/outsider/mixed atomicity/audit
>     unchanged/legacy removal/duplicates/deleted/concurrency/direct
>     HTTP+SDK/valid success/no-profile-disclosure — written, NEVER
>     compiled or executed.
>     **UPDATE 16:24 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, NOT CLEARED; independently verified:** NEW
>     `lock_group_organization` (`users/store.rs:1048`) SELECTs the
>     group row `FOR UPDATE` (`:1053`) — serializing concurrent
>     replacements PER GROUP and re-deriving `organization_id` from
>     the AUTHORITATIVE locked row; deleted/unknown group stays the
>     preserved 404. NEW `require_organization_member_ids` (`:1080`)
>     compares DISTINCT requested IDs against eligible live users
>     (`deleted_at IS NULL`) JOINed to `organization_members` for the
>     group's org, raising the existing-shaped `users` validation
>     error BEFORE any write; eligible `organization_members`/`users`
>     rows lock `FOR SHARE OF om, u` (`:1093`) so concurrent org
>     revocation/user deletion QUEUES instead of racing. FINAL-set
>     (not additions) validation ⇒ legacy outsiders drop out when
>     OMITTED. Member reads: `group_member_ids` → `group_member_ids_
>     in_organization` (`:1019`) joining `organization_members` —
>     legacy cross-org rows never project full profiles.
>     `require_live_users` (`:1119`) behavior UNCHANGED for the pre-
>     transaction unknown/deleted/duplicate-id contract;
>     `replace_group_members` (`:1142`) SQL unchanged with the
>     caller-validated precondition documented. `groups_handlers.rs::
>     replace_members` verified: after `begin` —
>     `lock_group_organization` → `require_organization_member_ids` →
>     `replace_group_members` → audit/outbox, ALL in one transaction;
>     refusals return before effect and roll back cleanly; RBAC/PAT
>     gates, existence hiding, success response and audit semantics
>     unchanged; `get_members` and the replacement response use the
>     org-filtered read. **NO wire-shape change — only a new `users`-
>     field detail string for the new refusal class, documented for
>     surface review.** `authorization/engine.rs` untouched (ledger:
>     zero diff in `git status`) — the independent org-membership
>     gate stands; NO ACL bypass claimed. `tests/orgs_groups.rs`
>     OG-03 VERIFIED UPDATED: seeds **Bob/Carol** into org 2020 via
>     `seed_membership` policy-consistently instead of pinning
>     cross-org insertion; the security case was REPLACED not
>     deleted — outsider refusal, cross-org refusal, duplicate-id
>     refusal, mixed-set refusal with unchanged membership, legacy
>     outsider hidden from reads, refused when named and removable by
>     omission. NEW `tests/group_membership_organization_pg.rs`:
>     **SIX real-PostgreSQL direct-HTTP tests COUNTED** (bypassing
>     the Svelte client check): GM-01 `gm_01_outsider_refusal_is_
>     atomic_and_valid_sets_succeed` (`:347`) — refusal atomicity with
>     unchanged `group_members`/`audit_logs`/`audit_export_outbox` +
>     valid replacement success; GM-02 (`:434`) duplicates/unknown/
>     soft-deleted refused while suspended-but-live stays eligible;
>     GM-03 (`:489`) legacy cross-org rows hidden, never re-admitted,
>     removable; GM-04 (`:549`) concurrent replacements serialized —
>     valid-vs-outsider and valid-vs-valid resolve to exactly ONE
>     whole set; GM-05 (`:600`) store-level proof that a concurrent
>     membership DELETE blocks on the FOR SHARE lock until rollback
>     and the next check refuses; GM-06 (`:664`) empty set legal +
>     deleted/unknown groups indistinguishable 404. Report records
>     the boundary design, transaction/lock protocol, exact wire
>     impact, and the legacy-read compatibility handoff: FILTER-NOT-
>     REDACT decision, removal workflow, and what a future 'pending
>     removal' affordance would require through OpenAPI review. No
>     route/schema/migration change expected — the new error detail
>     and org-filtered legacy-read behavior REQUIRE actual diff
>     review. **ALL tests WRITTEN, NOT EXECUTED; no compilation/tests/
>     clippy/fmt run.** Required before merge: focused real-PG
>     `cargo test -p libredev-server --test group_membership_
>     organization_pg` + `--test orgs_groups`, plus group/org suites
>     riding `users::routes()`, and workspace `cargo check`/`clippy`/
>     `fmt --check`. Gate-75/76/77 files, authorization core,
>     migrations, boot, config and OpenAPI surface untouched. **Joint
>     78/79 review owed: canonical group resolution (79) vs org-
>     filtered legacy reads (78) + accessible states.** This ledger
>     integration is uncommitted — DO NOT commit or push under the
>     current probe.**
> 79. **Svelte group canonical resolution (ACTIVE lane, write-only,
>     nano)** — no report yet; BOTH first-match sites VERIFIED
>     (`groups/[name]/+page.svelte:21`, `.../settings/+page.svelte:
>     46` — `name === || display_name ===`); canonical unique per org
>     (`0001:127`), display_name unconstrained, list `ORDER BY
>     g.name` (`store.rs:973-987`) ⇒ display-equals-canonical selects
>     the wrong row for identity/quota/membership/delete, plus
>     case-sensitivity mismatch. Canonical-only case-insensitive
>     resolution in the ACTIVE org, exactly one match; display names
>     search-only; verified canonical ID for ALL mutations; accessible
>     missing/ambiguous states with NO mutation request; org identity
>     in links/deep links/switching; direct-ID routes preserved;
>     org-aware cache keys if shared. Frontend-only; owns two group
>     pages + direct group-specific modules/tests/report; gate 76
>     template files, gate 75 CLI/client, gate 78 server, generated/
>     OpenAPI/authz-core/boot/config/migrations FORBIDDEN. Tests:
>     duplicate display names/display-equals-canonical/case variants/
>     two orgs/org switching/deep links/accessible ambiguity/ID
>     compat/no-mutation-on-ambiguity — written, NEVER compiled or
>     executed. Joint 78/79 review if the group read-shape overlaps
>     (78 projections vs 79 list consumption).
>     **UPDATE 16:26 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, NOT CLEARED; independently verified:** strict org-
>     scoped case-insensitive CANONICAL-name resolution with explicit
>     found/not-found/ambiguous outcomes (`group-admin.ts:17/:37/:40`
>     — case-insensitive duplicate in one org fails closed as
>     ambiguous per `:23-24`); display_name REMOVED from route
>     identity, retained only as search/display alias (both original
>     first-match sites verified gone); identity/quota/membership/
>     delete mutations guarded by VERIFIED group IDs including stale
>     async membership rejection + delete-confirmation protection
>     across navigation/org switches (report `:46/:73`); accessible
>     loading/error/missing/ambiguous states, and missing/ambiguous
>     resolution emits NO mutation request. `?organization=` (shared
>     `GROUP_ORGANIZATION_PARAM`) preserved across detail/settings
>     links, org switching, renames, deletion, creation and post-
>     create navigation; slug deep links canonicalized while org
>     identity loads (settings `:45-47`); direct ID-based server
>     routes unchanged. Files verified present: `group-admin.ts` +
>     test, `api/directories.test.ts`, `groups/+page.svelte`,
>     `groups/new/+page.svelte`, `groups/[name]/+page.svelte`,
>     `groups/[name]/settings/+page.svelte`, `[name]/route.test.ts`,
>     `[name]/settings/route.test.ts`, `groups/route.test.ts` +
>     report. NO server/generated/template/CLI/client/migration/
>     OpenAPI/authorization-core edits. Tests WRITTEN, NOT EXECUTED;
>     required (report exact wording): `pnpm -C site check`, `pnpm -C
>     site test`, `pnpm -C site lint`, `pnpm -C site format` (or
>     `pnpm -C site format --check` non-writing), plus the focused
>     group navigation/mutation contract tests incl.
>     `src/lib/group-admin.test.ts`, `src/lib/api/directories.test.
>     ts` and the three group route test files — exercising alias
>     collisions, case variants, two orgs sharing a canonical name,
>     org switching, deep-link preservation, and confirming
>     missing/ambiguous resolution emits NO identity/quota/membership/
>     delete request. **Joint 78/79 review REMAINS OPEN: org-filtered
>     legacy reads (78) + accessible states + canonical-ID mutation
>     safety (79). Not cleared.**
> 80. **OIDC issuer migration recovery (ACTIVE lane, write-only,
>     qwen; report `oidc-issuer-migration-recovery.md` PENDING)** —
>     offline-validated OIDC discovery reusing existing SSRF/validated-
>     dial boundaries/timeouts/caps/redaction; issuer-grouped stale/
>     current identity analysis; DRY-RUN DEFAULT + explicit
>     confirmation; transactional recovery + audit + appropriate
>     session handling; email auto-linking stays REFUSED — affected
>     users route through the existing verified conversion, no silent
>     identity merge/takeover, no copying Coder linked_id reset. Owns
>     server oidc store/direct modules, NEW analysis/recovery modules,
>     UNREGISTERED `cli/src/oidc_migration.rs`, tests/report;
>     `cli/lib.rs`+`cli/cli.rs` registration = HANDOFF (gate 75 owns
>     shared files — known handoff, NOT a new gap). No public route/
>     migration expected; mock-discovery + PG tests written, NOT
>     compiled.
>     **UPDATE 16:40 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     REGISTRATION ASSIGNED TO ACTIVE GATE 85** (`oidc-issuer-
>     migration-recovery.md`, 265 lines); independently verified:**
>     offline issuer URL policy — HTTPS-only (http ⇒ `InsecureIssuer`
>     `:202`), credential/query/fragment refusal, `redact_url`
>     (`:172`) on EVERY error path (`:202/:217`); `DiscoveryFetcher`
>     seam (`:20` — "no test ever dials a live provider") with
>     production fetcher reusing `net::validated_dial` resolve-once-
>     pin SSRF guard (module doc `:18`), redirects off, 10s timeout,
>     256 KiB cap; dial-guard tests use IP literals only. Subject
>     continuity accepts ONLY identical `jwks_uri` or identical
>     explicit `sector_identifier_uri` (verified `:405/:408/:479`);
>     everything else `ContinuityUnverified` (`:122`) refusing writes
>     and naming `POST /users/{user}/oidc/convert`. Pure analysis
>     groups links per normalized issuer STALE/CURRENT/UNKNOWN with
>     per-account honesty notes; planning refuses without exact
>     `--confirm-issuer` (verified `:123` — dry-run default), refuses
>     off-configuration targets, ROUTES (never writes) subject-less/
>     multi-subject/colliding accounts. Transactional apply
>     `PgIssuerMigrationStore` (`:857`): advisory lock (`:796`) →
>     in-transaction site-owner recheck → per-row exact drift guards
>     → conservative target-collision probe across issuer spelling
>     variants → issuer re-key + provider-token column clear →
>     per-user+batch audit via `record_tx` (doc `:31`); any failure
>     aborts with ZERO partial writes. **Sessions NEVER touched:
>     `sessions_revoked: 0` verified as TESTED FACT in the PG file
>     (`:209` + audit-summary `:257`)** — no email matching, no Coder
>     linked_id-style reset. **Honest count correction: report
>     (`:60`) claims 25 unit tests; ledger counts 23 test attributes
>     in `issuer_migration.rs` (13 `#[test]` + 10 `#[tokio::test]`) —
>     discrepancy recorded, final execution has the word; CLI's 7
>     unit tests and the FIVE PG acceptance tests both COUNT
>     MATCH.** `InMemoryIssuerMigrationStore` (`:778`) mirrors every
>     refusal; async audit-failure rollback uses stage→audit→commit
>     — verified comment `:1271` "the lock never crosses an await".
>     CLI file `cli/src/oidc_migration.rs` intentionally UNREGISTERED
>     (ledger: zero refs in `cli/lib.rs`/`cli/cli.rs`):
>     `parse_invocation` (`:82`), seam-injectable `run` (`:159`) with
>     dry-run preview discarding the synthetic plan and honestly
>     surfacing 'a confirmed run would refuse', `execute` (`:275`)
>     binding real pool store/audit/discovery + `resolve_operator`
>     (`:231`); domain lane did NOT edit cli.rs/lib.rs. NEW `tests/
>     oidc_issuer_migration_pg.rs`: **FIVE `#[tokio::test]` COUNTED**
>     — rows move+tokens clear+audit commits+session survives; non-
>     owner refusal; post-plan collision aborts the WHOLE
>     transaction; drift rollback; snapshot honesty. `oidc/mod.rs`
>     gains ONE line `pub mod issuer_migration;` (verified `:34`).
>     **Handoff owner corrected to ACTIVE GATE 85** (not gate 75):
>     `pub mod oidc_migration;` in cli/lib.rs + `ServerCommand::
>     OidcMigration` raw-tail variant in cli/cli.rs + dispatch using
>     server_config_loader + boot::connect_pool + config.oidc.issuer
>     + parse_invocation + execute + report printing/existing
>     exit-code mapping; `config.oidc == None` permits UNKNOWN
>     analysis but EVERY recovery refuses. Direct-database
>     break-glass action, NO HTTP route; in-transaction owner
>     recheck is the durable authority. **Honest deviations
>     recorded: CLI audit recorder uses `without_exporters()`
>     (durable rows only; report `:246`) — deployment webhook export
>     is a possible follow-up, not a safety gap; collision probe
>     `lower(rtrim(issuer))` (report `:249`) can over-match URL path
>     case and FAILS SAFE to manual review; dry-run synthetic
>     confirmation discarded — only the operator literal reaches
>     apply.** Required validation (report `:237-241`, NONE
>     executed): `cargo fmt --all -- --check`; `cargo clippy -p
>     libredev-server -p libredev-cli --all-targets -- -D warnings`;
>     `cargo test -p libredev-server oidc::issuer_migration`; `cargo
>     test -p libredev-cli oidc_migration`; `cargo test -p
>     libredev-server --test oidc_issuer_migration_pg`. No
>     compilation/formatting/testing performed. Joint review owed:
>     existing OIDC conversion/no-email-auto-link, gate-83
>     administrator claims (DISTINCT workflow), and gate-85 actual
>     registration/exit-code mapping. No public route/migration —
>     joins the zero-surface-delta operator lane group.**
>     **UPDATE 16:45 — status RE-AFFIRMED at ledger check:
>     DOMAIN COMPLETE / REPORT RECEIVED / VALIDATION PENDING stands.
>     The honest test-count discrepancy is PINNED FOR RECONCILIATION
>     AT FINAL EXECUTION, NOT silently resolved: report claims 25
>     unit tests vs ledger count of 23 test attributes (13 `#[test]`
>     + 10 `#[tokio::test]`); CLI 7 and PG 5 count-match. The
>     SSRF/redaction, continuity accept-only, transactional apply,
>     `sessions_revoked: 0` tested fact, `without_exporters()` and
>     fail-safe collision notes all remain intact.**
> 81. **Migration preflight operator workflow (ACTIVE lane, write-
>     only, nano; report `migration-preflight-operator-workflow.md`
>     PENDING)** — expose EXISTING libredev-db status/dry-run
>     primitives via UNREGISTERED `cli/src/migration_preflight.rs`;
>     pending schema/table-impact output WITHOUT applying migrations
>     or holding the migration lock; advisory-lock contention probe
>     holding NO lock afterward; connected-replica version comparison;
>     typed nonzero outcomes for drift/dirty/lock/version-mismatch;
>     checksum/alias protection; NO migration SQL edits. Owns additive
>     read-only DB helpers/CLI module/tests/report; CLI registration =
>     handoff. Tests written, NOT compiled.
>     **UPDATE 16:33 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — CLI
>     REGISTRATION REMAINS AN EXPLICIT HANDOFF** (`migration-
>     preflight-operator-workflow.md`, 167 lines); independently
>     verified:** `libredev-db/src/migrate.rs` adds read-only
>     preflight plan/status/dry-run helpers (`preflight_statuses`
>     `:806`); advisory-lock OBSERVATION THROUGH `pg_locks` WITHOUT
>     ACQUIRING — code comment `:930-931` explicitly forbids
>     `pg_advisory_lock`/`pg_try_advisory_lock` use, granted-holders
>     helper documented `:285`, runner lock semantics `:5-18`
>     untouched; table size/row-estimate reads via
>     `pg_class.reltuples` (`:319`, `:676` "Read-only… without taking
>     the advisory lock"); connected-replica version reads; strict
>     checksum + legacy-alias resolution PRESERVED; typed dirty-state
>     errors. NEW `cli/src/migration_preflight.rs` is an
>     INTENTIONALLY UNREGISTERED command implementation (ledger
>     cross-check: ZERO `migration_preflight` references in
>     `cli/lib.rs`/`cli/cli.rs`) with an injectable `PreflightBackend`
>     seam (`:158`, test docs `:5`), readable pending/table-impact
>     output, typed refusals (lock-held carries backend pids `:103`)
>     and typed `PreflightOutcome` where `Refused` ALWAYS exits
>     nonzero (`:114-127`); 8 fake-backend tests counted covering
>     rendering/drift/dirty/lock-contention/version-mismatch/SQL
>     table-extraction. NEW `libredev-db/tests/migration_preflight.
>     rs`: 7 later-runnable PG tests counted (zero writes, lock
>     release/no-lock-held proof, aliases, checksum drift, dirty
>     markers, replica versions, table statistics). Report documents
>     the exact later `cli/lib.rs`/`cli/cli.rs` registration + boot
>     handoff. NO CLI registration, client, generated, migration SQL,
>     OpenAPI, boot or other active-lane files edited (ledger: only
>     gate 75's prior `lib.rs` diff + gate 81's new unregistered
>     module). Surface = operator CLI behavior only; NO public route/
>     schema/migration-SQL change; preflight must NEVER apply
>     migrations or retain locks; typed outcomes distinguish readable
>     success from drift/dirty/lock/version refusal. **ALL tests
>     WRITTEN, NOT EXECUTED; no compilation/tests run.** Required
>     later (report `:158-162`): `cargo test -p libredev-db --test
>     migration_preflight`; `cargo test -p libredev-cli --lib
>     migration_preflight`; `cargo check -p libredev-db -p
>     libredev-cli`; `cargo clippy -p libredev-db -p libredev-cli
>     --all-targets`; `cargo fmt --all -- --check`. **Joint review
>     owed** with earlier migration normalization/checksum-alias work
>     + gate-85 registration. The unregistered state is INTENTIONAL —
>     not a new gap.**
> 82. **Explicit VAPID key rotation (ACTIVE lane, write-only, qwen;
>     report `explicit-vapid-key-rotation.md` PENDING)** — confirmed
>     fresh pair; delete invalid subscriptions + store new ENCRYPTED
>     identity + audit in ONE transaction with rollback; clear local
>     caches + propagate invalidation across replicas via existing HA/
>     cache sync; config-supplied keys => honest restart/configuration
>     requirement, NEVER silent override; no private material in logs/
>     errors/audit/Debug/support bundles. Owns webpush service/store/
>     crypto/direct HA modules, UNREGISTERED `cli/src/vapid_rotation.
>     rs`, tests/report; CLI registration + any ESSENTIAL boot/HA
>     wiring = explicit handoffs. No public route/migration expected;
>     tests written, NOT compiled.
>     **UPDATE 16:34 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — ONLY CLI
>     REGISTRATION HANDED OFF** (`explicit-vapid-key-rotation.md`,
>     249 lines); independently verified:** `WebpushService::
>     rotate_vapid_identity(actor, recorder)` (`webpush/service.rs:
>     :808`) refuses config-supplied keys with payload-free
>     `WebpushError::Configured` (`:803/:814`) naming
>     `webpush.vapid_public_key`/`vapid_private_key` + restart; ONE
>     transaction under the existing VAPID advisory lock: DELETE all
>     `push_subscriptions` → upsert new identity with the private key
>     ONLY as the `v1:` envelope-encrypted value →
>     `bump_coordination_state('vapid_keys','libredev_vapid_keys')`
>     with commit-bound `pg_notify` → audit via `AuditRecorder::
>     record_tx` (verified `:854`); ANY failure rolls back all;
>     `VapidRotationOutcome` (`:394/:846`) and the audit event carry
>     ONLY public keys/counters — no private-material slot exists;
>     durable-audit variant `:878`. Cache now `CachedVapidIdentity
>     { keys, generation }` (`:379`) with `keys()` dropping entries
>     older than the shared epoch; config material tagged
>     `CONFIGURED_VAPID_GENERATION = u64::MAX` (verified `:57`) so
>     rotation cannot evict it; first-time generation reads
>     identity+epoch as ONE locked snapshot and bumps epoch. NEW
>     `ha/vapid_keys.rs` REGISTERED in `ha/mod.rs` (module docs
>     `:24-25`): monotonic global epoch slot + `spawn_vapid_key_sync`
>     LISTEN supervisor with adopt-on-notify/reconnect + 5s refresh
>     backstop; **`boot.rs` REQUIRED EDIT verified at the single
>     spawn spot beside the role-cache listener (docs `:989-991`),
>     disclosed as the lane's only out-of-scope edit.** NEW
>     intentionally UNREGISTERED `cli/src/vapid_rotation.rs` (ledger:
>     zero refs in `cli/lib.rs`/`cli/cli.rs`): `--confirm rotate` or
>     interactive typed prompt, NON-TTY WITHOUT FLAG FAILS, wrong
>     phrase errors (`CONFIRM_PHRASE:45`), honest config refusal
>     BEFORE connecting, public-only output. **Registration handoff
>     correction recorded: the report's snippet was addressed to gate
>     75, but gate 75 is COMPLETE — the handoff owner is now QUEUED
>     GATE 85.** Tests WRITTEN, NOT EXECUTED: NEW
>     `tests/webpush_vapid_rotation.rs` — **7 test fns COUNTED** —
>     PG-gated atomic commit, rollback on audit failure, config
>     refusal leaves DB untouched, cross-replica invalidation,
>     listener adoption + stale-epoch immunity, 410 stale-row cleanup
>     and `k=<new key>` assertions; plus unit tests in
>     `service_tests.rs`, `ha/vapid_keys.rs` and the CLI module.
>     Files match the dispatch; UNTOUCHED verified: cli/lib.rs/
>     cli.rs, libredev-client, generated/OpenAPI, migration SQL,
>     authz core, Svelte/workspace/group lanes. NO new public route
>     or migration — operator CLI + internal HA/coordination behavior
>     only. Joint review owed with earlier Web Push + HA app-token/
>     replay work: encrypted identity at rest, INTENTIONAL invalid-
>     subscription deletion/410 behavior, config-key `u64::MAX`
>     handling, epoch monotonicity, private-key non-disclosure.
>     Required before merge: cargo check/clippy/fmt + focused
>     `webpush_vapid_rotation`, `webpush_routes`, `webpush_crypto`,
>     Web Push/HA units + coordination/HA listener suites — none
>     compiled or run. Unregistered state INTENTIONAL — not a gap.**
> 83. **Admin OIDC claim inspection (ACTIVE lane, write-only, nano;
>     report `administrator-oidc-claim-inspection.md` PENDING)** —
>     debug/admin-RBAC-gated target-user OIDC claims read using
>     EXISTING scope vocabulary; anonymous 401 / non-admin 403 /
>     existence-hiding 404 / non-OIDC 400; same recursive credential
>     redaction as self-service; self route unchanged. Typed target
>     method added to EXISTING `libredev-client/src/oidc_claims.rs`
>     (NO client lib.rs edit) + accessible read-only admin Svelte
>     loading/error/empty/non-OIDC/forbidden states. Owns server oidc
>     handlers/store/direct router-users registration/client module/
>     admin Svelte/tests/report. **Surface: +1 path/+1 operation ONLY
>     IF the route mounts; reuse claims schema where possible; final
>     handler + drift probe.** FORBIDDEN: client lib.rs, CLI, gate-76
>     template, gate-79 group, generated/OpenAPI/authz-core/boot/
>     config/migrations. Tests written, NOT compiled.
>     **UPDATE 16:32 — REPORT FILED: RECEIVED, VALIDATION
>     PENDING, NOT CLEARED (`administrator-oidc-claim-inspection.md`,
>     129 lines); independently verified:** ACTUAL mounted route
>     `GET /api/v1/debug/users/{user}/oidc-claims` (verified
>     `users/mod.rs:85` + router doc `:361`); handler
>     `administrative_oidc_claims` (`oidc/handlers.rs:215`) enforces
>     EXISTING deployment RBAC `authorizer.require(Action::Read,
>     Resource::new(DEPLOYMENT_RESOURCE))` (`:221`) with the existing
>     credential-scope intersection — **NO new scope introduced**;
>     anonymous 401, non-admin 403, generic target-existence-hiding
>     404, non-OIDC validation 400 preserved. Reuses the self-service
>     RECURSIVE redaction helper and the existing flattened
>     `OidcClaimsResponse` — no new schema; `Cache-Control: no-store`
>     (file doc `:15`); ONE identity store shared by self-service and
>     administrator routes, memory-only deployments included (verified
>     `:108/:128-129`); self-service behavior unchanged. Typed client
>     `Client::user_oidc_claims(&str)` added in EXISTING
>     `libredev-client/src/oidc_claims.rs` (`:18`) with a wire/route
>     test (`:102/:118`) — **no client registration edit** (working-
>     tree `client lib.rs` diff is gate 75's `workspace_resolution`
>     registration, ledger-attributed; `authorization/` zero diff).
>     Accessible control-free administrator Svelte card with loading/
>     error/empty/non-OIDC/forbidden states and NO mutation controls;
>     all site files verified present: `lib/api/oidc-claims.ts` +
>     test, `api/queries/oidc-claims.ts` + test, `users/[user]/+page.
>     svelte`, `users/route.test.ts`, NEW `users/oidc-claims-card.
>     svelte` + test. Server-side files: oidc/handlers.rs, router.rs,
>     users/mod.rs, `tests/oidc.rs` (73 fns counted incl. helpers).
>     Unrelated concurrent workspace changes left intact; NO client
>     registration/CLI/template-group pages/generated/OpenAPI
>     inventory/authz-core/boot/config/migrations edited. **EXPECTED
>     SURFACE DELTA: +1 path / +1 GET operation** reusing
>     `OidcClaimsResponse` — no new schema expected; generated
>     artifacts UNTOUCHED; surface owner owes the route row + machine
>     drift probe + prescribed regeneration ONLY after consolidated
>     clearance (this joins the owed-rows ledger alongside gate 66's
>     +2/+3). Required validation (report `:123-127`): `cargo test -p
>     libredev-server --test oidc`; `cargo test -p libredev-client
>     oidc_claims`; `pnpm --dir site check`/`test`/`lint`/`format`
>     (or `format:check` non-writing). **NO compilation/builds/tests/
>     generators/migrations were run by this lane or this ledger.**
>     Joint review owed: compare against gate-66 redaction/store
>     behavior; keep administrator inspection DISTINCT from the
>     deferred aggregate IdP-sync claim-field discovery and from
>     active gate-80 issuer migration. Gate 85 registration is NOT
>     required for gate 83. **Family not cleared until the RBAC/
>     redaction/route diff review and all server/client/Svelte tests
>     execute green. This ledger integration is uncommitted — DO NOT
>     commit or push under the current probe.**
> 84. **Static experiments effective state (ACTIVE lane, write-only,
>     nano; report `static-experiments-effective-state.md` PENDING)**
>     — CLOSED LibreDev-owned static flags defaulting to CURRENT
>     behavior (initial fleet: build updates + notifications enabled);
>     strict unknown-key refusal; independent toggles; gate the global
>     build-update topic + notification dispatcher/no-op enqueuer
>     without breaking unrelated paths; effective state surfaced
>     through existing build info/support bundles/typed SDK/CLI
>     output. REUSES EXISTING `client/src/deployment.rs` (no client
>     lib.rs edit) + UNREGISTERED `cli/src/experiments.rs`. **NO Coder
>     user-scoped/Coder Agents experiments, NO CEL runtime rules.**
>     Owns config lib.rs additive catalog, realtime/wake.rs, notify/
>     dispatcher.rs, direct build-info/meta/support-bundle
>     projections, client deployment.rs/CLI module/tests/report.
>     Expected additive config/build-info/possible deployment DTO
>     content; no new route expected; final registry + drift probe.
>     CLI/client registration + essential boot/reload wiring =
>     handoffs. Tests written, NOT compiled.
>     **UPDATE 16:34 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — ONLY CLI
>     REGISTRATION REMAINS HANDED OFF** (`static-experiments-
>     effective-state.md`, 200 lines); independently verified:**
>     independent default-ENABLED flags `experiments.fleet_build_
>     updates`/`fleet_notifications` in `libredev-config` (key map
>     `:418-419`, getter `:436-437`, server-flag setter `:444`;
>     TOML + env + server-flag support) with `#[serde(
>     deny_unknown_fields, default)]` on the Experiments struct
>     (strict unknown-key refusal VERIFIED). Wake gate verified:
>     `workspace_updates:all` gated (`realtime/wake.rs:32`) with
>     owner-scoped wakes + unrelated topics PRESERVED; process-local
>     policy adoption `:61-72`. Notifications: dispatcher gate
>     (`notify/dispatcher.rs:145`) + enqueue/claim/direct-inbox
>     no-ops (`server notify/store.rs:109/:198`); retention +
>     existing pause semantics intact. Effective-state surfacing
>     verified in `meta.rs:269-278` (buildinfo + secret-safe
>     deployment config) and basic+full support bundles; typed SDK
>     support lives in EXISTING `client/src/deployment.rs`
>     (`ExperimentState` `:41`, doc `:1/:64`) — NO client registration
>     change (ledger: the working-tree client `lib.rs` diff is gate
>     75's `workspace_resolution`; group/Svelte diffs are gate 79's).
>     NEW `cli/src/experiments.rs` INTENTIONALLY UNREGISTERED (ledger:
>     zero references in `cli/lib.rs`/`cli/cli.rs`); handoff recorded
>     VERBATIM: add `pub mod experiments;` to `cli/lib.rs`, then
>     optionally register command variant/dispatch; client needs no
>     change. File set matches the dispatch minus forbidden targets;
>     **required REPORTED BOOT EDIT verified**: `boot.rs:438`
>     `configure_experiments(&deployment.experiments)` + `:440`
>     notification policy; direct AppState construction likewise
>     adopts runtime policy. **Honest operational requirement
>     recorded: this tree has NO in-place config-reload loop —
>     reloads must rebuild serving state/assembly.** Untouched:
>     cli/lib.rs, cli/cli.rs, client/lib.rs, generated, OpenAPI
>     inventory, migrations, authz core, Svelte/workspace/group
>     files. Expected surface: ADDITIVE config/build-info/
>     deployment-config content + possible deployment DTO content,
>     NO new route; existing buildinfo/deployment-config routes and
>     support-bundle content CHANGE — final handler/registry/machine
>     drift probe decides exact schema/content delta (joins the owed
>     surface work). Joint review owed with gate-42 fleet updates +
>     earlier notification behavior: unset flags MUST preserve
>     current defaults, owner wakes, unrelated topics, pause/
>     retention semantics. ALL tests WRITTEN, NOT EXECUTED (3
>     `static_experiments.rs` test files verified present across
>     config/server/notify); no compilation/tests/formatter/
>     generators/migrations/commits/pushes/deploys/live commands run.
>     Required: focused config/server/notify/client tests, cargo
>     check, clippy, fmt + final handler/registry/drift probe.
>     Unregistered state is INTENTIONAL — not a gap.**
> 85. **QUEUED — NOT YET DISPATCHED: operator-workflow CLI
>     integration (report `operator-workflows-cli-integration.md`
>     expected)** — dependency recorded explicitly: dispatch ONLY
>     after gate 75 files its final report and releases the shared
>     files; then ONE lane may own `crates/libredev-cli/src/cli.rs`,
>     `cli/lib.rs` and `crates/libredev-client/src/lib.rs` SOLELY to
>     register gate 80/81/82/84 command/module implementations +
>     required wiring, with focused tests. Gate 83 needs NO client-
>     lib registration. Known planned dependency — do NOT report as a
>     newly discovered gap.
>     **UPDATE 16:27 — dependency REFINED into two parts
>     (history preserved, not rewritten): part 1 SATISFIED — gate 75
>     RECEIVED and has released `cli.rs`/`cli/lib.rs`/client
>     `lib.rs`. Part 2 OUTSTANDING — at this check NO gate 80-84
>     command module files or final reports exist yet; dispatch gate
>     85 ONLY once the domain APIs of 80/81/82/84 are FINAL. Do NOT
>     dispatch registration against nonexistent or still-changing
>     modules. Gate 85 STAYS QUEUED.**
>     **UPDATE 16:33 — part-2 progress: gate 81 is now
>     FINALIZED (domain complete, unregistered module + handoff
>     documented, waits 81) — one of four required modules done;
>     gate 83 is complete and needs NO client registration (waits 83);
>     gates 80/82/84 command APIs/reports remain OUTSTANDING. Gate 85
>     STAYS QUEUED until every required module is final — do not
>     register against nonexistent/changing modules and do not report
>     the intentional unregistered states as gaps.**
>     **UPDATE 16:34: gates 81 AND 84 now FINALIZED (waits
>     81/84) — two of four required modules done, gate 83 again
>     needs no registration. ONLY gates 80 and 82 remain OUTSTANDING;
>     gate 85 STAYS QUEUED until those two command APIs/reports are
>     final. No registration against churning/missing modules;
>     intentional unregistered states are not gaps.**
>     **UPDATE 16:34: gate 82 now FINALIZED (waits 82) —
>     gate 75 release + gates 81/82/84 finalized, gate 83 needs no
>     registration. **ONLY gate 80's OIDC-migration command API/
>     report remains OUTSTANDING**; gate 85 STAYS QUEUED until gate 80
>     is final. Also recorded at waits 82: gate 82's registration
>     snippet is re-addressed from gate 75 (complete) to gate 85. No
>     registration against missing/churning modules; intentional
>     unregistered states are not gaps.**
>     **UPDATE 16:40 — **DEPENDENCY SATISFIED — GATE 85 IS
>     NOW ACTIVE** (history preserved): part 1 — gate 75 released
>     `cli.rs`/`cli/lib.rs`/client `lib.rs`; part 2 — gates 80/81/82/
>     84 modules AND reports are now FINAL (waits 80/81/82/84), gate
>     83 needs no registration. **Owner LIMITED to
>     `crates/libredev-cli/src/cli.rs` + `cli/lib.rs`, and
>     `crates/libredev-client/src/lib.rs` ONLY IF REQUIRED — none of
>     the four domain reports requires it (gate 84's deployment
>     module is existing/registered; gate 75's `workspace_resolution`
>     already landed there), so an UNNECESSARY client lib.rs edit is
>     forbidden.** Assignment = exact registration for gates 80/81/
>     82/84 per each report's verbatim handoff: gate 80 `pub mod
>     oidc_migration;` + `ServerCommand::OidcMigration` raw-tail
>     variant + dispatch (server_config_loader + boot::connect_pool +
>     config.oidc.issuer + parse_invocation + execute + report
>     printing/existing exit-code mapping); gate 81 `migration_
>     preflight` registration + boot handoff per its report; gate 82
>     `vapid_rotation` registration — handoff owner re-addressed from
>     gate 75 to THIS lane; gate 84 `pub mod experiments;` + optional
>     command variant/dispatch. **NO domain-module edits from this
>     lane; focused registration/dispatch tests; expected report
>     `reports/operator-workflows-cli-integration.md`. The previous
>     intentional unregistered states were the planned pattern — NOT
>     to be reported as gaps.**
>     **UPDATE 16:45 — ACTIVE (NOT queued) RE-AFFIRMED:
>     gate 75 release stands and gates 80/81/82/84 modules+reports
>     are final; gate 83 needs no registration. `reports/operator-
>     workflows-cli-integration.md` still PENDING at this check, and
>     the process check found NO cargo/rustc/pnpm/vitest/playwright
>     processes (only the checking shell) — nothing compiled/run.
>     Owner LIMIT re-confirmed: `cli/cli.rs` + `cli/lib.rs` only;
>     `client/lib.rs` NOT required, unnecessary edit FORBIDDEN.
>     Registration scope: gate 80 raw-tail OIDC-migration variant +
>     dispatch; gate 81 preflight `run_url` WITHOUT startup-migration
>     paths; gate 82 VAPID rotate confirmation/dispatch (handoff re-
>     addressed from completed gate 75); gate 84 `pub mod
>     experiments;` + minimal effective-state command glue. NO
>     domain-module edits.**
>     **UPDATE 16:48 — REPORT FILED: **REGISTRATION
>     COMPLETE / REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     ZERO API BLOCKERS** (`operator-workflows-cli-integration.md`,
>     138 lines); independently verified:** `cli/cli.rs` gains
>     `ServerCommand::MigrationPreflightCheck(MigrateDbArgs)`
>     (`:362`, positioned BEFORE `Migrate`, which stays
>     `#[command(hide = true)]` and unchanged `:364-365`);
>     `OidcMigration` raw tail `#[arg(last = true,
>     value_name = "ARGS")] args: Vec<String>` (verified);
>     `RotateVapidKeypair { confirm: Option<String> }` (verified);
>     top-level `Command::Experiments(ExperimentsArgs)` (`:158`) with
>     `--output table|json` (default table, `:2425`) + `--bundle
>     FILE|-` (`:2429`). `cli/lib.rs` registers each of experiments/
>     migration_preflight/oidc_migration/vapid_rotation EXACTLY ONCE
>     (`:15/:17/:18/:29`); preflight arm (`:4477-4486`) calls ONLY
>     `migration_preflight::run_url` with db URL + bundled
>     migrations, the code comment itself forbidding `server_start`/
>     `boot::connect_pool`/`boot::assemble_with`/schema-migration
>     paths IN THAT ARM; Ok(0)=readable success, Ok(1)=typed refusal,
>     operational errors exit 1. OIDC arm loads config, calls
>     `boot::connect_pool` connect-ONLY (no migrations, `:4522`),
>     passes `config.oidc.issuer` into parse_invocation/execute;
>     `CliError::Usage ⇒ EXIT_USAGE` verified (`:4529-4532`), other
>     refusals exit 1; dry-run stays default — synthetic preview
>     confirmation discarded, only literal `--confirm-issuer`
>     reaches the single `apply_relink` write path. VAPID arm PURELY
>     delegates (`:4556`); module refusal order preserved (config-
>     supplied keys refuse BEFORE URL resolution/pool existence,
>     wrong phrase errors, non-TTY without confirmation refuses, the
>     single `rotate_vapid_identity` call is the only write).
>     Experiments dispatch reads EXISTING `GET /api/v1/buildinfo`
>     via client::remote → `from_build_info` (`:5851`); `--bundle
>     FILE/-` decodes offline via `from_support_bundle` (`:5846`)
>     with NO network; missing/incomplete/unknown-key state is a
>     decode error exit 1, NEVER a synthetic default; output uses
>     typed JSON or stable two-row table. NO new route. NEW
>     `cli/tests/gate85_cli_registration.rs` — **16 test fns
>     COUNTED**, NOT compiled — covers clap variant/help goldens
>     scoped around the discovered `--migrate-never` collision, raw
>     pass-through contracts, before-contact refusals (missing URL,
>     config-supplied VAPID keys, closed-catalog decode via wiremock),
>     arm-content/ordering source pins, duplicate-declaration
>     prevention and client-registration-unchanged pin; NO domain
>     fakes re-implemented; PG behavior stays in domain suites.
>     **`libredev-client/src/lib.rs` VERIFIED-ONLY, NOT EDITED:
>     ledger git-diff = 7 added lines, solely gate 75's
>     `workspace_resolution` hunk; `deployment` (`:25`) and
>     `oidc_claims` (`:37`) registrations already present ⇒ gate 85
>     added nothing.** Report blockers: NONE — every handoff API
>     matched domain code exactly (parse_invocation/execute, run_url,
>     rotate_vapid_keypair/Args, render/from_build_info/
>     from_support_bundle over deployment::ExperimentState).
>     Deliberately untouched: server routes, migration SQL, OpenAPI
>     surface/inventory, authz core, boot.rs, libredev-config,
>     gate-80-84 domain modules, other active-lane files. **Expected
>     registration surface: CLI-ONLY, zero new server route/migration/
>     OpenAPI schema change; gate-83's separate +1/+1 claims route and
>     gate-84's additive config/build-info content remain surface-
>     owner handoffs; generated artifacts untouched.** Required
>     validation (NONE run): `cargo fmt --all -- --check`; `cargo
>     clippy -p libredev-cli -p libredev-client --all-targets`;
>     `cargo test -p libredev-cli`; `cargo test -p libredev-client`;
>     focused smokes `libredev server migration-preflight-check
>     --help`, preflight with `--pg-connection-url`, `libredev server
>     oidc-migration -- --from <OLD> --to <NEW> --as <ADMIN>` dry
>     run, `libredev server rotate-vapid-keypair --help`, `libredev
>     experiments -o json`, `libredev experiments --bundle - <
>     bundle.json`, plus each domain report's suite. All work
>     UNCOMMITTED atop pushed 8f01e5a — DO NOT commit/push under the
>     probe. **Gate 85 now RELEASES `cli/cli.rs`+`cli/lib.rs` for
>     queued gate 94.**
> 86. **Deployment connection policies (ACTIVE lane, write-only,
>     qwen; report `deployment-connection-policies.md` PENDING)** —
>     combines feature-finder finding 1 (deployment/template
>     browser-only policy) + finding 2 (disable owner-role workspace
>     execution). Default-FALSE deployment+template `browser_only`
>     with template create/PATCH DTOs/SDK/Svelte settings; evaluate
>     `deployment.browser_only || template.browser_only` at the ACTUAL
>     non-browser SSH/terminal/TCP/desktop/external-agent boundaries
>     — browser dashboard apps keep working, NO blocking by scope
>     alone. Default-false disable-owner-role-workspace-execution
>     filters `Action::Connect` from `deployment_owner_grants` WITHOUT
>     changing the owner-row floor/other privileges and WITHOUT
>     touching `authorization/engine.rs`. Owns `libredev-config/src/
>     lib.rs` + full-stack enforcement/DTO/client/Svelte/tests.
>     FORWARD template migration ONLY after fresh prefix audit
>     (current 0001-0060; expected 0061 NEVER assumed) with
>     header/report/coordination record + checksum/alias preservation
>     (mirror `migration-coordination.md`). Because gate 86 owns
>     config lib.rs, gates 87-90 leave config registration to QUEUED
>     gate 95. Tests: deployment/template/combined policy, browser
>     allowed, owner vs owner-role/delegated/PAT/explicit-deny/default
>     compatibility/migration — WRITTEN, NOT compiled.
>     **UPDATE 16:53 — MIGRATION LANDING (mid-turn,
>     recorded honestly): gate 86's FORWARD template migration LANDED
>     as `0061_template_browser_only.sql`. Ledger re-audit: **61
>     files, unique contiguous 0001-0061, zero duplicates** — the
>     dispatch condition was honored: fresh prefix audit FIRST (its
>     header documents the 60-file audit at claim time, citing
>     `migration-coordination.md`), 0061 taken as the actually-free
>     next prefix, NOT assumed. Content verified: additive `templates
>     .browser_only boolean NOT NULL DEFAULT FALSE` (default-current,
>     matching this gate's default-false mandate), stacking semantics
>     documented, forward-only with documented manual Down mirror per
>     the 0060 convention. **Mirrored into
>     `reports/migration-coordination.md`; the next free prefix is
>     now 0062, only by fresh claim-time re-audit.** This is the ONLY
>     migration change; the assignment's remaining obligations
>     (config/Svelte/DTO/enforcement + the disable-owner-role half)
>     remain under the still-ACTIVE gate-86 lane; report still
>     PENDING.**
>     **UPDATE 17:06 — REPORT FILED: **COMPLETE / REPORT
>     RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`deployment-connection-policies.md`, 266 lines); independently
>     verified:** Finding A — config `browser_only` (`libredev-config:
>     :676-688`, default false `:1901`) with the `browser-only`
>     server-flag/env binding `LIBREDEV_BROWSER_ONLY` (verified
>     `:3770`); migration `0061_template_browser_only.sql`
>     (default-FALSE additive column) landed as recorded above +
>     mirrored; plumbing verified across `templates/store.rs` (`:80-
>     85`), handlers/lifecycle PATCH-merge/snapshot, `agents/store.rs`
>     `template_browser_only` agent-context join (`:33/:46`) and
>     `agents/manifest.rs:265` `disable_direct_connections =
>     config.browser_only || template_browser_only`. NEW
>     `server/src/connection_policy.rs` evaluates
>     deployment||template (`:51/:55`), cookie-transport browser
>     pass-through, 403 reference wording + `browser_only` validation
>     key (`:23`); CALLED from `ssh.rs`/`portforward.rs`/
>     `terminal.rs::issue_ticket_inner` (ledger: 1 ref each — non-
>     browser callers cannot mint tickets); `authn/middleware.rs`
>     `AuthContext::is_browser_session()` (`:76`); `meta.rs:269-272`
>     safe config projection. Rejected gate points (blanket
>     connection:use, external-auth runtime handlers, listening-ports
>     reads, ticket redemption) documented in the report — enforcement
>     NOT broadened blindly because browser apps share scope.
>     Finding B — `disable_owner_role_workspace_execution` default
>     false (`:701/:1902`); `authorization/resolve.rs` process LATCH
>     synced from `state.config` in the authn middleware (`:66-73`,
>     replacing anticipated boot wiring), `deployment_owner_grants`
>     expanded to all-actions-except-Connect with wildcard-equivalent
>     elsewhere (`:291`), pair-free rewrite of seeded system owner-
>     role mirror grants in `collect_grants` while delegated/custom
>     roles untouched (`:321`); terminal owner shortcut + terminal-
>     auth dial-mint gated for Connect ONLY. Workspace-owner floors,
>     Read diagnostics, deny precedence and PAT ceilings untouched;
>     **`authorization/engine.rs` diff = 0 lines.** Client/site:
>     tolerant `browser_only` on template + deployment DTOs in
>     `libredev-types` (verified in `templates.rs`/`deployment.rs`) +
>     `mounted_endpoint_contracts.rs` contract test; site
>     `api/templates.ts`/`api/meta.ts` readers, `template-settings.ts`
>     + settings checkbox + workspace hint (files verified), tests
>     `template-settings.test.ts`/`api/meta.test.ts`/settings
>     `route.test.ts` present. NEW suites WRITTEN, NOT run:
>     `tests/browser_only_connections_pg.rs`,
>     `tests/owner_role_workspace_exec_pg.rs`, `libredev-db/tests/
>     template_browser_only_migration.rs`,
>     `libredev-config/tests/deployment_policy_enforcement.rs` +
>     resolve/meta/templates unit tests. **Gate 86 did NOT touch
>     gate-85 cli files, client/lib.rs, engine.rs, boot.rs (verified:
>     ZERO browser_only refs in boot.rs diff) or generated/OpenAPI.**
>     Expected surface: additive config/deployment/template DTO
>     content, the ACTUAL migration 0061, internal connection/
>     authorization behavior; NO new public route expected; final
>     handler/registry/machine drift probe decides exact content/
>     schema delta. Joint review owed: gates 37-38 deployment policy,
>     gate 44 proxy-trust/browser-session classification, gates 60/61
>     template policy management, gates 75-77 org identity. Report
>     notes NO gate-85/boot wiring was needed — latch syncs from
>     `state.config` in `authn/middleware.rs`; **gate 95 MUST
>     preserve that latch and the gate-82/84 boot wiring. Gate 86 now
>     RELEASES `libredev-config/src/lib.rs` (activation recorded at
>     waits 95). Compilation/clippy/all tests still required; nothing
>     built or executed by any lane. Uncommitted — DO NOT commit/push
>     under the probe.**
>     **UPDATE 17:58 — follow-up (gate 100 discovery,
>     waits 100): `connection_policy.rs` is CURRENTLY mid-edit by a
>     concurrent writer and carries PARSE ERRORS (ledger scan:
>     paren drift `:79-99`); a SYNTAX-ONLY repair lane is ACTIVE
>     (waits 101) under a narrow ownership exception — the policy
>     invariants above (deployment||template enforcement,
>     pass-through, reference wording + validation keys, owner-role
>     Connect filtering, floors/deny precedence) are its preservation
>     list; semantic questions stop the lane rather than invite
>     rewrites.**
> 87. **OIDC PKI/JWT client assertions (ACTIVE lane, write-only,
>     qwen; report `oidc-pki-jwt-client-assertions.md` PENDING)** —
>     DOMAIN-ONLY: optional PEM RSA key/cert domain types MUTUALLY
>     EXCLUSIVE with client_secret; RFC 7523 RS256 assertions with
>     bounded lifetime, unique jti, correct iss/sub/aud and provider
>     x5t; code-exchange + refresh seams; existing secret flow, SSRF
>     pinning and private-key non-disclosure preserved. FORBIDDEN:
>     config lib.rs, boot.rs — exact config/provider construction
>     registration is QUEUED to gate 95. Scripted assertion-verifying
>     IdP tests only, NO live provider. Tests written, NOT compiled.
>     **UPDATE 17:00 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — CONFIG/
>     PROVIDER CONSTRUCTION REGISTRATION STILL HANDED OFF**
>     (`oidc-pki-jwt-client-assertions.md`, 249 lines); independently
>     verified:** NEW `oidc/pki.rs` (1,197 lines): strict hand-rolled
>     PEM armor parser (garbage/truncation/label-mismatch/non-base64/
>     multi-key/encrypted-key refusals, static reasons), PKCS#8/
>     PKCS#1 RSA via the EXISTING `rsa` dep; byte-for-byte key/cert
>     pairing over PKCS#1 re-encode; `x5t` (SHA-1) / `x5t#S256`
>     thumbprints over full cert DER via `ring` (`:75/:84-87`);
>     **thumbprint-mode-without-cert is a hard config error
>     (`:180`)**. `mint()` = one single-use RS256 assertion per call
>     — iss/sub client id or override, aud = discovered token
>     endpoint, lifetime default 120s / cap 300s (`:67/:72`), `jti`
>     128 OS-CSPRNG bits via `libredev_crypto::rng::random` (entropy
>     failure is its own error, `:193`); `resolve_client_credential`
>     enforces the secret-vs-assertion exclusion matrix (`:23/:30`);
>     all errors/Debug disclosure-free, proven by tests embedding a
>     marker from the private PEM. `provider.rs` ADDITIVE-ONLY
>     seams: `ClientAuth` enum (`:184-200`, custom redacting Debug) +
>     `new_with_client_assertion` refusing a configured secret
>     (`:263`); secret-`None` construction so oauth2 sends neither
>     Basic nor client_secret; assertion injection in `exchange` +
>     NEW `refresh` trait method WITH defaulted fallback (`:149`) so
>     existing mocks keep compiling; shared `token_set_from`
>     verification helper (`:393`); additive `ProviderError::
>     Assertion` (`:118`) mapped by the existing handlers catch-all
>     to 503. `mod.rs`: `pub mod pki` (`:35`) +
>     `OidcService::new_with_client_assertions` (`:326`);
>     `from_deployment` untouched. NEW `tests/oidc_pki.rs` — **9 test
>     fns COUNTED** — scripted IdP is a REAL VERIFICATION ORACLE
>     (rejects bad signatures, wrong iss/sub/aud, over-long lifetimes,
>     SPENT jtis; oracle itself parameterized by omit_refresh_id_token
>     `:317`): verified names incl. `code_exchange_sends_a_verified_
>     rs256_assertion_and_no_secret` (`:685`), `refresh_exchanges_
>     with_a_fresh_unique_assertion` (`:737`), `refresh_tolerates_a_
>     provider_that_omits_the_refresh_id_token` (`:794`),
>     `existing_client_secret_flow_is_unchanged` (`:885`),
>     `assertion_construction_refuses_a_configured_client_secret`
>     (`:911`), `mismatched_key_certificate_pairing_fails_before_any_
>     dial` (`:931`), plus x5t variants, kill-path SSRF refusal on
>     both grants, and mid-exchange-500 non-disclosure checked
>     against the wiremock request log. Fully offline. **Ownership
>     correction: the report's handoff addresses gate 86 (`:101/:140`)
>     but gate 86 is ACTIVE and `libredev-config/src/lib.rs` NOT
>     released — actual integration owner is QUEUED GATE 95.**
>     Required config work ledger-verified at its cited sites: relax
>     `libredev-config/src/lib.rs:4795-4797` (currently REQUIRES
>     `oidc.client_secret` — verified), add `client_key_file`/
>     `client_cert_file`/`assertion_*` fields, and REQUIRE explicit
>     `oidc.flow_cookie_key` in assertion mode because empty-secret
>     derivation at `oidc/mod.rs:168` falls back to an EPHEMERAL key
>     (verified `derive_flow_key(client_secret)` fallback) — plus
>     boot `resolve_client_credential`→constructor wiring. No
>     concurrent edits to those files. **Lane scope exactly four
>     PKI files + report (verified: config lib.rs/boot.rs diffs carry
>     ZERO pki/assertion refs; BOTH `Cargo.toml` diffs 0 lines — no
>     dependency added, every dep already declared); handlers.rs/
>     tests/oidc.rs/client/site M entries attribute to gates 83/66/
>     75/76/79/93 as previously recorded.** Domain surface INTERNAL
>     provider auth only until gate-95 registration: no public
>     route/migration/OpenAPI change; secret flow remains default/
>     compatible. Joint review owed with existing OIDC secret flow/
>     SSRF, gate-80 issuer migration and gate-83 claims: distinct
>     workflows + recursive credential non-disclosure preserved.
>     Required later (report `:241-248`, NONE run): `cargo fmt
>     --all`; `cargo clippy -p libredev-server --all-targets`; `cargo
>     test -p libredev-server --lib oidc::pki`; `cargo test -p
>     libredev-server --test oidc_pki`; `cargo test -p
>     libredev-server --test oidc --test security_ssrf`; `cargo check
>     --workspace`. All tests written, NOT executed.**
> 88. **AWS RDS IAM PostgreSQL authentication (ACTIVE lane,
>     write-only, nano; report `aws-rds-iam-postgresql-
>     authentication.md` PENDING)** — DOMAIN-ONLY closed password/
>     AWS-IAM-RDS auth modes + pluggable signer invoked per NEW
>     pooled connection and before expiry/reconnect; tokens excluded
>     from URLs/logs/errors/Debug/support bundles; DEFAULT PASSWORD
>     BEHAVIOR UNCHANGED. FORBIDDEN: config lib.rs, boot.rs —
>     config/boot/pool registration QUEUED to gate 95. Mock signer/
>     reconnect/expiry/failure/no-leak tests, NO live AWS. Tests
>     written, NOT compiled.
>     **UPDATE 16:59 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — CONFIG/
>     BOOT/POOL REGISTRATION REMAINS QUEUED TO GATE 95** (`aws-rds-
>     iam-postgresql-authentication.md`, 200 lines); independently
>     verified:** NEW `libredev-db/src/aws_iam.rs` (527 lines):
>     closed `PostgresAuthMode` Password(default)/AwsIamRds
>     (`:34`), exact FromStr whose error does NOT echo
>     credential-shaped input; `PoolConfig::new` defaults Password
>     (`pool.rs:120`); `CredentialConnector::from_mode` (`:375`)
>     validates missing request/signer WITHOUT password fallback;
>     stock `PoolConfig::validate` returns
>     `AwsIamRdsRequiresConnector` for AWS mode (`pool.rs:25/:142`
>     — explicit stock-path refusal). `RdsTokenSigner`/
>     `RdsTokenGenerator` (`:208/:217`) contain NO AWS SDK types
>     (ledger: zero aws imports); `SignerTokenGenerator` adapts
>     signer→generator (`:232`) + blanket impl allows direct signer
>     use; `RdsToken` carries secret+expiry (`:117`). **Connector
>     has NO token cache**: for_new_connection/at + for_reconnect/at
>     generate a FRESH token every time; refresh_if_needed/at
>     generates only when expired or within the window
>     (`DEFAULT_REFRESH_BEFORE = 30s` verified `:25/:336`), else
>     `Ok(None)` without signer call; empty/expired/refresh-window
>     tokens rejected, NEVER silently replaced with a URL password.
>     `RefreshingConnectionConnector<F>` invokes the credential
>     selector on EVERY connect/reconnect; factory errors are
>     deliberately OPAQUE `ConnectionFailed` so provider/driver text
>     cannot leak the token. Redaction: redacted Debug/Display on
>     `RdsToken`/`ConnectionCredentials`; connector Debug omits
>     signer/request/factory/token; only `expose_secret` feeds the
>     connection factory, never a URL; `SupportBundleMetadata`
>     (`:310/:479-480`) = mode string + refresh-window seconds ONLY.
>     CLI support bundle unchanged; queued integration must use this
>     projection + the existing whole-bundle redactor. **SQLx 0.9.1
>     limitation documented (report `:91-104`): pool clones stored
>     connect options and calls connect per physical connection;
>     PgConnectOptions stores the password; after_connect runs only
>     AFTER authentication — so wiring one token into current
>     PoolConfig/connect would cache it across reconnects or fall
>     back to the URL password. Stock constructor INTENTIONALLY not
>     wired; stock path explicitly refuses AWS mode until the queued
>     integration supplies a dynamic connection factory** —
>     preventing stale-token reuse and silent password fallback.
>     Files: NEW aws_iam.rs + db/tests/aws_iam.rs (**7 mock-only
>     tests COUNTED**, NO AWS/PostgreSQL contact: default
>     compatibility, closed parsing, fresh-token-per-connection,
>     window refresh/no-refresh, signer failure without factory
>     call/password fallback, redaction matrix, stock refusal
>     without refreshing connector); edited pool.rs (auth_mode,
>     URL-redacted Debug `:102`, stock refusal, ConnectionFactory/
>     RefreshingConnectionConnector seams) + lib.rs exports; **`Cargo
>     .toml` UNCHANGED — ledger git-diff 0 lines, no AWS SDK**. Gate
>     86/85 files untouched. **Handoff owner: QUEUED GATE 95**
>     (report addresses gate 86 for config — gate 86 is ACTIVE,
>     must not be edited concurrently): config adds
>     `postgres.authentication_mode` (exact password/awsiamrds,
>     absent⇒password) + `postgres.aws_region` (required AWS,
>     ignored password); AWS requires a CREDENTIAL-FREE URL to
>     derive host/port/user (password keeps credential-bearing URL;
>     no token in postgres.url); boot maps via `from_str`, builds
>     `RdsTokenRequest` from URL+region, supplies the production
>     signer, maps provider failures to `RdsTokenError::SignerFailed`
>     WITHOUT provider text, builds CredentialConnector — password
>     path unchanged. Do NOT just set auth_mode and call current
>     connect: validate is unconditional, so the AWS branch must use
>     `validate_bounds` or branch BEFORE it. SQLx adapter handoff:
>     implement ConnectionFactory building FRESH PgConnectOptions per
>     attempt (token as password, never in URL/logs/errors); pool
>     builder drives RefreshingConnectionConnector::connect for the
>     initial probe, EVERY physical connection and reconnect;
>     refresh_if_needed before checkout/reconnect, retire old
>     connections on replacement; connection lifetime cannot outlive
>     the refresh window; preserve idle/retry policy; mock-factory
>     integration tests BEFORE enabling AWS in deployment config.
>     Diagnostics: SupportBundleMetadata only; redactor stays a
>     second layer; log mode + safe lifecycle events. Required later:
>     `cargo test -p libredev-db --test aws_iam`; `cargo test -p
>     libredev-db pool`; `cargo check -p libredev-db`; `cargo clippy
>     -p libredev-db --all-targets`; `cargo fmt --all -- --check`;
>     post-integration server boot/pool + support-bundle redaction
>     tests. NO compilation/tests/formatting/AWS calls run.**
> 89. **SMTP client-certificate authentication (ACTIVE lane,
>     write-only, nano; report `smtp-client-certificate-
>     authentication.md` PENDING)** — DOMAIN-ONLY paired certificate/
>     private-key types with pair validation + redaction, and rustls
>     client-auth identity factory PRESERVING native/custom roots,
>     STARTTLS and hostname verification; default no-pair behavior
>     unchanged. FORBIDDEN: config lib.rs, boot.rs — config/transport
>     registration QUEUED to gate 95. Local TLS SMTP fixture tests:
>     mTLS/missing/mismatch/malformed/untrusted/hostname/root/
>     STARTTLS/no-pair/secret non-disclosure. Tests written, NOT
>     compiled.
>     **UPDATE 17:09 — REPORT FILED (formally integrated;
>     existence pre-verified at waits 95 activation): **DOMAIN
>     COMPLETE / REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     CONFIG/BOOT/VERIFIED-EMAIL REGISTRATION ASSIGNED TO ACTIVE GATE
>     95** (`smtp-client-certificate-authentication.md`, 149 lines);
>     independently verified:** NEW `libredev-notify/src/mtls.rs`
>     (672 lines): `MtlsError` with ONLY static non-secret messages —
>     `MissingCertificate`/`MissingPrivateKey` (`:36-40`), PEM
>     parser/rustls/I/O/path/key bytes NEVER interpolated;
>     `SmtpClientCertificate` (`:77`) / `SmtpClientPrivateKey`
>     (`:132`, **overwrites its byte buffer on Drop** `:184`) /
>     `SmtpClientCertificatePair` (`:208`) with PEM/file
>     construction (`from_optional_pem :258`, `from_optional_files
>     :292`), optional-pair representation, presence + pairing +
>     strict PEM + DER + key-match validation (`validate` `:168/:326`,
>     one-path ⇒ Missing{Certificate,PrivateKey} `:343/:348` —
>     incomplete pairs REFUSE, never silent-drop); cert/pair/parsed
>     identity/TLS-config/transport Debug impls dump no key material.
>     `smtp_tls_config` (`:476`) loads NATIVE roots first, adds
>     optional custom CA, retains normal rustls server + hostname
>     verification (`ServerName` selection `:505/:519-530`), installs
>     the pair via `with_client_auth_cert`; NO pair ⇒
>     `with_no_client_auth` EXACTLY as the old transport (`:7/:470`).
>     `SmtpTlsConfig` (`:419`) is a config-crate-INDEPENDENT factory
>     seam; `SmtpTlsTransport` a focused verified STARTTLS connector
>     retaining the selected ServerName with NO plaintext fallback.
>     `transports.rs`: optional identity kept SEPARATE from the
>     deliberately unchanged `SmtpChannelConfig` shape;
>     `new_with_client_identity` (`:89`)/`with_client_identity`
>     (`:103`); STARTTLS routed through `SmtpTlsTransport` (`:271`) +
>     shared factory; send routine crate-visible as `pub(crate)
>     send_smtp` (`:118`) for loopback fixtures WITHOUT a DB — and
>     `SmtpChannel::deliver` still calls `ensure_delivery_allowed`
>     (`:215`) BEFORE any network I/O, so `send_smtp` is NOT a public
>     bypass; existing `SmtpChannel::new` callers retain no-client-
>     auth behavior; STARTTLS ENFORCED whenever identity is
>     configured; durable delivery gate intact. `lib.rs`: `pub mod
>     mtls` (`:19`) + re-exports (`:27`). **No Cargo.toml change —
>     ledger diff 0 lines (rustls/rustls-pemfile/tokio-rustls/rcgen/
>     tempfile already present).** NEW `mtls/tests.rs` — **7 loopback-
>     only P-384 PKI + STARTTLS fixture tests COUNTED** (`rcgen
>     PKCS_ECDSA_P384_SHA384 :45-46`; no external provider, no DB):
>     mTLS+delivery success, missing cert, missing key, mismatched
>     pair, malformed PEM, untrusted server/client certs, hostname
>     mismatch, native/custom root preservation, mandatory STARTTLS
>     incl. refusal to ignore identity on plaintext, no-pair
>     compatibility, file-based adaptation, password/private-key non-
>     disclosure. **HANDOFF — now owned by ACTIVE GATE 95 (not gate
>     86 directly): config adds `SmtpConfig.client_cert_file`/
>     `client_key_file: Option<PathBuf>` (both default None) +
>     `LIBREDEV_SMTP_CLIENT_CERT_FILE`/`LIBREDEV_SMTP_CLIENT_KEY_
>     FILE`, validate BOTH absent or BOTH present+nonempty, key PEM
>     contents NEVER into config Debug/TOML/JSON/audit/support;
>     composition uses `from_optional_files(...as_deref(), ...)?`
>     without logging contents (Some⇒validate, None⇒no-client-auth,
>     one path⇒Missing error); optional CLI-flag work stays a LATER
>     DIRECTED CLI handoff, not gate 95. Boot: at the EXISTING SMTP
>     channel construction — ledger verified `boot.rs:627`
>     `SmtpChannel::new` (region `:625-642`, ZERO client_identity
>     refs in the boot diff ⇒ gate 89 correctly did not wire) —
>     Some(pair)⇒`new_with_client_identity`, None⇒existing `new`;
>     SAME choice at `users/email_change.rs:521` (verified) so
>     verified-email challenges share the identity; lifecycle/
>     template notifications ride the boot-registered dispatcher
>     channel; AUDIT every other `SmtpChannel::new` before enabling
>     fields; transports already wired, no further change; keep
>     start_tls/tls_server_name/ca_file mapping unchanged, missing
>     STARTTLS advertisement = permanent refusal, untrusted certs/
>     hostname mismatch = handshake failures, NEVER add plaintext
>     fallback with a pair configured.** Required validation (NONE
>     run): `cargo test -p libredev-notify --lib mtls::tests`; `cargo
>     test -p libredev-notify --test notify starttls`; `cargo check
>     -p libredev-notify`; `cargo clippy -p libredev-notify
>     --all-targets`; `cargo fmt --all -- --check`; post-gate-95
>     focused server boot + verified-email tests. **Any failure must
>     be investigated WITHOUT weakening certificate verification,
>     STARTTLS enforcement or secret redaction.** No external SMTP
>     contacted; nothing compiled/tested/formatted/generated/
>     migrated/committed/pushed. Joint review owed: gate-66 verified-
>     email workflow + gate-84 notification experiments — no-pair
>     defaults, pause/retention semantics, secret redaction all
>     unchanged.**
> 90. **Additive CSP policy configuration (ACTIVE lane, write-only,
>     nano; report `additive-csp-policy-configuration.md` PENDING)**
>     — DOMAIN-ONLY validated ADDITIVE CSP directive parser/composer
>     for dashboard/app/embed classes, PRESERVING default headers/
>     report-uri/inline hashes and REJECTING malformed input rather
>     than weakening the baseline. May refactor `security_headers.rs`
>     /`embedded.rs` ONLY IF empty additive list keeps defaults
>     BYTE-IDENTICAL. FORBIDDEN: config lib.rs, boot.rs — config/boot
>     registration QUEUED to gate 95. Tests: script/frame/image/
>     connect/multiple-origins/malformed/response-classes/default-
>     equality/no-weakening. Tests written, NOT compiled.
>     **UPDATE 16:55 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — CONFIG/BOOT
>     REGISTRATION STILL HANDED OFF** (`additive-csp-policy-
>     configuration.md`, 156 lines); independently verified:** NEW
>     `middleware/csp.rs` — grammar accepts ONLY `script-src`/
>     `frame-src`/`img-src`/`connect-src` + absolute origins
>     (`:4-5/:62-74`); multi-origin parsing, normalization,
>     deduplication; malformed entries, unsupported directives and
>     missing target directives are ERRORS (`:11`, `new()` `:208-
>     220`); dashboard/embed/app response-class scoping
>     (`ResponseClass`); baseline-preserving composition guards
>     `report-uri` (baseline keeps `report-uri /api/v1/csp-report` +
>     `CSP_REPORT_PATH` `security_headers.rs:37/:43`), inline hashes,
>     unsafe keywords, wildcards and `'none'` — **`'none'` protection
>     is a typed refusal (docs `:13`: CSP ignores `'none'` alongside
>     other sources; error variant `:191-194`): default
>     `frame-src 'none'` CANNOT be broadened by additive input;
>     broadening requires separately reviewed policy — baseline
>     directives are never silently weakened.** `middleware/mod.rs`
>     registers `pub mod csp` (`:7`); `security_headers.rs` optional
>     validated extension with strict-baseline fallback (imports
>     `:26`, docs `:5`); `embedded.rs` additive composition preserving
>     inline hashes + defaults (`:57-62` "never remove"). 7 unit
>     tests counted in `csp.rs`. **Ownership correction: the report's
>     handoff addresses gate 86 (config schema `:63`) and mentions
>     gate 85 for registration (`:70`) — gate 85 is COMPLETE and gate
>     86 remains ACTIVE, so the ACTUAL integration owner is QUEUED
>     GATE 95, not gate 85 and not direct uncoordinated gate-86
>     edits** (report itself confirms "No file in this handoff was
>     edited by this lane" `:61`). Ledger attribution of forbidden
>     files: ZERO csp references in the `libredev-config/src/lib.rs`
>     and `boot.rs` diffs (grep counts 0/0 — their working-tree
>     modifications are the previously recorded gate 82/84/86 work);
>     no CLI/generated/OpenAPI/authz/migration edits. Expected domain
>     surface: MIDDLEWARE BEHAVIOR ONLY until gate-95 registration —
>     no public route/migration/OpenAPI schema change; DEFAULT
>     HEADERS MUST REMAIN BYTE-IDENTICAL with no additive policy
>     configured (report `:91`); final handler/registry/drift review
>     still required. **Compilation/tests NOT run** (report `:141`);
>     required after handoff (report `:145-156`): `cargo test -p
>     libredev-server --lib middleware::csp` /
>     `middleware::security_headers` / `embedded::tests`, `cargo test
>     -p libredev-server --test security_headers_matrix`, `cargo
>     check -p libredev-server`, `cargo clippy -p libredev-server
>     --all-targets`, `cargo fmt --check`, plus real embedded-site
>     responses with/without additions (hashes + `report-uri`
>     present; app-proxy keeps independent policy). Joint review owed
>     with gate-47 security headers + gate-65 HTTP middleware:
>     baseline/report-uri/hash/response-class preservation and `'none'`
>     protection. Unregistered-config state INTENTIONAL — not a
>     gap.**
> 91. **Prebuild pause/resume CLI (ACTIVE lane, write-only, nano;
>     report `prebuild-pause-resume-cli.md` PENDING)** — NEW
>     intentionally UNREGISTERED `cli/src/prebuilds.rs`: `prebuilds`
>     (alias `prebuild`) + pause/resume via EXISTING
>     `put_prebuild_reconciliation(ReconciliationRequest{paused})`,
>     returned-state rendering, nonzero RBAC/transport failures.
>     FORBIDDEN: `cli/lib.rs`/`cli/cli.rs` (gate 85 owns) —
>     registration QUEUED to gate 94 after gate 85. Exact wire
>     method/path/body/alias/output/error tests; NO server/OpenAPI/
>     migration change. Tests written, NOT compiled.
>     **UPDATE 16:52 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     REGISTRATION REMAINS AN EXPLICIT HANDOFF** (`prebuild-pause-
>     resume-cli.md`, 163 lines); independently verified:** NEW
>     intentionally UNREGISTERED `cli/src/prebuilds.rs` (ledger:
>     ZERO `prebuilds` refs in `cli/lib.rs`/`cli/cli.rs`):
>     `prebuilds` with alias `prebuild` (`:27/:70-75`), `pause`/
>     `resume` subcommands (`:43/:45`) calling the EXISTING client
>     `put_prebuild_reconciliation` (`prebuilds.rs:125` →
>     `endpoints.rs:1674` — existing route, zero growth) with the
>     required `ReconciliationRequest { paused }`, rendering the
>     RETURNED `ReconciliationView` (`render` `:102-103` prints
>     `reconciliation_paused` from the response, never a local
>     assumption); standalone parser/render/execute/error seams with
>     `EXIT_OK`/`EXIT_ERROR` mapping (`:25/:131`); module doc defers
>     auth, auditing and ALL server behavior to the mounted handler
>     (`:13`). **8 inline tests COUNTED**, matching the claimed
>     coverage 1:1: alias acceptance (`:167`), parser validity
>     WITHOUT root registration (`:181`), returned-state rendering
>     (`:207`), exact typed wire requests for pause+resume (`:225`),
>     RBAC-403 nonzero + NEVER renders success (`:256`), transport
>     failure nonzero + never renders success (`:284`). ALL written,
>     NOT executed; no compilation/tests/clippy/fmt run (report
>     `:4`). Scope claim: ONLY `prebuilds.rs` + report touched —
>     ledger consistent (file is untracked/new; every other modified
>     CLI file attributes to gates 75/85). **Exact post-gate-85
>     registration handoff documented at report `:84`; required
>     later validation (report `:138-141`): `cargo test -p
>     libredev-cli --lib prebuilds`; `cargo test -p libredev-client
>     --test prebuild_authorization_contracts`; `cargo test -p
>     libredev-cli --test cli --test honesty`; `cargo check -p
>     libredev-cli` (+ clippy/fmt), to be run BY the queued
>     integration lane after it registers module+command.** Expected
>     surface CLI-ONLY: zero server route/migration/OpenAPI schema
>     change. Joint review owed with gate-51 prebuild invalidation/
>     reconciliation behavior + gate-85 registration patterns:
>     existing server semantics and nonzero RBAC/transport outcomes
>     MUST be preserved. Unregistered state INTENTIONAL — not a
>     gap.**
> 92. **External workspaces CLI (ACTIVE lane, write-only, qwen;
>     report `external-workspaces-cli.md` PENDING)** — NEW
>     intentionally UNREGISTERED `cli/src/external_workspaces.rs`:
>     external-workspaces create/agent-instructions/list/ls using
>     GATE-75 organization-safe resolvers, latest-build
>     external-agent resources and the existing credential method.
>     Preserve token-vs-instance-identity output, root/child
>     ambiguity, existence hiding, sensitive-output handling, bounded
>     keyset listing with honest truncation OR a reviewed server-
>     filter handoff. FORBIDDEN: cli/lib.rs/cli/cli.rs (gate 85),
>     client/lib.rs, gate-75 resolver files, server files —
>     registration QUEUED to gate 94 after gate 85. Wire/create/list/
>     instructions/root-child/list-bound/secret tests. Tests written,
>     NOT compiled.
>     **UPDATE 16:59 — REPORT FILED: **DOMAIN COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     REGISTRATION ASSIGNED TO ACTIVE GATE 94** (`external-
>     workspaces-cli.md`, 218 lines); independently verified:** NEW
>     intentionally UNREGISTERED `cli/src/external_workspaces.rs`
>     (**2,037 lines + 22 inline tests COUNTED**; ledger: zero refs
>     in `cli/lib.rs`/`cli/cli.rs`; only this module + report new,
>     no existing files edited) — clap args + standalone
>     `command()`/`parse_from` grammar seam mirroring prebuilds;
>     `CredentialsApi` seam (`:224`) over the EXISTING typed
>     `Client::external_agent_credentials` (`:23/:221` — lane must
>     not grow the client). create: gate-75 template resolution →
>     ordinary `POST /workspaces` → shared build-wait → canonical
>     workspace re-read → install instructions for every ROOT
>     external agent; `--no-wait` prints the pointer WITHOUT
>     credential calls (token exists only post-apply); non-external
>     templates fail honestly AFTER build (no API precheck exists).
>     agent-instructions: `[owner/]workspace[.agent]`; child agents
>     refused, root/child collisions + multi-root ambiguity REFUSED
>     NEVER guessed; canonical wire spelling travels to the
>     credentials route. list: bounded keyset scan `limit=200`
>     (`LIST_PAGE_SIZE :69`) with HARD 5-page ceiling
>     (`MAX_LIST_PAGES :74`) + client-side filter on
>     `latest_build.has_external_agent` OR resource kind
>     `libredev_external_agent`/`coder_external_agent` bridge
>     (`:65`), never an unbounded crawl; completion vs truncation
>     honest via `truncated`/`next_cursor` + stderr `--after` cursor
>     warning naming the pending `has_external_agent=true` server-
>     filter handoff (`:31`); empty complete list nudges create on
>     stderr; denials surface VERBATIM, never as truncation/empty.
>     Secrets: tokens reach stdout ONLY in explicitly requested
>     instruction output; text mode adds the 'treat them like
>     passwords' stderr note ONLY for token answers (verified `:1354`
>     assert), identity answers get no false warning, JSON no note;
>     JSON preserves server key discipline (token answer WITHOUT
>     identity_provider, identity answer WITHOUT agent_token, +
>     workspace/agent/auth_type token|instance_identity; both/neither
>     keys = contract violation); credential errors carry only
>     workspace/agent/status, 404 fixed existence-hiding message,
>     bodies NEVER reflected; the instruction deliberately has NO
>     Debug and client Debug redacts command/token. **REPORT
>     WATCH-ITEM → GATE 96 (report `:150-153`): gate-75
>     resolution.rs tests use `error.downcast_ref::<ClientError>()`
>     on resolve_workspace_id errors, but anyhow's downcast_ref
>     matches the OUTER boxed type only — gate-92 equivalents search
>     `error.chain()` (`Failed` is `#[error(transparent)]`,
>     ClientError travels as source). Ledger refinement: the 2
>     `downcast_ref::<ClientError>` sites are in `src/resolution.rs`
>     UNIT TESTS (cli/tests/resolution.rs has ZERO) — TEST-CODE risk
>     to verify statically, NOT a proven production bug.**
>     Registration handoff → ACTIVE GATE 94 (verbatim): `mod
>     external_workspaces;` after experiments in cli/lib.rs;
>     top-level `ExternalWorkspaces(Box<ExternalWorkspacesArgs>)` in
>     cli/cli.rs; dispatch
>     `external_workspaces::run(args.action,&cp,&ctx,out,err).await`
>     — NO other plumbing (module uses existing public/pub(crate)
>     helpers). Separate reviewed server `has_external_agent=true`
>     filter handoff remains UNASSIGNED — gate 94 must NOT implement
>     it. Required (all NOT done by domain lane): `cargo fmt`,
>     `cargo clippy --all-targets -p libredev-cli`, `cargo test -p
>     libredev-cli`, live smokes (external-template create, token +
>     instance-identity agent-instructions, `--after` continuation
>     across the page ceiling). CLI-only surface: no server route/
>     migration/OpenAPI change. This lane ran no compile/test/format
>     and registered nothing — intentional, not a gap.**
> 93. **Template embed/open button (ACTIVE lane, write-only, nano;
>     report `template-embed-open-button.md` PENDING)** — FULL
>     frontend embed/open-button workflow: org-aware route using
>     GATE-76 `useTemplateIdentity` + existing parameter evaluator;
>     layout embed tab; manual/automatic modes with the TEST action
>     ALWAYS MANUAL (no auto-create); accessible loading/error/
>     diagnostic states; copyable Markdown + NEW LibreDev-owned SVG
>     button asset with accessible alt text; NO credentials in the
>     URL; org switching/cache identity respected. NO new API route
>     beyond static asset delivery. Owns NEW `templates/[name]/embed`
>     route/components/tests/asset + minimal layout link/report; NO
>     CLI/client/config/generated/OpenAPI/migration edits. Tests:
>     org URLs/parameters/modes/manual test/Markdown/copy/a11y/org
>     switching/no credentials. Tests written, NOT compiled.
>     **UPDATE 16:59 — REPORT FILED: **COMPLETE / REPORT
>     RECEIVED / VALIDATION PENDING, NOT CLEARED** (`template-embed-
>     open-button.md`, 73 lines); independently verified:** ALL
>     dispatched files exist — NEW `templates/[name]/embed/+page.
>     svelte`, `embed-view.svelte`, pure helpers `embed.ts`, tests
>     `embed.test.ts`/`embed-view.test.ts`/`route.test.ts`, Embed
>     tab in `templates/[name]/+layout.svelte` (verified `:26`), NEW
>     `site/static/open-in-libredev.svg` (LibreDev-owned static,
>     embed.ts `:3`). Implementation verified in-source: URLs pin
>     the RESOLVED ROW's canonical `organization_id`+`id` with
>     organization/template REQUIRED (`embed.ts:110-111`) +
>     `mode` + `param.<name>` values (prefix `:7`), mode validated
>     manual|auto (`:113-114`), no inherited destination
>     queries/fragments/origin userinfo (report `:24`); credential
>     filtering = sensitive OR ephemeral OR regex class
>     password|secret|token|apikey|… (`:40-43/:61`) + ambient
>     credential query keys stripped from Markdown (report `:25`);
>     TEST action FORCED MANUAL in the VIEW too, not just the helper
>     (`embed-view.svelte:52-54`, mode default manual `:40`) —
>     authoring route NEVER creates a workspace during Test (report
>     `:48); accessible loading/error/diagnostic states; Markdown +
>     clipboard fallback (`EmbedClipboard :35`). **No identity
>     modules touched — ledger git status shows ZERO modifications
>     to `template-identity.ts`/`.svelte.ts`/`api/queries/
>     templates.ts`; no CLI/client/generated (`types.gen.ts` clean)/
>     other active-lane files.** Surface frontend-ONLY: no new API
>     route beyond static asset delivery; no generated types/
>     OpenAPI/server/migration change; actual route/asset diff
>     remains for review. Required validation (NOT run, report
>     `:62-65`): `pnpm -C site check`/`test`/`lint`/`format:check` +
>     focused embed navigation/copy contracts. **REPORT EXPLICITLY
>     RECORDS (quote-critical, `:38-48`): destination integration of
>     `mode`/`param.*` by the gate-76 `new-workspace` page remains a
>     FOCUSED VALIDATION ITEM because that page is OUTSIDE this
>     lane's owned files — NOT a proven bug, NOT silently cleared;
>     spawned as ACTIVE GATE 97 (waits 97). Joint 75/76/77 identity
>     review + the gate-93/97 destination contract review remain
>     OPEN. Uncommitted — DO NOT commit/push under the probe.**
>     **UPDATE 17:25 — the destination caveat above is now
>     **CONFIRMED as a static integration bug and fixed in code by
>     GATE 97** (waits 97, `template-embed-destination-integration.
>     md`): gate 93's emitted `mode`/`param.*` are consumed by the
>     destination; runtime behavior still UNVALIDATED and the
>     gate-93/97 joint review stays OPEN. Gate-93 embed files
>     verified NOT re-edited by gate 97 (ledger status unchanged;
>     forced-manual Test markers intact `embed-view.svelte:12/:54`).**
> 94. **QUEUED — NOT YET DISPATCHED: workspace-operator CLI
>     integration (report `workspace-operator-cli-integration.md`
>     expected)** — dependency: ONLY after gate 85 files its final
>     report and releases `cli/cli.rs`+`cli/lib.rs`; then ONE lane may
>     register gate 91 prebuilds + gate 92 external-workspaces
>     modules/commands/dispatch ONLY, with focused tests. Do NOT
>     dispatch now; do NOT edit those files concurrently. Known
>     planned dependency — NOT a newly discovered gap.
>     **UPDATE 16:48 — dependency REFINED into two parts
>     (history preserved): part 1 SATISFIED — gate 85 REPORTED
>     REGISTRATION COMPLETE (waits 85) and releases `cli/cli.rs`+
>     `cli/lib.rs`. Part 2 OUTSTANDING, with an honest ledger
>     correction to the dispatch claim ("no gate-91/92 module files
>     exist"): at this check `cli/src/prebuilds.rs` EXISTS as an
>     UNTRACKED file with paused-reconciliation content — the gate-91
>     lane is in progress (its module remains properly UNREGISTERED:
>     zero refs in cli lib/cli) — while gate 92's
>     `external_workspaces.rs` and BOTH reports are MISSING. **Gate
>     94 STAYS QUEUED until BOTH gate-91 and gate-92 APIs/reports are
>     final; do NOT dispatch registration against missing or
>     still-changing modules; intentional unregistered states are not
>     gaps.** Gate 95 remains separately queued on gate 86.**
>     **UPDATE 16:52 — part-2 progress: gate 91 is now
>     FINAL (waits 91, unregistered module + documented registration
>     handoff). Honest ledger update to the dispatch wording ("gate
>     92 module/report remains outstanding"): at this check
>     `cli/src/external_workspaces.rs` EXISTS as an UNTRACKED file —
>     the gate-92 lane is IN PROGRESS (module properly unregistered)
>     — while its report is still MISSING. **Gate 94 STAYS QUEUED
>     until gate 92's API/report are FINAL; no registration against
>     missing/churning APIs; gate 91's intentional unregistered state
>     is NOT a gap.** Gate 95 remains independently queued on gate
>     86.**
>     **UPDATE 16:59 — **DEPENDENCY SATISFIED — GATE 94 IS
>     NOW ACTIVE** (history preserved): part 1 — gate 85 filed
>     REGISTRATION COMPLETE (waits 85) and released `cli/cli.rs`+
>     `cli/lib.rs`; part 2 — gates 91 AND 92 are now FINAL (waits 91/
>     92, both modules + reports). **Owner LIMITED to
>     `crates/libredev-cli/src/lib.rs` + `cli/cli.rs` for the EXACT
>     registrations in waits 91/92 (prebuilds module+command+dispatch;
>     `mod external_workspaces;` after experiments +
>     `ExternalWorkspaces(Box<ExternalWorkspacesArgs>)` +
>     `external_workspaces::run(...)` dispatch); NO domain-module
>     edits, NO `resolution.rs` edits (test-only gate 96 owns those
>     assertions), NO unnecessary `client/lib.rs` edit; the separate
>     server `has_external_agent=true` filter stays UNASSIGNED — gate
>     94 must not implement it; focused registration/dispatch tests;
>     expected report `reports/workspace-operator-cli-integration.md`
>     + the documented post-registration CLI test/check/clippy/fmt
>     matrix. Intentional unregistered states were the planned
>     pattern — not gaps.**
>     **UPDATE 17:06 — REPORT FILED: **REGISTRATION
>     COMPLETE / REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     ZERO API BLOCKERS** (`workspace-operator-cli-integration.md`,
>     158 lines); independently verified:** `cli/cli.rs` gains BOTH
>     root variants directly after `Experiments` (`:158`):
>     `ExternalWorkspaces(Box<crate::external_workspaces::
>     ExternalWorkspacesArgs>)` with doc 'Workspaces whose agents run
>     on external machines' (`:159-160`) and `Prebuilds(crate::
>     prebuilds::PrebuildsArgs)` with `#[command(visible_alias =
>     "prebuild")]` + doc 'Manage deployment-wide prebuild
>     reconciliation' (`:162-163`) — verbatim per the gates 91/92
>     handoffs. `cli/lib.rs`: `pub mod external_workspaces;` (`:16`,
>     alphabetically after experiments) + `pub mod prebuilds;`
>     (`:22`); dispatch arms verified IN-TREE (`:1147-1154`)
>     verbatim — `external_workspaces::run(args.action, &cp, &ctx,
>     out, err)` and prebuilds building a Client via
>     require_url/require_token then `prebuilds::execute(args,
>     &client, out, err)` returning `Ok(..)`. **Deliberate visibility
>     recorded: `pub mod external_workspaces` (not private `mod`) —
>     matches the uniformly-public module list and avoids
>     private-in-public since the public Command variant names the
>     args type; the gate-92 handoff explicitly allowed 'or pub mod
>     matching surrounding style'; test visibility markers aligned.**
>     NEW `tests/gate94_cli_registration.rs` — **23 test fns
>     COUNTED** (exact match to report) in gate-85 style: clap
>     variants/aliases/help goldens, command-tree debug_assert, usage
>     errors never defaulting, dispatch-arm purity via source
>     extraction, missing URL/token handled with wiremock-verified
>     ZERO traffic, exact prebuild `{"paused": bool}` bodies +
>     returned-state rendering + 403 shape, external create/list/
>     agent-instructions sequences THROUGH THE REGISTERED ARMS,
>     five-page truncation + `--after` continuity, root/child
>     ambiguity, token-vs-identity output, credential-body non-
>     reflection, module/client-registration invariants; NO domain
>     fakes re-implemented — wiremock drives root execute. Report
>     `§6:126-128` 'No blockers. Both handoffs applied verbatim' —
>     both `prebuilds::execute` and `external_workspaces::run`
>     existed exactly as handed off. **§6 watch-items (`:134`)
>     CROSS-LINKED TO GATE 96 (waits 96, report `resolution-error-
>     downcast-tests.md`): static inspection CONFIRMED the test-code
>     bug; both direct downcast assertions replaced with explicit
>     outer `WorkspaceResolutionError` checks + `ClientError`
>     matching through `error.chain()`; 404-fallback/non-404/no-retry
>     assertions preserved; test-only `SessionStore` import restored;
>     Context builder verified to carry all 14 current fields — no
>     production change. Watch-items are STATICALLY ADDRESSED, not
>     open production defects; the compiler/test verdict remains
>     required.** Ledger attribution: resolution.rs's downcast diff
>     is gate 96's (test imports/assertions only); `client/lib.rs`
>     diff remains the 7-line gate-75 hunk ⇒ gate 94 untouched it.
>     Required validation (NONE run): `cargo check -p libredev-cli
>     --all-targets`; `cargo test -p libredev-cli --test
>     gate94_cli_registration`; `cargo test -p libredev-cli --test
>     cli --test honesty`; then each domain report's full matrix +
>     focused smokes. **CLI-only surface: zero new server route/
>     migration/OpenAPI schema change; generated artifacts + client
>     registration untouched. The reviewed `has_external_agent=true`
>     server-filter handoff remains SEPARATE AND UNASSIGNED — gate 94
>     did not implement it. Joint 75/76/77 organization-resolution
>     review, gate-91/92 domain behavior review and gate-96 test-fix
>     review remain OPEN until all tests execute green. Nothing
>     compiled/tested/clippy-checked/formatted/generated/committed/
>     pushed; all work uncommitted atop pushed 8f01e5a — DO NOT
>     commit/push under the probe. Gate 94 now RELEASES
>     `cli/cli.rs`+`cli/lib.rs`; no further CLI registrations are
>     assigned (optional CLI-flag handoffs stay for later explicitly
>     directed lanes).**
> 95. **QUEUED — NOT YET DISPATCHED: deployment-security config
>     integration (report `deployment-security-config-integration.md`
>     expected)** — dependency: ONLY after gate 86 files its final
>     report and releases `libredev-config/src/lib.rs`; then ONE lane
>     may add config fields/validation + ESSENTIAL boot/provider/
>     pool/transport/middleware registration for gates 87/88/89/90
>     ONLY, WITHOUT editing their domain modules. Do NOT dispatch now;
>     do NOT edit config lib.rs/boot.rs concurrently. Known planned
>     dependency — NOT a newly discovered gap.
>     **UPDATE 16:55 — domain inputs progressing: gate 90
>     FINALIZED (waits 90 — middleware `csp.rs` complete, its report
>     handoff re-addressed HERE from gates 85/86, since 85 is
>     complete and 86 is active); **gates 87/88/89 remain
>     OUTSTANDING**. Blocking dependency unchanged: gate 86 has
>     LANDED migration 0061 but its FINAL report is still PENDING, so
>     `libredev-config/src/lib.rs` is NOT released — **gate 95 STAYS
>     QUEUED** until gate 86 files and 87/88/89 are final; no
>     config/boot registration against churning modules; the
>     intentional handoffs are not gaps. Gate 94 remains
>     independently queued on gate 92.**
>     **UPDATE 16:59 — gate 88 now FINALIZED as a second
>     domain input (waits 88; handoff addressed HERE, not active gate
>     86); gates 87/89 remain OUTSTANDING and gate 86's final report
>     is still PENDING so `libredev-config/src/lib.rs` is NOT
>     released — **gate 95 STAYS QUEUED** until gate 86 files AND
>     87/88/89 are final. (Gate 94 separately went ACTIVE above —
>     that lane's queue dependency is resolved.)**
>     **UPDATE 17:00 — gate 87 now FINALIZED as the THIRD
>     domain input (waits 87; its report addressed gate 86 —
>     re-issued HERE; config lib.rs cites `:4795-4797` +
>     flow_cookie_key requirement, all verified). **ONLY gate 89's
>     SMTP domain report remains OUTSTANDING, AND gate 86's final
>     report is still PENDING so `libredev-config/src/lib.rs` is NOT
>     released — gate 95 STAYS QUEUED on BOTH conditions.** (Gates
>     94/96/97 remain ACTIVE independently.)**
>     **UPDATE 17:06 — **DEPENDENCY SATISFIED — GATE 95 IS
>     NOW ACTIVE** (history preserved; BOTH prior conditions verified
>     closed at this check): (a) gate 86 REPORTED COMPLETE (waits 86)
>     and RELEASED `libredev-config/src/lib.rs`; (b) ALL gate 87-90
>     domain modules+reports exist — 87/88/90 as recorded, and gate
>     89's report NOW FILED (`smtp-client-certificate-authentication.
>     md`, 149 lines) with its domain files verified present:
>     `libredev-notify/src/mtls.rs` (+ `mtls/tests.rs`, **7 test fns
>     COUNTED**), `transports.rs`, lib.rs exports, no Cargo.toml
>     change needed — **detailed waits-89 integration record follows
>     on its own dispatch; activation here rests on file existence +
>     report presence, not on a full claim audit.** Owner: config
>     lib.rs/config tests + ESSENTIAL boot/composition registration —
>     OIDC constructor, router/CSP extension, SMTP call sites,
>     `db/pool.rs` SQLx adapter ONLY (not `aws_iam.rs`),
>     `users/email_change.rs` SMTP identity call site, focused tests;
>     expected report `deployment-security-config-integration.md`.
>     **FORBIDDEN domain modules: `oidc/pki.rs`, `db/aws_iam.rs`,
>     `notify/mtls.rs`, `middleware/csp.rs`.** Gate 94 owns the CLI
>     files; gate 95 does NOT edit `client/lib.rs`; optional CLI-flag
>     handoffs stay for later explicitly directed lanes. Registration
>     contracts per domain reports: OIDC `client_key_file`/
>     `client_cert_file`/`assertion_subject`/`assertion_kid`/
>     `assertion_x5t`/`assertion_lifetime_secs` + MANDATORY explicit
>     `flow_cookie_key`; RDS `authentication_mode`/`aws_region` +
>     refreshing SQLx adapter (validate_bounds, fresh per-attempt
>     options); SMTP `client_cert_file`/`client_key_file` + boot +
>     verified-email identity selection; `HttpConfig
>     additional_csp_policy` + boot validation + outer extension
>     projection. **Preserve the gate-86 latch (authn middleware) and
>     gate-82/84 boot wiring.** Expected: additive config/DTO content
>     + internal provider/pool/TLS/CSP behavior, NO new public route/
>     migration; final handler/registry/drift probe decides the exact
>     delta.**
>     **UPDATE 17:09 — activation commitment HONORED: the
>     promised detailed waits-89 integration is now RECORDED (waits
>     89 — DOMAIN COMPLETE, report formally received, config/boot/
>     verified-email handoff owned by THIS lane). Gate 95 now holds
>     **ALL FOUR domain inputs FINAL (87 OIDC PKI, 88 RDS IAM, 89
>     SMTP mTLS, 90 CSP) with gate 86's config release — NO
>     domain-report dependency remains.** Registration scope
>     explicitly includes gate 89: `SmtpConfig.client_cert_file`/
>     `client_key_file` + env bindings + both-or-neither validation +
>     no-key-material-in-output, boot `boot.rs:625-642` and
>     `users/email_change.rs:521-536` channel construction per the
>     waits-89 contract, and the audit of every other
>     `SmtpChannel::new`. Expected integration surface: additive
>     config content + internal SMTP/TLS behavior, NO new public
>     route/migration; final handler/registry/drift probe + boot/
>     verified-email tests remain open; joint review vs gate-66
>     verified-email + gate-84 notification experiments owed.**
>     **UPDATE 17:24 — REPORT FILED: **REGISTRATION COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED — ALL FOUR
>     CONFIG INTEGRATIONS DONE, ZERO DOMAIN-REPORT DEPENDENCIES
>     REMAIN** (`deployment-security-config-integration.md`, 216
>     lines); independently verified:** **Final read-back reviewed
>     cross-crate API assumptions and fixed 3 defects — read-back
>     fixes, NOT compiler validation:** (1) `oidc/handlers.rs`
>     dangling `match` prefix on the `AssertionParams` struct literal
>     removed (ledger now reads a clean literal `:212`) and the
>     PEM-read closure de-lifted to `.and_then(read_pem)` (`:181/
>     :195`); (2) `libredev-config/tests/deployment_security_config.
>     rs` unused `PostgresConfig` import dropped (ledger: ZERO
>     PostgresConfig refs); (3) `db/src/pool.rs` test tuple
>     destructuring + stray `server.abort()` aligned (2 abort()
>     sites). **Confirmed seams verified in-tree:**
>     `Pool::close_event` over `sqlx::__rt::timeout` is the SAME
>     seam the idle reaper uses (`idle_reaper.rs:90`); presigned
>     epoch arithmetic independently recomputed (2026-01-01T12:00:
>     00Z+900s = **1767269700 — matches**). **Deliverables verified:**
>     config `lib.rs` (43 refs across the four registrations;
>     binding `http-additional-csp-policy :2550`; `flag_names()
>     :4078`; report `:55-56`: no CLI file edited — flags derive
>     automatically) + `tests/deployment_security_config.rs` (16
>     test attrs); `pool.rs` `SqlxPgConnectionFactory :335`,
>     `ConnectorError::Sqlx :383`, `set_connect_options :361/:408`,
>     `connect_refreshing :427` (22 test attrs incl. prior gate-88
>     in-module tests — per-lane counts not separable, compiler has
>     final word) + lib.rs exports; `boot.rs` CSP parse/refusal via
>     `AdditiveCspPolicy::new :454` (never log-and-continue), SMTP
>     pair `from_optional_files :682` + `new_with_client_identity
>     :691`, `connect_pool` mode branch + `aws_iam_pool_setup
>     :1236/:1245`, `AwsCliRdsTokenSigner :1319-1321` (fixed `aws`
>     binary; **unregistered LIBREDEV_* override REFUSES BOOT —
>     do not weaken**), boot tests present (19 attrs total,
>     attribution mixed with earlier in-module tests); `lib.rs
>     AppState::csp_additions :317/:468` + `router.rs :79/:137`
>     conditional Extension mirroring HSTS; `tests/
>     deployment_security_registration.rs` (2 tests) pins
>     **byte-identical baseline CSP at `/healthz` behind
>     security_headers** (`:5/:14/:22-24`); `oidc/handlers.rs`
>     credential-matrix selection + flow-cookie-key guard 'routes
>     not mounted' (`:167-177`); `users/email_change.rs:540/:549`
>     SAME SMTP identity seam as boot. **LEDGER DISCREPANCY
>     RECORDED HONESTLY (report `:173` claims `middleware/timeouts.
>     rs` 'two existing test literals gained `..HttpConfig::
>     default()`'): the tree shows exactly ONE spread (resolved
>     literal `:900-904`); the second literal (`:909-912`) has NONE
>     — overcount or reverted edit; compiler has final word.
>     Likewise the dispatched 'three new test files' maps to only
>     TWO standalone new files (config + registration — report
>     carries no third filename; remaining new tests are in-module
>     boot/pool; NOT inventing a name).** **Explicit status: NO
>     compilation/tests/generation/migrations/commit/push; all
>     requires `cargo check`/`cargo test`/clippy before merge —
>     notably ConnectorError derive relaxation, connect_refreshing
>     borrow patterns and the new test files.** Expected surface:
>     additive config/DTO content + internal provider/pool/TLS/CSP
>     behavior, NO new public route/migration; final handler/
>     registry/machine drift probe + all domain/boot/pool/support-
>     bundle tests remain open. Joint reviews owed: gate-66
>     verified email, gate-84 notification experiments, gate-86
>     connection policies (latch + boot wiring PRESERVED — ledger:
>     latch still syncs in authn middleware), gate-47/65 security
>     middleware. **CLI-OWNERSHIP CORRECTION: report `:55` says the
>     'gate-94 CLI surface' picks flags up — STALE: gate 94's
>     assignment was prebuilds/external-workspaces only and is
>     COMPLETE (waits 94, which itself released cli files with
>     'optional CLI-flag handoffs stay for later explicitly directed
>     lanes'); that later lane is now ACTIVE GATE 98 (waits 98).
>     Uncommitted — DO NOT commit/push under the probe.**
> 96. **Resolution-error downcast test review (ACTIVE lane,
>     write-only, test-only; report `resolution-error-downcast-
>     tests.md` expected)** — spawned from the gate-92 watch-item
>     (waits 92; report `:150-153`). **Owner LIMITED to the
>     `resolution.rs` TEST module/assertions/test-builders + its
>     report.** Statically determine whether the 2 ledger-verified
>     `downcast_ref::<ClientError>()` sites (in `src/resolution.rs`
>     unit tests; cli/tests/resolution.rs has ZERO — refinement
>     recorded at waits 92) can see the transparent `ClientError`
>     SOURCE or only the outer boxed `WorkspaceResolutionError`. If
>     CONFIRMED: preserve the outer checks and ADD `error.chain()`
>     searches for `ClientError` — without weakening coverage or
>     changing ANY production resolver logic. If NOT confirmed:
>     document the evidence and make no change. Also recheck the
>     Context test-builder fields; any PRODUCTION change is handed
>     off, NOT edited here. Fence: gate 94 must not edit
>     resolution.rs; gate 96 must not edit registration/domain files.
>     Required later: `cargo test -p libredev-cli resolution` + full
>     CLI suite. **Do NOT characterize this as a proven production
>     bug, and do NOT claim tests ran.**
>     **UPDATE 17:06 — REPORT FILED: **CONFIRMED
>     TEST-CODE FIX / REPORT RECEIVED / VALIDATION PENDING, NOT
>     CLEARED** (`resolution-error-downcast-tests.md`, 86 lines);
>     independently verified:** both former direct-downcast sites are
>     NOW the prescribed pattern — ledger reads show ZERO direct
>     `anyhow::Error::downcast_ref::<ClientError>` on the outer error
>     remaining; the 2 remaining textual hits are INSIDE
>     `error.chain()` iteration (`resolution.rs:727 filter_map`,
>     `:756 find_map`) over the transparent `Failed(ClientError)`
>     source; outer `downcast_ref::<WorkspaceResolutionError>()`
>     checks PRESERVED (`:721` etc.) alongside the chain matches
>     (`ClientError::Api{status:404,..}` preserved-404 case;
>     401/403/500 non-404 case) with the existing request-sequence
>     proofs intact (digit-leading id ⇒ no name retry; legal-name
>     case ⇒ 404 fallback; one-request/no-retry asserts). `Cargo.lock`
>     pins anyhow 1.0.105 (verified) — matching the report's
>     object-downcast rationale (outer TypeId only; source-chain
>     recursion is context-representation, not arbitrary source).
>     Test-only `crate::session::SessionStore` import restored
>     (`:358/:372`) for the Context builder `store` field. **Context
>     builder verified field-by-field against `Context` in
>     `cli/lib.rs`: all 14 current fields present (url, token,
>     token_from_store, stored_token_url, refused_stored_token,
>     organization, headers, proxy_headers, header_command,
>     global_config_dir, store, verbose, no_open, force_tty) — no
>     missing/extra ⇒ NO production change or handoff required**;
>     mirrored builder in `external_workspaces.rs` has the same set
>     and was NOT edited. Scope: ONLY resolution.rs test imports/
>     assertions + report; pre-existing uncommitted resolution.rs
>     changes (gate 75/94-adjacent) left intact. NO production
>     resolver behavior changed; no commits/pushes. Required later
>     (NOT run): `cargo test -p libredev-cli resolution` + full CLI
>     suite to confirm real anyhow downcast/source behavior + builder
>     compilation. **Joint 75/94 review remains OPEN until those
>     execute. This is a CONFIRMED TEST-CODE bug — not a production
>     bug — and no test has run.**
>     **UPDATE 17:06 — cross-linked: gate 94's report §6
>     (`workspace-operator-cli-integration.md :134`) inherits the
>     downcast + Context-builder watch-items and now cites THIS
>     lane's static confirmation (waits 96): statically addressed,
>     pending the real compiler/test verdict; gate 94 correctly
>     made NO resolution.rs edits (ledger: the resolution.rs
>     downcast diff is this lane's test-only change).**
> 97. **Embed destination integration review (ACTIVE lane,
>     write-only, test-focused; report `template-embed-destination-
>     integration.md` expected)** — spawned from gate 93's own
>     handoff (waits 93; gate-93 report `:38-48`). **Owner LIMITED
>     to `site/src/routes/(app)/templates/[name]/new-workspace/
>     +page.svelte`, directly related DESTINATION tests, and its
>     report.** Must statically inspect: actual gate-93 URLs/
>     Markdown vs the destination's `mode`/`param.*` consumption;
>     gate-76 org/template IDENTITY handling (org+id pinned URLs
>     must drive the strict lookup, not name fallback); live
>     parameter diagnostics; manual/automatic semantics incl.
>     FORCED-MANUAL Test = no auto-create anywhere; org switching/
>     cache identity; credential NON-embedding end to end. Make ONLY
>     a minimal STATICALLY CONFIRMED destination fix; otherwise
>     document evidence/no change. FORBIDDEN: gate-93 embed files,
>     gate-76 identity modules, CLI/client/config/generated/OpenAPI/
>     authz-core/boot/migrations, other active lanes. Tests for
>     mode/param mapping, NO mutation on forced-manual test,
>     explicit-user automatic action, malformed/ambiguous params,
>     org switching, credential filtering — WRITTEN, NOT compiled.
>     Required later: `pnpm -C site check`/`test`/`lint`/
>     `format:check` + focused embed navigation/copy contracts.
>     **Joint 75/76/77 identity review and the gate-93/97
>     destination contract review remain OPEN. Do not claim the
>     destination gap is a proven bug or that any test ran.**
>     **UPDATE 17:25 — REPORT FILED: **CONFIRMED STATIC
>     INTEGRATION BUG FIXED IN CODE / REPORT RECEIVED / VALIDATION
>     PENDING, NOT CLEARED — RUNTIME BEHAVIOR STILL UNVALIDATED**
>     (`template-embed-destination-integration.md`, 90 lines);
>     independently verified:** **CLASSIFICATION UPGRADED honestly:
>     gate 93 emitted `mode`/`param.*` but the destination
>     previously IGNORED them — a confirmed static integration bug,
>     no longer a mere review caveat; NO runtime validation is
>     claimed.** Destination now parses `param.*` (prefix slice
>     `+page.svelte:115-117`, gate-93 contract comment `:58`) with
>     validation + safe prefill + live diagnostics; duplicate param
>     keys skipped via processed-set guard (`:115`); credential-like
>     names REFUSED with 'not accepted in destination URLs'
>     (`:61-64/:135-138` — regex mirrors gate 93's); sensitive/
>     ephemeral/credential values NEVER read from URLs (`:150/
>     :166-169`). **Gate-76 identity + cache isolation PRESERVED:
>     strict organization-scoped exactly-one lookup rejecting
>     ID-pin mismatch (report `:27`), cache key carries org + ID pin
>     (`:28`), 403/404 keep behavior (`:216`); destination state
>     RESETS on template/version change (`$effect :373` clears
>     evaluated/validationErrors/evaluationError/evaluating/
>     evaluatorRef).** Manual mode retains the reviewable creation
>     form; **automatic mode now requires an explicit CONFIRM AND
>     CREATE action — `confirmAutomaticCreate :552` with the code's
>     own comment 'never by an effect or by parameter evaluation'
>     (`:554`) + `automatic-create-confirmation` panel (`:672`);
>     evaluation/navigation CANNOT create.** Automatic links without
>     `name` get a reviewable generated `workspace-<suffix>` name
>     SHOWN BEFORE confirmation; explicit `name` honored; invalid
>     supplied names not usable (report `:41`). Embed Test remains
>     forced-manual with no authoring-route create mutation;
>     accessible loading/error/empty/diagnostic states preserved.
>     **Files verified: `new-workspace/+page.svelte` M (gate 97's
>     domain edit, authorized here); NEW `new-workspace/route.test.
>     ts` (154 lines); report. NOTHING else — gate-93 embed dir and
>     identity modules untouched.** No compilation/tests/lint/
>     formatting/commits/pushes by any lane; focused tests WRITTEN,
>     UNEXECUTED, and **several are SOURCE-CONTRACT assertions, NOT
>     browser/network proof**. Required later: `pnpm -C site check`/
>     `test`/`lint`/`format:check` + focused embed navigation,
>     mutation, organization-switching, credential-filtering and
>     clipboard/copy contracts. Expected surface frontend-ONLY on
>     the existing route; gate-93 static SVG asset delivery
>     unchanged; no new API route/schema/migration. **Joint 93/97
>     destination contract review + joint 75/76/77 organization-
>     identity review STAY OPEN until runtime tests execute green —
>     DO NOT mark the family cleared on source-contract assertions
>     alone. Uncommitted — DO NOT commit/push under the probe.**
> 98. **Security-config CLI help-surface integration (ACTIVE lane,
>     write-only; report `security-config-cli-help.md` expected)** —
>     spawned by the stale CLI-ownership note in gate 95's report
>     (`:55`: 'the gate-94 CLI surface picks the flag names up
>     automatically from `flag_names()`'). **Correction: gate 94's
>     assignment was ONLY prebuilds/external-workspaces and is
>     COMPLETE** (waits 94) — it never covered these security flags;
>     this is the 'later explicitly directed lane' gate 94's record
>     anticipated. **Owner LIMITED to `crates/libredev-cli/src/cli.
>     rs` + `cli/lib.rs`** for required help/dispatch exposure,
>     focused tests and the report. Must inspect `flag_names()`
>     (verified `libredev-config/src/lib.rs:4078`) + domain
>     contracts and add ONLY REQUIRED flags — explicit CSP
>     `--http-additional-csp-policy` (binding verified `:2550`);
>     SMTP/PKI/RDS flags ONLY where contracts require. **Must
>     AVOID duplicating gate-85/94 commands; NEVER expose private
>     keys/RDS tokens/PEM contents.** FORBIDDEN: domain/config/boot/
>     pool/notify/middleware edits; no unnecessary `client/lib.rs`
>     edit. Expected CLI-only surface: zero new server route/
>     migration/OpenAPI schema change. **Gate 97 destination review
>     remains independently ACTIVE.**
>     **UPDATE 17:33 — REPORT FILED: **COMPLETE WITH
>     JUSTIFIED NO-CODE-CHANGE / REPORT RECEIVED / VALIDATION
>     PENDING, NOT CLEARED** (`security-config-cli-help.md`, 183
>     lines); independently verified:** **Decision: NO cli.rs/
>     lib.rs change — inventory-driven help.** Ledger proofs: cli/
>     lib.rs contain ZERO of the eleven canonical security flag/
>     env strings (grep 0/0) ⇒ nothing hardcoded; `flag_names()`
>     fold verified at `cli.rs:186/:246/:276/:318` (augment_args/
>     from_arg_matches/to_flags seam, single `loader.flags(args.
>     to_flags())` path), env fallback lives in config OVERRIDES;
>     gate-95 registered every option as a regular binding
>     (`read_file: false`) so flag_names()/env_var_names() expose
>     each end-to-end — adding static Args WOULD duplicate and trip
>     clap's duplicate-id debug_assert. **cli.rs+lib.rs working-tree
>     diffs = +41/-0 + +157/-16 = +198/-16 EXACTLY as claimed,
>     pre-released gate-85/94 content byte-identical to received;
>     ZERO csp refs in cli sources (case-insensitive grep 0/0) ⇒
>     verbatim-forward claim holds; all 11 canonical flag strings
>     present in config `lib.rs` (11 matches).** Exposed table
>     recorded (flag→env→TOML, all via existing machinery):
>     `--http-additional-csp-policy`→..._HTTP_ADDITIONAL_CSP_POLICY
>     →http.additional_csp_policy; `--postgres-authentication-mode`
>     /`--postgres-aws-region`; `--oidc-client-key-file`/`--oidc-
>     client-cert-file`/`--oidc-assertion-subject`/`-kid`/`-x5t`/
>     `-lifetime-secs`; `--smtp-client-cert-file`/`--smtp-client-
>     key-file` — paths only, no inline PEM/token options invented.
>     Per-domain: CSP = existing parse_strings comma-list at
>     canonical key, empty default, boot sole composition/validation
>     point, unknown flag/env/TOML refusals preserved (clap usage 2;
>     engine UnknownFlag/UnknownEnvVar); SMTP half-pair refusal is
>     gate-95 validate territory (exit 1 naming both keys, no
>     stdout, before boot); tests pin no near-miss flags + plain
>     path binding (nonexistent paths load through --write-config —
>     neither CLI nor loader reads contents at this layer; boot
>     does). Preservation re-pinned: gate-85 verbs + hidden
>     migrate/healthcheck + hidden root migrate + gate-94 groups +
>     default-no-flag behavior + usage-2/handled-1 idioms; PEM/
>     keys/RDS tokens appear NOWHERE in help/provenance/rendered
>     config (--debug-options names inputs, never values).
>     **NEW file `tests/gate98_security_config_help.rs` (735 lines)
>     — COUNT DISCREPANCY PINNED, NOT RESOLVED: dispatch stated 13
>     focused tests; ledger counts **15 REAL test attrs** (verified
>     none are commented-out) spanning the 13 claimed AREAS
>     (inventory/help/parsing/env-fallback/defaults/handled-errors/
>     non-disclosure/source-invariants/gate-85-94-trees); the report
>     itself states NO count; compiler/test run has final word.**
>     Support-bundle wiring status verified: `support_bundle.rs`
>     has ZERO `SupportBundleMetadata` refs ⇒ the RDS report
>     diagnostics handoff is honestly OUT OF SCOPE, NOT wired and
>     NOT regressed by gate 98 — spawned as ACTIVE GATE 99 (waits
>     99). Required validation (NONE run): `cargo check -p
>     libredev-cli --all-targets`; `cargo test -p libredev-cli`;
>     `cargo clippy -p libredev-cli --all-targets`; `cargo fmt --all
>     -- --check`; plus `server --help` smokes (eleven flags as
>     `--<flag> <VALUE>`, gate-85 verbs visible, migrate/healthcheck
>     hidden) and `server --debug-options` eleven FLAG/ENV rows at
>     default source. Expected CLI-only surface, zero new route/
>     migration/OpenAPI change; bare <VALUE> placeholders kept
>     (per-flag docs = surface-wide, not invented here). Nothing
>     compiled/tested/generated/committed/pushed; uncommitted atop
>     pushed 8f01e5a — DO NOT commit/push under the probe.**
> 99. **RDS support-bundle diagnostics integration (ACTIVE lane,
>     write-only; report `rds-support-bundle-diagnostics.md`
>     expected)** — realizes the waits-88/95 diagnostics handoff
>     (gate 98 verified it UNWIRED in support_bundle.rs — zero
>     SupportBundleMetadata refs; ledger confirms the 37-ref
>     whole-bundle redactor is the existing second layer). **Owner
>     LIMITED to `crates/libredev-cli/src/support_bundle.rs`,
>     `cli/diagnostics.rs` ONLY if required, directly related
>     tests/fixtures, and the report.** Wire ONLY
>     `SupportBundleMetadata` (auth-mode string + refresh-window
>     seconds) WHERE ACTUALLY AVAILABLE; NEVER serialize `RdsToken`,
>     `ConnectionCredentials::AwsIamRds`, signer/factory internals
>     or token-bearing URLs; the whole-bundle redactor stays the
>     SECOND layer; log only auth mode + safe lifecycle events. **If
>     reliable metadata is unavailable, report honest
>     unavailable/omitted or a collection issue — NEVER fabricate a
>     password/default.** No new server route preferred; otherwise a
>     precise reviewed handoff. PRESERVE: gate-84 experiment
>     entries, recursive redaction, archive bounds, denied-read
>     no-ZIP/no-summary and non-denial best-effort behavior. Tests
>     use MOCK mode+seconds metadata proving no token/request/
>     signer/factory/URL/credential in JSON/ZIP/manifest/diagnostics/
>     logs/errors/Debug, honest-unknown without synthetic password,
>     unchanged experiment entries/redaction/bounds, denied-read +
>     best-effort semantics — ALL WRITTEN, NOT COMPILED. Required
>     later: focused support_bundle/diagnostics tests + full CLI
>     test/check/clippy/fmt + bundle-content/redaction inspection.
>     Expected CLI/support-bundle CONTENT only, no new server route/
>     migration/OpenAPI schema; **joint gate-88/95/98 review remains
>     OPEN. Gate 99 should finish and report before any fresh audit
>     is launched.**
>     **UPDATE 17:44 — REPORT FILED: **COMPLETE / REPORT
>     RECEIVED / VALIDATION PENDING, NOT CLEARED — PRODUCTION
>     METADATA AVAILABILITY STILL AN EXPLICIT OPEN INTEGRATION**
>     (`rds-support-bundle-diagnostics.md`, 120 lines); independently
>     verified:** `cli/src/support_bundle.rs` (41 projection-symbol
>     refs): closed `postgres_authentication_mode_is_known` =
>     `matches!(mode, "password" | "awsiamrds")` (`:45`);
>     `pub(crate) postgres_authentication_projection` (`:56`) —
>     TEST-SEAM visibility, NOT new public CLI/server API (mirrors
>     `run_with_metadata`/`netcheck_with_metadata`); available shape
>     `{status:"available", authentication_mode, refresh_before_
>     seconds}` (mock `awsiamrds`+30 verified `:1233/:1301`, report
>     `:41`); **missing/malformed/unknown ⇒ explicit
>     `status:"unavailable"` + note, NO mode/window/password value,
>     and unknown text NOT echoed — code comment `:53` states the
>     rationale verbatim: the field is public and could otherwise be
>     turned into a token-bearing URL.** `RdsToken`/
>     `ConnectionCredentials` refs = **ZERO in both files** ⇒ no
>     forbidden serialization; recursive whole-entry/whole-manifest
>     redactor untouched as second layer. Full-archive placement:
>     `server.postgres_authentication` in existing server.json +
>     `manifest.postgres_authentication` in existing manifest
>     (existing files, additive keys); `diagnostics.rs` (22 refs)
>     netcheck JSON additive field + `postgres_authentication` table
>     row; NO signer/request/factory/token fields, NO new log
>     statements. **Honest-unavailable production path LEDGER-PROVEN
>     IN CODE COMMENTS: production `support_bundle::run`/
>     `diagnostics::netcheck` pass `None` ('production caller passes
>     None' `:49`; 'keep the production path honest until a
>     credential-free metadata source exists' `:92`) — CLI Context/
>     ControlPlane has NO runtime connector or credential-free
>     metadata source, so unavailable is reported, NEVER an
>     invented password/default; local CLI config explicitly NOT a
>     substitute.** Tests: support_bundle.rs carries 21 test attrs
>     + diagnostics.rs 15 (TOTALS — earlier gate-75/84-era in-module
>     tests included; per-lane split left to the runner); coverage
>     per report: closed JSON projection + credential-shaped-mode
>     rejection, full ZIP server.json+manifest with mock mode+
>     seconds only, unchanged experiment entries/redaction/bounds,
>     honest-unavailable without synthetic defaults, netcheck JSON/
>     table + unavailable, no token/request/signer/factory/URL/
>     credential fields incl. metadata Debug; existing denied-read
>     (no ZIP/summary) + non-denial best-effort tests PRESERVED for
>     regression. **No separate test/fixture file changed; NO new
>     server route by gate 99 (ledger: boot/meta diffs unchanged
>     from gate-95/86 attribution; zero postgres_authentication refs
>     in operations.rs ⇒ legacy no-arg JSON renderer correctly
>     OUT of ownership and UNCHANGED — separate reviewed edit by
>     owner if that path must carry the projection).** Required
>     validation (NONE run): `cargo test -p libredev-cli
>     support_bundle`; `cargo test -p libredev-cli diagnostics`;
>     `cargo test -p libredev-cli`; `cargo check -p libredev-cli
>     --all-targets`; `cargo clippy -p libredev-cli --all-targets`;
>     `cargo fmt --all -- --check` + focused bundle-content/
>     redaction inspection (server.json, manifest.json, netcheck
>     JSON/table, denied/best-effort). Expected surface CLI/
>     support-bundle content only, no new route/migration/OpenAPI
>     change. **Production available-metadata integration spawned as
>     ACTIVE GATE 100 (waits 100); final actual diff + joint gate-88/
>     95/98/99 review remain OPEN. Nothing compiled/tested/formatted/
>     generated/migrated/deployed/committed/pushed — DO NOT commit/
>     push under the probe.**
> 100. **RDS production metadata integration (ACTIVE lane,
>     write-only; report `rds-production-metadata-integration.md`
>     expected)** — realizes gate 99's honest-unavailable state
>     (waits 99: production wrappers pass None because no
>     credential-free metadata source exists at the CLI boundary).
>     **Owner: the ACTUAL server composition/control-plane boundary
>     files required by existing architecture (expected boot.rs/
>     lib.rs/router.rs/meta.rs or the existing buildinfo/
>     deployment-config projection owner), `cli/src/operations.rs`
>     legacy no-argument JSON renderer, directly related EXISTING
>     client/control-plane projection modules only if required,
>     focused tests, and the report.** Must supply credential-free
>     `SupportBundleMetadata` from the ACTUAL runtime PostgreSQL
>     mode+refresh window adopted by gate 95 via the smallest
>     compatible EXISTING authenticated transport (**prefer
>     secret-safe `/api/v1/deployment/config` or `/api/v1/buildinfo`
>     additive content**) and DOCUMENT the explicit reviewed
>     transport choice. **Local CLI config is NOT a substitute; NO
>     invented public route — if no existing route can carry the
>     value honestly, leave a precise reviewed route handoff.**
>     Project ONLY closed password/awsiamrds + ACTUAL refresh
>     seconds; unknown/malformed ⇒ unavailable note with no mode/
>     window/password and no echoed unknown text. **NEVER serialize
>     `RdsToken`/`ConnectionCredentials::AwsIamRds`/signer/request/
>     factory/token/credential objects or token-bearing URLs;
>     recursive redactor stays second layer; log only mode + safe
>     lifecycle.** Wire the gate-99 points (`server.
>     postgres_authentication`, `manifest.postgres_authentication`,
>     netcheck JSON field + table row) so production wrappers no
>     longer unconditionally pass None when authentic metadata
>     exists — available/unavailable shapes stay EXACTLY as gate 99
>     defined; `run_with_metadata`/`netcheck_with_metadata` remain
>     TEST SEAMS, not public APIs. Review the legacy operations.rs
>     no-arg renderer and update ONLY with identical redaction/
>     unavailable semantics, or document why it should NOT carry
>     metadata. PRESERVE experiment entries, recursive redaction,
>     archive bounds, denied-read no-ZIP/no-summary, non-denial
>     best-effort. Tests: available password/awsiamrds + actual
>     window, full projections, legacy parity, unavailable/
>     malformed/unknown no-echo-no-defaults, no token/request/
>     signer/factory/URL/credential fields, denied no-ZIP/summary,
>     best-effort, unchanged bounds/experiments — ALL WRITTEN, NOT
>     COMPILED. Required later: server composition/control-plane
>     tests + cli support_bundle/diagnostics/operations tests + full
>     cli test/check/clippy/fmt + bundle-content/redaction
>     inspection. Expected additive existing-route + CLI/support-
>     bundle content ONLY, no migration, no new route preferred —
>     an unavoidable new route requires explicit surface review +
>     drift probe. **Joint gate-88/95/98/99 review remains OPEN.
>     Gate 100 should finish before any fresh audit, along with the
>     active feature finder.**
>     **UPDATE 17:58 — REPORT FILED: **COMPLETE / REPORT
>     RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`rds-production-metadata-integration.md`, 166 lines);
>     independently verified:** **Transport choice verified in code:
>     `/api/v1/deployment/config` (authenticated + RBAC-gated +
>     already secret-safe) carries the metadata; `/buildinfo`
>     REJECTED because its handler has NO auth (route is a bare
>     top-level `get(buildinfo)` `router.rs:170`); NO new routes.**
>     Server: `AppState.postgres_authentication:
>     Option<libredev_db::SupportBundleMetadata>` (`lib.rs:390`,
>     default None `:503`); pure `boot.rs:1267
>     postgres_support_metadata()` uses the SAME closed
>     `PostgresAuthMode::from_str` mapping (`unwrap_or("password")`,
>     `.ok()?` ⇒ unknown ⇒ None) and reads the refresh window
>     through the connector's OWN `support_bundle_metadata()` seam
>     (`CredentialConnector::password()...` — never hardcoded),
>     installed at `:611` inside the assembly path;
>     `meta.rs:569-577` emits the two additive keys
>     `postgres.authentication_mode`/`postgres.refresh_before_
>     seconds` ONLY for closed password/awsiamrds — everything else
>     omitted, unknown text never echoed. CLI: bounded+timed
>     resolver `operations.rs:424` over the reviewed transport with
>     closed parse (`:454`), answering None on EVERY failure
>     (denial/malformed/unknown) without echoing; legacy `support()`
>     now ALWAYS sets `server.postgres_authentication` through the
>     SHARED gate-99 projection (`operations.rs:515-518` ⇒ byte-
>     parity with the ZIP path, gate-84 experiments preserved).
>     **Gate-99 ownership exception recorded and ledger-consistent:
>     gate-100 edits are WRAPPER-ONLY — `run` (`support_bundle.rs:
>     84`) resolves via `operations::postgres_authentication_
>     metadata` (`:98`) and forwards to the UNTOUCHED internal
>     `run_with_metadata` (`:102`), netcheck likewise (`:350/368`);
>     in-code comments preserve the gate-99 test-seam-not-public-API
>     status and honest-unavailable rule.** Gate 100 states the
>     gate-99 files were REWRITTEN by a parallel lane mid-session
>     and its edits RE-APPLIED against current revisions (current
>     tree shows both lanes coherently; `collect_deployment` already
>     fatalizes deployment-config 403s for archives and the tests
>     assert THAT existing behavior); the suspected latent
>     `Some(metadata)` diagnostics test defect does NOT exist in the
>     current file — no fix needed. Six edited files pass
>     `rustfmt --edition 2024` PARSING (lib.rs with module decls
>     stubbed) — **parse-only, explicitly NOT compilation/tests**;
>     ~20 new tests reported (available password/awsiamrds + actual
>     windows, seam parity, full wiring, denial/hostile no-echo,
>     no-probe-offline, bounds) — per-lane test counts remain
>     inseparable from mixed files, runner decides. **DISCOVERED
>     SEPARATE COMPILE BLOCKER (report `:154`):
>     `server/src/connection_policy.rs` — untracked (`??` verified),
>     gate-86-lane file, mid-edit, has PARSE ERRORS around its
>     `ApiError::from(...forbidden(...))` calls and WILL block
>     `cargo check -p libredev-server` until resolved; ledger
>     static paren-balance scan CONFIRMS: braces/brackets balanced,
>     parens 34 open vs 32 close, drift starting at
>     `refuse_non_browser` (`:79-99`) — NOT a gate-100 file.
>     Spawned as ACTIVE GATE 101 (waits 101).** Expected surface:
>     additive existing-route options (closed modes only) + CLI/
>     support-bundle content; no new route/migration; final drift
>     probe + joint gate-88/95/98/99/100 review OPEN. Nothing
>     compiled/tested/generated/committed/pushed — DO NOT commit/push
>     under the probe.**
> 101. **connection_policy.rs syntax-only parse
>     review/repair (ACTIVE lane, write-only; report
>     `connection-policy-parse-repair.md` expected)** — spawned by
>     gate 100's compile-blocker discovery (waits 100) on the
>     untracked, concurrently-edited gate-86-lane file. **Owner
>     LIMITED to `crates/libredev-server/src/connection_policy.rs`,
>     parse-focused tests ONLY if essential, and the report.** Treat
>     the current file/diff as POTENTIAL ACTIVE USER/CONCURRENT WORK:
>     RE-READ the latest revision before editing; do NOT overwrite
>     unrelated work or revert gate-86 browser-only/owner-role policy.
>     **Smallest SYNTAX-ONLY repairs only** — preserve deployment||
>     template browser_only enforcement, cookie-transport browser
>     pass-through, reference wording + `browser_only` validation
>     key, and disable-owner-role Connect filtering WITHOUT touching
>     owner-row floors or deny precedence; NO speculative production
>     behavior changes. **If a repair requires a semantic decision or
>     the file is actively being rewritten: STOP and document the
>     conflict/handoff instead of overwriting.** Finish by
>     re-reading the final revision + static delimiter/structure
>     review ONLY (ledger baseline for comparison: braces/brackets
>     balanced, PARENS 34/32 with drift beginning `refuse_non_
>     browser :79-99`); rustfmt parsing/type-checking/tests NOT
>     claimed. Parse-focused/source-contract tests (balanced
>     structure, preserved policy branches) WRITTEN, NOT COMPILED.
>     Required later: `cargo check -p libredev-server` + gate-86
>     `browser_only_connections_pg`/`owner_role_workspace_exec_pg`
>     suites + fmt/clippy, **compiler verdict recorded separately**.
>     Document exact parse defects, repairs, any concurrent-edit
>     conflict, and that no compilation/tests/generation/commit/push
>     occurred. **Gate 101 should finish before any fresh audit,
>     alongside gate 100's already-filed report and the active
>     feature finder.**
>     **UPDATE 18:03 — the user's new authorization (see
>     consolidated-HOLD UPDATE below) ALSO applies HERE: a follow-up
>     allows gate 101 to run `cargo check -p libredev-server --lib`
>     + gate-86 focused tests AFTER its minimal syntax repair.
>     Ledger parse baseline re-confirmed at this check: braces/
>     brackets balanced, parens 34/32, drift beginning
>     `refuse_non_browser :79-99`. **Do not start a duplicate server
>     build while this repair is active.**
>     **UPDATE 18:06 — REPORT FILED: **SYNTAX REPAIR
>     COMPLETE / REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`connection-policy-parse-repair.md`, 99 lines); independently
>     verified:** the repair added EXACTLY the two missing closing
>     parentheses in the deployment- and template-refusal
>     expressions (`:92/:99` now close with `)));`); ledger
>     delimiter scan CONFIRMS parens now **34/34** (was 34/32),
>     braces 9/9; policy preservation ledger-verified in-place —
>     reference wording 'Workspace connection refused.' both arms,
>     `DEPLOYMENT_BROWSER_ONLY_DETAIL`/`TEMPLATE_BROWSER_ONLY_
>     DETAIL`, `browser_only` validation keys ('deployment
>     setting'/'template setting'), cookie pass-through +
>     deployment||template enforcement + owner-role behavior
>     untouched. NEW `tests/connection_policy_parse_contract.rs`
>     (141 lines): static delimiter + source-contract checks for
>     browser-only/owner-role branches — **NOT executed**. Final
>     review was STATIC delimiter/structure only — **no rustfmt/
>     type-check/test success claimed**; lane ran no compilation/
>     tests/formatting/generation/commits/pushes; **no concurrent-
>     edit conflict observed** (stop-on-conflict rule satisfied).
>     Required later (user now permits): `cargo check -p
>     libredev-server`; `browser_only_connections_pg`;
>     `owner_role_workspace_exec_pg`; `connection_policy_parse_
>     contract`; fmt + clippy — **main should SCHEDULE server
>     validation AFTER gates 102/103 land their libredev-types
>     fixes, to avoid replaying the known `deployment.rs:244`
>     E0271**. Dated waits-86 cross-link preserved. Work
>     uncommitted — DO NOT commit/push under the probe.**
>     **UPDATE 18:21 — POST-REPAIR VALIDATION RESULTS
>     (lane-reported in `connection-policy-parse-repair.md` `:66-74`,
>     verified present in report): `cargo check --offline -p
>     libredev-server --lib` FAILED exit 101 BEFORE reaching the
>     server lib — pool.rs unclosed delimiter at `:1564` (tests mod
>     opened `:826`) at run time + libredev-types' 260 E0277 errors
>     (missing ToSchema/PartialSchema for uuid::Uuid and
>     chrono::DateTime<Utc>); **NO connection_policy.rs diagnostic
>     appeared in the saved output**. `rustfmt --edition 2024
>     --check connection_policy.rs` FAILED with FORMATTING DIFFS
>     ONLY and NO parse error; formatting was NOT applied. Focused
>     browser_only/owner_role PG tests + the new source-contract
>     test NOT RUN (prerequisite check failed); `cargo fmt --all
>     -- --check` and clippy NOT run. **STATUS: VALIDATION PENDING,
>     NOT CLEARED. Do NOT claim the policy file still has a parse
>     error — the ledger static scan confirmed parens repaired to
>     34/34 at `:92/:99` (re-verified clean at waits 101 repair
>     record).** Server validation remains scheduled AFTER gates
>     102/103 land.**
> 102. **Deployment boolean-option compile fix (ACTIVE lane,
>     qwen; report `deployment-boolean-option-compile-fix.md`
>     expected)** — spawned by the first authorized offline check
>     (consolidated-HOLD UPDATE below). **Owner LIMITED to
>     `crates/libredev-types/src/deployment.rs`, directly related
>     tests and the report.** Ledger-verified defect: `:244` reads
>     `self.config.get(name).is_some_and(serde_json::Value::as_bool)`
>     — `as_bool` returns `Option<bool>` but `is_some_and` expects
>     `bool` ⇒ real E0271, check FAILED at libredev-types. Required
>     semantics per the ledger-verified `:239-260` docs: actual JSON
>     true⇒true; absent/false/null/string/number/array/object/
>     malformed⇒false — default-false pre-option behavior preserved
>     for BOTH readers `browser_only()` (`:251`) and
>     `disable_owner_role_workspace_execution()` (`:259`). Expected
>     minimal fix `.and_then(serde_json::Value::as_bool)
>     .unwrap_or(false)` or equivalent after inspecting the
>     precedent at `client/template_policies.rs:97` (verified:
>     `.and_then(serde_json::Value::as_bool)`); **no `unwrap_or
>     (true)` under any shape.** Tests to add: missing/false/true/
>     null/string/number/array/object + both-reader coverage.
>     **AUTHORIZED (user-permitted): offline `cargo check --offline
>     -p libredev-types --all-targets` + `cargo test --offline -p
>     libredev-types` AFTER the fix — report EXACT results.** NOT
>     authorized: network, commits, pushes, deploys, OpenAPI
>     regeneration. Any Cargo.lock resolution change stays
>     uncommitted (ledger: Cargo.lock currently M).**
>     **UPDATE 18:21 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`deployment-boolean-option-compile-fix.md` present); source
>     ledger-verified: `boolean_option` is now `.and_then(serde_json::
>     Value::as_bool).unwrap_or(false)` (`:246-248`) — fail-closed
>     semantics preserved, E0271 eliminated at the source; NEW
>     `tests/deployment_options.rs` carries **4 test fns** (matches
>     the claimed 4/4). **LANE-REPORTED RESULTS (not reproduced in
>     this ledger pass — no builds run here): no-default-features
>     check PASS with no warnings; no-default --all-targets FAIL
>     with only 2 outside errors; `--no-default-features --test
>     deployment_options` PASS 4/4; default-feature check FAIL 262
>     errors with ZERO in owned files; default test FAIL from
>     pre-existing breakage; original client trigger has ZERO E0271
>     occurrences; client itself retains 53 other-lane errors
>     (E0277/E0282/E0283/E0432/E0521/E0728) queued to gate 108.**
>     Files changed only deployment.rs + tests/deployment_options.rs
>     + report; no commits/pushes/network/regeneration; Cargo.lock
>     remains M uncommitted.**
>     **UPDATE 18:25 — dated results PRESERVED (fix
>     source-verified, no-default check PASS + 4/4 deployment_options
>     PASS per lane; default-feature check/test failed on outside
>     errors, 262 in its target; client's 53 errors remain queued to
>     gate 108). These results are now SUPERSEDED ONLY by the later
>     gate-106/107 passing evidence (waits 106/107) — NOT erased;
>     gate 108 stays QUEUED with no build authorization.**
> 103. **Profiling doc-comment warning fix (ACTIVE lane, nano;
>     report `profiling-doc-warning-fix.md` expected)** — same check
>     run emitted `unused doc comment`: ledger-verified `profiling.
>     rs:15-19` attaches `///` docs directly before the `wire_enum!`
>     MACRO INVOCATION (`:20`) — rustdoc does not document macro
>     invocations. **Owner LIMITED to `crates/libredev-types/src/
>     profiling.rs` and the report.** Convert the outer `///` to a
>     regular `//` comment, or move to an accepted macro-documentation
>     position AFTER inspecting the `wire_enum!` macro itself.
>     MUST PRESERVE: module-level `//!` docs (`:1-10`, ledger-
>     verified present), public wire values, `ProfileKind` variants,
>     the ALLOWED allowlist (no-Go-pprof-families contract, 404-not-
>     shim), and all behavior. **AUTHORIZED: offline `cargo check
>     --offline -p libredev-types --all-targets` and, if it passes,
>     `cargo test --offline -p libredev-types` — report exact
>     results AND any remaining warnings.** NOT authorized: network,
>     commits, pushes, deploys, OpenAPI regeneration.**
>     **UPDATE 18:21 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`profiling-doc-warning-fix.md` present); source ledger-
>     verified: the outer doc comment now sits INSIDE `wire_enum!`
>     in the accepted attribute position (`:15-21`) — docs, wire
>     values, ProfileKind variants, allowlist and behavior
>     preserved. **LANE-REPORTED RESULTS (not reproduced here):**
>     targeted unused-doc-comment warning GONE, no profiling.rs
>     diagnostics; `cargo check --offline -p libredev-types --all-
>     targets` still FAILS OUTSIDE the owned file — 260 library +
>     263 library-test errors, primarily missing utoipa schema impls
>     for uuid::Uuid and chrono::DateTime<Utc>, plus E0423 at
>     dotfiles.rs:250:36, E0382 at agents.rs:468:46 and
>     deployment.rs:578:19; `cargo test --offline -p libredev-types`
>     NOT RUN because check failed. No files outside assigned paths
>     edited.** Remaining type-crate errors feed gates 106/107.**
>     **UPDATE 18:25 — dated failure history PRESERVED:
>     targeted doc warning gone per lane, but that check then failed
>     outside the file on 260 lib + 263 test schema errors plus
>     E0423/E0382 sites. Now SUPERSEDED ONLY by the later gate-106/
>     107 passing evidence — the dated history is NOT rewritten.**
> 104. **Accessible Svelte live-inbox watching (ACTIVE lane, nano;
>     report `svelte-live-inbox-watching.md` expected)** — the
>     feature finder RETURNED (182 current reports) and assigned
>     this high-confidence gap: backend transport exists, NO
>     frontend consumer. **Ledger-verified independently: SSE +
>     WebSocket routes mounted (`realtime/mod.rs:288-292` route
>     group, `notifications/stream-ws` twin `:315-317`, merged
>     `router.rs:270-273` with exact `Last-Event-ID` resume);
>     typed `Client::watch_notifications` exists
>     (`endpoints.rs:2701-2706`, cursor-resume semantics); ZERO
>     site-source consumers of `notifications/stream` (grep empty,
>     non-test) — layout follows ONLY workspace/agent streams
>     (`(app)/+layout.svelte:25-34`), app-shell unread badge is
>     REST-only (`app-shell.svelte:98/:170`), notification queries
>     have staleTime but NO stream/interval, inbox page is
>     initial-REST + manual older pages; invalidation only on local
>     read-state mutations.** Required: Svelte-ONLY follower over
>     the EXISTING resilient `openEventStream` (`stream.ts:228`,
>     claimed range `:222-301`) targeting the ACTUAL mounted
>     `/notifications/stream` after verifying path/frame contract;
>     on frames + resync invalidate `notificationKeys.all`
>     (inbox/unread/shell projections) + refetch unread COUNT
>     because LibreDev events lack Coder's `unread_count`; EXACTLY
>     ONE follower mounted in the authenticated app layout with
>     cursor resume, logout/unmount teardown, accessible connection
>     status and honest REST polling fallback. FORBIDDEN: new Rust
>     route, Coder optional watch filters, duplicate followers,
>     credential logs; PRESERVE REST older-pages + read-state
>     mutations + accessible states. **Owner LIMITED to NEW focused
>     Svelte follower module + directly related notification query/
>     API modules + app layout + app-shell ONLY if needed for
>     status + notifications page ONLY if required + focused tests
>     + report. No server/Rust route, generated/`types.gen.ts`,
>     OpenAPI, authz-core, boot/config, migrations, CLI or other
>     active-lane edits.** Tests: frame invalidation, unread
>     refetch, resync, cursor resume, reconnect, teardown,
>     exactly-one-follower, unavailable-stream REST fallback,
>     accessible degraded status — **distinguishing source
>     contracts from browser/network proof.** AUTHORIZED (user-
>     permitted): `pnpm --dir site check`, focused `pnpm --dir site
>     test`, then lint/`format:check` if passing — report EXACT
>     results. NOT authorized: commits, pushes, deploys, live
>     systems, OpenAPI regeneration.**
>     **UPDATE 18:26 — REPORT FILED: **IMPLEMENTATION AND
>     REPORT COMPLETE / VALIDATION PENDING WITH PRE-EXISTING
>     BLOCKERS** (`svelte-live-inbox-watching.md`, 80 lines,
>     verified). **Stop acknowledgment: gate 104 stopped all build
>     and validation activity and confirmed no commands are
>     running; all prior shell commands were FOREGROUND processes
>     already completed, and only report edits were made after the
>     stop request.** **Actual recorded results (lane-reported, NOT
>     re-run under the write-only rule): last completed focused
>     tests 11/11 PASSED (`notification-follow.test.ts` via
>     `pnpm --dir site exec vitest run`); related notification/
>     stream tests 33/33 PASSED (`notifications.test.ts` +
>     `stream.test.ts`); targeted ESLint and targeted Prettier
>     checks PASSED over all seven changed source/test files. These
>     are focused results, NOT a claim that the full integrated
>     suite is green.** **PRE-EXISTING BLOCKERS recorded as such —
>     not gate-104 regressions, not a full-suite pass: `pnpm --dir
>     site check` FAILS BEFORE type checking because SvelteKit
>     rejects the existing tracked reserved route file
>     `src/routes/(auth)/external-auth/[provider]/+page.test.ts`;
>     the `pnpm --dir site test -- <file>` entry point FAILS at the
>     same `svelte-kit sync` manifest error (no tests ran through
>     that script); full `lint` FAILs on pre-existing unrelated
>     issues (38 errors/3 warnings, none task-owned); full
>     `format:check` FAILs on pre-existing issues in 95 unrelated
>     files; direct `svelte-check` shows only pre-existing
>     repository diagnostics (95 errors/50 warnings in 34 files),
>     none in the new follower/tests. The reserved route file was
>     NOT modified (another lane's file). **Do NOT dispatch
>     build/validation work to investigate these blockers under the
>     current no-build rule; route any future owner review through
>     the normal handoff process.** Implementation summary verified
>     against report: single resilient `openEventStream` follower
>     for `/notifications/stream`, `notificationKeys.all`
>     invalidation + unread-count refetch, cursor resume,
>     logout/unmount teardown, accessible connection status and
>     honest REST fallback; **source contracts vs browser/network
>     proof explicitly distinguished** (two Svelte wiring tests are
>     source contracts; no real browser/live SSE exercised).
>     No commits, pushes, deploys, network access or OpenAPI/SDK
>     regeneration.**
> 105. **pool.rs test-module delimiter fix (COMPLETE / REPORT
>     RECEIVED / VALIDATION PENDING, NOT CLEARED; report
>     `pool-test-delimiter-fix.md` present)** — source ledger-
>     verified: closing `}` present at `pool.rs:1565`, `mod tests`
>     opened at `:826`. **LANE-REPORTED RESULTS (not reproduced
>     here): `cargo check --offline -p libredev-db --lib` now fails
>     ONLY two E0277 at `idle_reaper.rs:79:36/:79:12` — `&mut
>     PgConnection` does not implement `sqlx::Connection` for
>     `close(&mut conn)` (call site ledger-verified at `:79`); no
>     warnings; `cargo test --offline -p libredev-db --lib pool` NOT
>     RUN because check failed. idle_reaper.rs and other out-of-
>     scope files untouched; pool.rs + report are the only changes.**
>     **LEDGER DISCREPANCY PINNED, NOT RESOLVED: the report claims a
>     clean full-file delimiter scan, but this ledger's heuristic
>     scan of pool.rs (strings/comments/char/raw literals stripped)
>     still reads parens 204/202 + braces 43/44 — likely heuristic
>     artifacts in macros/raw strings, and the reported check
>     reaching idle_reaper TYPE errors implies pool.rs parsed —
>     the compiler has the final word.** Remaining E0277 feeds
>     gate 109; pool.rs is COMPLETE and FORBIDDEN to gate 109.**
> 106. **Utoipa schema feature resolution (ACTIVE lane, NANO —
>     re-dispatched after the model change; report
>     `utoipa-schema-feature-resolution.md` expected)** — the
>     interrupted qwen Utoipa lane is superseded by Nano; do not
>     resume Flash/Qwen lanes. **Owner LIMITED to root Cargo.toml,
>     types Cargo.toml, Cargo.lock if required, essential feature
>     registration + report.** Inspect the LOCAL utoipa-6.0.0
>     manifest/source and offline cargo tree/feature unification/
>     lock resolution; choose the SMALLEST correct manifest/feature
>     fix or a narrow code migration for the ~260 missing
>     uuid::Uuid/chrono::DateTime<Utc> ToSchema/PartialSchema
>     errors. Manifest facts ledger-verified at this check: root
>     `Cargo.toml:56 utoipa = { version = "6", features =
>     ["preserve_order"] }`; types `Cargo.toml:13-22` default =
>     ["utoipa"], optional utoipa with features chrono+uuid. **No
>     blind version changes, no hundreds of hand-written impls, NO
>     OpenAPI regeneration.** After the fix run offline types
>     check/test + no-default-features check; report remaining
>     gate-107/108 errors.**
>     **UPDATE 18:25 — REPORT FILED: **INVESTIGATION
>     COMPLETE / REPORT RECEIVED / VALIDATION PASS RECORDED BEFORE
>     STOP** (`utoipa-schema-feature-resolution.md`, 34 lines,
>     verified). **ROOT CAUSE (report `:9-11`, consistent with the
>     local utoipa-gen 6.0.1 source claim): utoipa's chrono/uuid
>     features were ALREADY correctly enabled and forwarded to
>     utoipa-gen; utoipa 6 derives schemas using LITERAL final type
>     names, so aliases such as `Id = uuid::Uuid` and `Timestamp =
>     DateTime<Utc>` were treated as objects, causing the missing
>     trait errors. Correct migration = field-level `schema(value_
>     type = ...)` overrides preserving uuid/date-time KnownFormat —
>     NO handwritten impls. Lockfile utoipa resolution UNCHANGED
>     (only an unrelated pre-existing tempfile addition) — no
>     dependency/lockfile fix needed.** **Scope honestly recorded:
>     the shared worktree already contained the narrow DTO migration
>     and gate-107 fixes when inspected, so gate 106 changed ONLY
>     its report — no DTO/manifests edited by this lane.**
>     **LANE-REPORTED VALIDATION (recorded before the stop request;
>     NOT re-run under the renewed write-only rule): `cargo check
>     --offline -p libredev-types --all-targets` PASS; `cargo test
>     --offline -p libredev-types` PASS — 222 passed/0 failed, doc-
>     tests passed; `cargo check --offline -p libredev-types --no-
>     default-features` PASS; additional `--no-default-features
>     --all-targets` check PASS. No errors remain in requested
>     libredev-types targets. Gate-108 client errors were outside
>     these package-scoped commands and were not edited.** Stop
>     acknowledgment: no build/test/generator process remains
>     running from this lane's side; further work is non-compiling
>     code/report edits only. No network, commits, pushes,
>     deployments or OpenAPI/SDK regeneration.**
> 107. **libredev-types test-code repairs (ACTIVE lane, NANO; report
>     `types-compile-repairs.md` expected)** — **Owner LIMITED to
>     TEST CODE in `dotfiles.rs`, `agents.rs`, `deployment.rs` +
>     report; production changes only if separately proven and
>     reported.** Targets per lane diagnostics: E0423 at dotfiles.rs
>     :250 (`json("reconciling")` ⇒ `json!("reconciling")`); E0382
>     at agents.rs:466-468 (moving `agent.resource_stats` then
>     borrowing `&agent` — use as_ref or reorder while preserving
>     projected/unprojected assertions); E0382 at deployment.rs
>     :578:19 ONLY after obtaining the full diagnostic and
>     re-reading gate 102's latest changes. **LEDGER OBSERVATION AT
>     THIS CHECK (concurrent-work caution): dotfiles.rs:250
>     ALREADY reads `json!("reconciling")` and agents.rs:466
>     ALREADY uses `agent.resource_stats.as_ref()` — the target
>     patterns appear PRESENT in the tree; gate 107 must re-read
>     latest revisions and fix only what REMAINS; deployment.rs:578
>     currently reads a string literal — no edit without the full
>     diagnostic.** PRESERVE gate 102's boolean fix/tests and the
>     malformed-value fail-closed matrix. Run offline types
>     check/test + no-default-features check + deployment_options
>     test; report remaining gate-106/108 errors.**
>     **UPDATE 18:25 — REPORT FILED: **TEST-ONLY REPAIRS
>     COMPLETE / REPORT RECEIVED / VALIDATION PASS RECORDED BEFORE
>     STOP** (`types-compile-repairs.md`, 63 lines, verified).
>     **Stop acknowledgment: gate 107 stopped immediately and
>     confirmed no build/test/generator/validation commands are
>     running; all Cargo commands were FOREGROUND and completed
>     before the stop request.** Completed test-only edits verified
>     in-tree: `dotfiles.rs:250` reads `json!("reconciling")`;
>     `agents.rs:466` borrows `resource_stats` via `as_ref()`;
>     report added with command matrix `:41-45`. **Exact reported
>     matrix (read from report, not invented): before-fixes check
>     FAIL exit 101 (E0423 dotfiles :250; E0382 agents :466-468; NO
>     deployment E0382 emitted); after-fixes check PASS; `cargo
>     test --offline -p libredev-types` PASS — 222 tests, 0 failed,
>     doc-tests 0, no warnings; no-default-features check PASS; no-
>     default-features --all-targets check PASS.** **`deployment.rs`
>     was NOT edited**: its reported E0382 did not reproduce in
>     either the normal all-target check or a fresh isolated-target
>     check (`CARGO_TARGET_DIR=/tmp/opencode/libredev-types-check-
>     target`); full compiler output was handed to the gate-102
>     owner instead. Gate 102's changes remain intact. Gate-103's
>     dated failure history is superseded by these passing results,
>     not rewritten.** No commits, pushes, deploys, network access
>     or OpenAPI/SDK regeneration.**
> 108. **libredev-client compile triage (QUEUED — NOT DISPATCHED;
>     report `client-compile-triage.md` expected)** — triage the 53
>     other-lane client errors (E0277/E0282/E0283/E0432/E0521/E0728)
>     ONLY AFTER gates 106/107 report AND libredev-types checks
>     pass, to avoid churn and duplicate dependency fixes. **Do NOT
>     dispatch now or edit client files concurrently.**
> 109. **idle_reaper connection-close fix (ACTIVE lane, NANO; report
>     `idle-reaper-connection-close-fix.md` expected)** — inspect
>     the ACTUAL SQLx 0.9.1 `Connection::close` receiver/signature
>     and `idle_reaper.rs:79`/call sites; apply the minimal
>     trait-correct ownership/borrow fix for `&mut PgConnection`
>     not implementing `sqlx::Connection` for `close(&mut conn)`
>     (call site ledger-verified `:79`), preserving fair
>     try_acquire→detach→graceful close, the idle bound and
>     close_event-raced prompt shutdown. **Owner LIMITED to
>     idle_reaper.rs + tests + report; pool.rs is COMPLETE and
>     FORBIDDEN.** Run offline db lib check and idle_reaper/pool
>     tests if check passes; report remaining gate-106/107/108
>     errors.**
>     **UPDATE 18:25 — STATUS: **PAUSED / VALIDATION
>     PENDING, NOT COMPLETE.** Gate 109 acknowledged it will run no
>     further compilation, tests, builds, generators, formatters,
>     migrations or validation commands; no cargo/rustc/test/build
>     command is currently running and all commands it invoked have
>     completed (stop acknowledgment recorded). **Work is PAUSED
>     with existing edits in `crates/libredev-db/src/idle_reaper.rs`
>     and `reports/idle-reaper-connection-close-fix.md` (61 lines,
>     present). Do NOT dispatch another build or mark the close-
>     trait fix complete without inspecting that report and
>     receiving explicit validation authorization.** Gate 105's
>     dated history stands unchanged: pool.rs `:1565` brace repair
>     COMPLETE, but the subsequent DB check failed only on
>     idle_reaper.rs:79 E0277 close-receiver errors (now paused
>     under this gate) and the pool test was NOT run — **no claim
>     that the DB suite passes.** No commits, pushes, deploys,
>     network access or OpenAPI/SDK regeneration.**
> 110. **Mesh-coordinator debug view (ACTIVE lane, NANO,
>     WRITE-ONLY under the current no-build restriction; report
>     `mesh-coordinator-debug-view.md` expected)** — spawned by the
>     latest audit's HIGH-CONFIDENCE missing live mesh-coordinator
>     debug view. **Do not launch a duplicate audit while this lane
>     and other active lanes finish.** **EVIDENCE ledger-verified at
>     this check:** `server/src/router.rs:373-375` mounts ONLY
>     health/profiling debug routes; `health.rs:910-917` adds health
>     settings + WebSocket echo; `mesh.rs:578-585` mounts
>     coordination/relay routes but NO coordinator debug route;
>     live state exists in `libredev-mesh/src/coordinator.rs:277-286`
>     (nodes/tunnels maps) with internal node snapshots at
>     `:1434-1441` (`nodes()`); **zero existing
>     `debug/coordinator` references in crates/ or site/src**.
>     **USER IMPACT: deployment owners cannot inspect live mesh
>     peers, connection state and authorized tunnel pairs through a
>     coordinator debug page; health gives only a summary, forcing
>     topology inference from logs/support diagnostics.** Coder
>     behavioral reference ONLY (external; `coderd/coderd.go` is NOT
>     present in this repo): `coderd/coderd.go:2069-2087` uses
>     `debug_info:read` and registers GET /debug/coordinator;
>     `coderd/debug.go:35-46` implements the HTML peers/tunnels page.
>     **Respect LICENSE.enterprise and implement INDEPENDENTLY.**
>     This read-only view is DISTINCT from the excluded deferred
>     relay attachment and reconnecting-PTY signed-token route.
>     **REQUIREMENTS:** add `GET /api/v1/debug/coordinator` using
>     the existing site-scoped deployment `Action::Read` funnel +
>     credential-scope intersection (SAME pattern as gate-83
>     administrator claims — NOT an unregistered new scope);
>     preserve anonymous 401 / non-admin 403 / existence hiding.
>     Project SANITIZED current node IDs, live/lost status,
>     endpoints and authorized tunnel pairs; EXCLUDE session nonces,
>     key material, tokens, credentials and secret query/userinfo
>     data; sanitize endpoint presentation WITHOUT changing
>     coordinator state. **Available EMPTY mesh differs from
>     disabled/unwired mesh: disabled/unwired returns an honest
>     stable 503-style unavailable, NEVER empty success.** Add
>     `Cache-Control: no-store`. Typed Rust client method in
>     EXISTING `libredev-client/src/deployment.rs` (NO client/lib.rs
>     edit) with wire tests + credential-free Debug. Accessible
>     read-only Svelte coordinator view linked from Monitoring with
>     loading/error/empty/unavailable/forbidden states and MANUALLY
>     written API types (NO types.gen.ts edit); JSON route + Svelte
>     view satisfies the debug-page workflow — **no Coder HTML
>     copying**. **OWNER covers: server router.rs/health.rs or NEW
>     debug/coordinator.rs (minimal registration), mesh.rs ONLY if
>     a snapshot accessor is required, libredev-mesh coordinator.rs
>     ONLY for additive sanitized snapshot access if the internal
>     snapshot is insufficient (NO state-machine changes), types
>     deployment.rs DTO, client deployment.rs, NEW site
>     lib/api/coordinator.ts + api/queries/coordinator.ts,
>     monitoring/+page.svelte + NEW monitoring/coordinator/+page.
>     svelte with components/tests, and the report.** FORBIDDEN:
>     generated/types.gen.ts, OpenAPI surface/inventory,
>     authorization core, boot/config, migration SQL, CLI or other
>     active-lane edits. **Expected surface: +1 path / +1 GET
>     operation and possible new registered view-schema content;
>     final handler/registry/machine drift probe decides. No
>     migration expected; route registration/generated artifacts
>     remain SURFACE-OWNER handoffs after consolidated clearance.**
>     Tests to be WRITTEN, NOT COMPILED: sanitized node/tunnel
>     snapshots, live/lost status + endpoint redaction, nonce/key/
>     token/credential exclusion, anonymous 401/non-admin 403/owner
>     success, disabled/unwired honest unavailable, available empty
>     mesh success, no-store, typed client wires, accessible Svelte
>     loading/error/empty/unavailable/forbidden states. Required
>     later (DEFERRED under the write-only rule): focused server/
>     mesh/client tests, pnpm site check/test/lint/format and
>     route-contract review.**
>     **UPDATE 19:05 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`mesh-coordinator-debug-view.md`, 170 lines, verified).
>     **Actual mounted route ledger-verified: `router.rs:373-377`
>     merges `debug::coordinator::routes()` into debug_routes;
>     module docs `:6-7` record anonymous 401 / other principals
>     403 WITHOUT learning disabled/unwired existence; test
>     `authentication_precedes_disabled_mesh_existence_checks`
>     (`:214-223`) asserts anonymous UNAUTHORIZED + no-store +
>     UNAUTHENTICATED code and member FORBIDDEN — authn/authz
>     BEFORE mesh existence checks. Authorization uses the existing
>     site-scoped deployment `Action::Read` require (`:52`).
>     Disabled/unwired mesh returns honest 503 `UNAVAILABLE`
>     (tests `:228-243`); available empty mesh returns 200 with
>     empty snapshot (`sanitized_snapshot` tests `:2219-2222`).
>     **`no_store` middleware (`:95-105`) inserts
>     `Cache-Control: no-store` on EVERY result including
>     authentication and availability errors — success AND error
>     responses covered.** Additive sanitized snapshots (node IDs,
>     live/lost status, sanitized endpoints, authorized tunnel
>     pairs) via `Coordinator::sanitized_snapshot()`; nonces/key
>     material/tokens/credentials excluded; coordinator state NOT
>     mutated. Closed DTO `CoordinatorDebugSnapshot` at types
>     `deployment.rs:226`; typed client
>     `Client::coordinator_debug_snapshot()` at client
>     `deployment.rs:84-85` with credential-free Debug; **NO
>     client/lib.rs registration edit** (its M status is the
>     pre-existing gate-75 hunk attribution, not gate 110).
>     **Files verified present: NEW `server/src/debug/coordinator.
>     rs`; `debug/mod.rs`; `router.rs`; mesh `coordinator.rs`;
>     types/client `deployment.rs`; NEW `site/src/lib/api/
>     coordinator.ts` + test; NEW `api/queries/coordinator.ts` +
>     test; `monitoring/+page.svelte` (M, Monitoring link) +
>     `route.test.ts`; NEW `monitoring/coordinator/+page.svelte` +
>     `page.test.ts`; report. `types.gen.ts` has ZERO git-status
>     entries — untouched.** Server/mesh/client/API/query/Svelte
>     tests WRITTEN BUT NOT EXECUTED; no builds, tests, formatters,
>     generators, migrations, commits or deployments by the lane;
>     no generated types, OpenAPI artifacts, migrations or
>     unrelated files edited. **Expected surface: +1 path / +1 GET
>     operation, possible new registered view-schema content —
>     final handler/registry/machine drift probe decides. No
>     migration expected; route registration and generated
>     artifacts remain SURFACE-OWNER handoffs after consolidated
>     clearance.** Required later (DEFERRED under write-only):
>     focused Rust tests, `pnpm --dir site check`/`test`/`lint`/
>     `format:check`, route/schema drift review. **Joint reviews
>     OPEN: gate-83 deployment RBAC pattern, gate-43 debug/
>     profiling routes, gate-100 secret-safe deployment/config
>     transport. This read-only view remains DISTINCT from the
>     accepted deferred relay attachment and reconnecting-PTY
>     signed-token route exclusions.**
> 111. **Default-schedule bulk-scope preservation (ACTIVE lane,
>     QWEN, WRITE-ONLY; report
>     `default-schedule-bulk-scope-preservation.md` pending)** —
>     latest Flash audit finding. **EVIDENCE ledger-verified:**
>     Svelte schedule page submits ONLY `autostart_schedule`+
>     `ttl_ms` (page `:51-85`) and has NO apply-to-existing/
>     exclusion controls, although the fields EXIST in
>     `site/lib/api/workspaces.ts:215-220`
>     (`apply_to_existing_workspaces`/`excluded_workspace_ids`) and
>     `libredev-types/src/workspaces.rs:351-371` (complete-document
>     + single-transaction semantics documented). Server semantics
>     ledger-verified at the ACTUAL paths
>     `workspaces/schedule_policy.rs:453-455` (input fields) and
>     `workspaces/scheduling.rs:1006-1039` (apply/exclusion
>     handling) — **PATH/LINE REFINEMENT recorded: dispatched
>     `src/schedule_policy.rs`/`src/scheduling.rs` do not exist;
>     actual modules are under `workspaces/`**. **USER IMPACT:
>     cannot apply defaults to existing workspaces/manage
>     exclusions; saving an already bulk-enabled default can
>     silently disable bulk application and erase exclusions.**
>     **REQUIRED (if server semantics confirmed): sparse-merge
>     omitted fields in the SAME transaction while honoring
>     explicit false/empty clearing; initialize Svelte from the
>     COMPLETE GET; add accessible apply-to-existing checkbox +
>     workspace-exclusion selector; submit the COMPLETE document
>     through the existing single atomic PUT — NO browser-side
>     per-workspace request loop.** Owner: server
>     schedule_policy.rs/scheduling.rs/direct transaction helpers,
>     types workspaces.rs only if required, Svelte schedule page,
>     site lib/api/workspaces.ts + direct query/components/tests/
>     report. Expected existing-route semantics correction, NO new
>     route/migration, no intended schema-shape change; final
>     handler/registry/drift review. Tests (WRITTEN, NOT
>     COMPILED): round-trip bulk/exclusions, unrelated edits,
>     apply-existing, all-excluded, explicit clearing, omitted-
>     field compatibility, atomic rollback, malformed IDs,
>     accessible states, no per-workspace loop. Coder reference
>     ONLY (`UserWorkspaceScheduleForm.tsx:31-34/:58-77/:150-193`;
>     respect LICENSE.enterprise).**
>     **UPDATE 19:54 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`default-schedule-bulk-scope-preservation.md`, 188 lines,
>     verified). **ROOT CAUSE recorded: the PUT handler
>     deserialized directly into `UserDefaultSchedule` with
>     `#[serde(default)]` bulk fields and overwrote the whole
>     config row, so the browser's two-field body silently erased
>     saved bulk scope and exclusions.** Server changes verified:
>     `workspaces/schedule_policy.rs` NEW
>     `UpdateUserDefaultScheduleRequest` (`:477`) with the house
>     `present_*` presence pattern (`:480/:484/:488/:494/:498` —
>     absent=preserve; explicit false/[]/""/null-TTL=replace;
>     null elsewhere=body error), `parse_excluded_workspace_ids`
>     (`:532`, per-id validation+dedupe) and pure
>     `merge_user_default_schedule` (`:571`) with unit tests;
>     `workspaces/scheduling.rs` handler merges the sparse body
>     against the stored document INSIDE the transaction
>     (`:1329-1338`), pre-validates ID syntax before opening it,
>     and adds `validate_excluded_workspaces_tx` (`:1117` —
>     supplied exclusions must be the caller's own workspace
>     rows; omitted lists never revalidated) + unit tests. PG
>     tests verified present: `tests/workspaces_pg.rs` (14
>     excluded/legacy/ttl-null matches — round-trip, legacy
>     two-field preservation, ttl null, malformed/unknown IDs⇒400
>     with validations[0].field=="excluded_workspace_ids" and
>     zero writes, explicit false/[] clearing) and
>     `tests/workspace_authz_pg.rs:1685`
>     `bulk_default_schedule_omitted_fields_preserve_scope_for_
>     omitting_clients` (:1735 legacy omitting body OK) with the
>     old silent-clear PAT section now sending explicit [].
>     **Site changes verified: `lib/api/workspaces.ts`
>     `UpdateUserDefaultScheduleRequest` (`:255`),
>     `listAllWorkspaces` cursor walker (`:162`),
>     `WORKSPACE_ID_PATTERN`/`malformedWorkspaceIds`
>     (`:521/:532`); `lib/api/queries/workspaces.ts`
>     `allWorkspacesQueryOptions` (`:218`) + mutation input type;
>     schedule page rewritten to seed from complete GET
>     (`?? false`/`?? []` `:68-69`) with accessible apply-to-
>     existing + per-workspace exclusion selector and ONE atomic
>     PUT; NEW `route.test.ts` + `lib/api/workspaces.test.ts`
>     (source contracts + fetch-mock wire tests incl. explicit
>     no-per-workspace-loop assertions).** **CRITICAL HANDOFF
>     verified in report `:159-160`: libredev-client still PUTs
>     `types::UserDefaultSchedule` whose `skip_serializing_if`
>     (types `workspaces.rs:120-130`, ledger-verified) means it
>     can NEVER send explicit false or [] — spawned as ACTIVE
>     GATE 116 (waits 116).** No compilation/tests run. Required
>     later (DEFERRED): pnpm site check/test/lint/format,
>     focused cargo test -p libredev-server unit tests + PG-gated
>     workspaces_pg/workspace_authz_pg scheduling tests, xtask
>     route-contract review. Surface registry already declares
>     all four PUT fields optional, so no drift expected, but
>     final handler/registry/machine drift review REQUIRED.
>     Expected existing-route semantics correction, no new
>     route/migration, no intended schema-shape change. **Joint
>     review with gate-61 scheduling policy and gates 75-77
>     organization identity OPEN; NO browser-side per-workspace
>     request loop.** Uncommitted — DO NOT commit/push/publish.**
> 112. **CLI identity and global flags (ACTIVE lane, QWEN,
>     WRITE-ONLY; report `cli-identity-and-global-flags.md`
>     pending)** — three findings grouped to avoid shared-file
>     conflicts. **A) Git SSH key CLI: mounted GET/PUT ledger-
>     verified `server/git_ssh.rs:152-157`; typed SDK
>     `client/account.rs:166-186` (public half only); ZERO
>     publickey/PublicKey refs in `cli/cli.rs` — gap confirmed.**
>     Add `publickey` with `pubkey` alias, public-only output,
>     explicit confirmation before rotation; retrieval distinct
>     from rotation; wrong phrase/cancel/non-TTY ⇒ NO PUT; never
>     expose the private half. **B) `users oidc-claims`: ZERO
>     oidc_claims/OidcClaims refs in `cli/cli.rs` (UsersCommand
>     lacks variant/dispatch); self SDK `Client::oidc_claims()`
>     ledger-verified `client/oidc_claims.rs:5-12`
>     (`/users/me/oidc-claims`).** Add `libredev users oidc-claims`
>     table+JSON via the SELF method, NOT gate-83's admin debug
>     route; preserve flattened claims/redaction/non-OIDC errors/
>     scope. **C) Advertised global flags ledger-verified
>     `cli/cli.rs:74-85` (`force_tty`, `verbose`,
>     `client_tls_ca_file`); `reject_unsupported_global_flags` at
>     `cli/lib.rs:541`, called `:574` — flags rejected before
>     context/client construction.** Implement BEHAVIOR, not
>     no-ops: forced TTY input/output, verbose diagnostics with
>     redaction, CA loading into shared rustls roots used by BOTH
>     HTTP and WebSocket; preserve flag/env/file precedence and
>     local credential-safe errors for unreadable/invalid PEM;
>     keep other intentional unsupported refusals. **Owner LIMITED
>     to cli/lib.rs, cli/cli.rs, cli/src/client.rs, NEW cli/src/
>     publickey.rs + user_oidc_claims.rs, client account.rs/
>     oidc_claims.rs only if required, focused tests/report. NO
>     gate-113 Svelte, gate-114 installation, server routes,
>     generated/types.gen.ts, OpenAPI, authz-core, boot/config,
>     migrations or other active-lane edits. Expected CLI/client-
>     only, ZERO new server route/migration/OpenAPI schema change.
>     Tests (WRITTEN, NOT COMPILED): alias/public-only retrieval/
>     reset confirmation and zero PUT on cancel/wrong phrase/
>     non-TTY, private-key non-disclosure, self claims table+JSON/
>     redaction/non-OIDC/scope, forced TTY, verbose redaction,
>     custom CA on HTTP+WebSocket, invalid/unreadable PEM and
>     precedence/other refusals. Coder CLI files are behavioral
>     reference only.**
>     **UPDATE 20:00 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`cli-identity-and-global-flags.md`, 190 lines, verified).
>     **A) publickey/pubkey: `cli/src/publickey.rs` NEW +
>     dispatch `lib.rs:23/:831`; confirmation contract
>     ledger-verified in module docs (`:11-17`): exact phrase
>     `rotate` at a terminal or `--confirm rotate`; wrong
>     phrase/cancellation/non-terminal-without-confirm fail
>     LOCALLY with ZERO PUT traffic. Hostile-body private_half
>     smuggle test verified `tests/gate112_cli_identity.rs:169-171`
>     (+ docs `:8/:41`) — unknown wire fields dropped, smuggled
>     private half cannot surface; public-only output via typed
>     `GitSshPublicKey`; rotation = PUT then canonical GET re-read
>     (per report). **B) `users oidc-claims`: `cli/src/
>     user_oidc_claims.rs` NEW + dispatch `lib.rs:32/:1057`;
>     SELF route ONLY (`/users/me/oidc-claims`, docs `:4`) via
>     `Client::oidc_claims()` (`:36`) — never gate-83's debug
>     route; table explicitly key-sorted (`:14/:48-49`) because
>     preserve_order is feature-unified; JSON re-emits flattened
>     claims verbatim; server `[redacted]` values pass through
>     (`:17`); non-OIDC 400s verbatim with empty stdout (per
>     report); stored-token scope isolation. **C) Global flags:
>     one `rustls::ClientConfig::builder` (`client.rs:321`),
>     `Connector::Rustls` (`:353`), reqwest
>     `tls_backend_preconfigured` (`:376`), WS connector mirror
>     test (`:904-917`); `connect_async_tls_with_config` has 6
>     grep hits across cli/src (dial sites verified present);
>     verbose `debug:` block `lib.rs:566-575` (version, URL,
>     token SOURCE never value, `redact_secrets`);
>     `LIBREDEV_FORCE_TTY` (`:98`) + legacy `CODER_*` alias
>     machinery (`:86-161`); intentional refusals
>     `--no-version-warning`/`--disable-direct-connections`/
>     `--use-keyring` stay loud (`:748-753`). **Tests WRITTEN,
>     NOT RUN — COUNT DISCREPANCY PINNED: dispatch claimed 17
>     integration tests in `tests/gate112_cli_identity.rs`; ledger
>     counts **16 test attrs** — not silently resolved; runner
>     has final word.** Inline unit suites in lib.rs/client.rs/
>     publickey.rs/user_oidc_claims.rs + updated tests/cli.rs
>     honesty test; `rcgen` dev-dependency verified (+2
>     Cargo.toml lines, +2 Cargo.lock lines). Compilation,
>     clippy, fmt and test suites NOT run and remain required
>     before merge. Zero server routes, migrations or OpenAPI
>     changes.** Uncommitted — DO NOT commit/push/publish.**
> 113. **Git SSH key regeneration confirmation (ACTIVE lane,
>     NANO, WRITE-ONLY; report
>     `git-ssh-key-regeneration-confirmation.md` pending)** —
>     **Finding ledger-verified: `ssh-keys/+page.svelte:25` calls
>     `regenerateGitSshKey('me')` DIRECTLY (one-click invalidation
>     of keys used by existing workspace agents, no warning to
>     update Git providers/rebuild workspaces).** REQUIRED:
>     accessible confirmation dialog BEFORE any PUT explaining
>     invalidation, Git-provider updates and possible workspace
>     rebuilds; public fingerprint only/no private half;
>     cancellation/Escape ⇒ ZERO PUT; explicit separate confirm
>     with pending duplicate prevention and honest error/success;
>     focus trap, Escape, return focus, aria-labelledby/describedby,
>     keyboard-operable controls, accessible pending/error
>     announcements; **no browser confirm() substitute.** Preserve
>     public-key display/retrieval. **Owner LIMITED to that page +
>     directly related dialog/components/tests/report. Do NOT edit
>     gate-112 CLI/client, gate-114 installation, server/git_ssh.
>     rs, generated/types.gen.ts, OpenAPI, authz-core, boot/config,
>     migrations or other active lanes. Gate-114 installation-help
>     link is a DOCUMENTED HANDOFF, not an unverified URL.**
>     Expected frontend-only, no new route/migration/OpenAPI schema
>     change. Tests (WRITTEN, NOT COMPILED): cancellation/Escape
>     zero PUT, confirm exactly one PUT, consequence text,
>     keyboard/focus, pending duplicate prevention, honest errors,
>     public-only output, documented install-link handoff. Coder
>     `SSHKeysPage.tsx:14-61` ConfirmDialog is behavioral reference
>     only.**
>     **UPDATE 19:50 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`git-ssh-key-regeneration-confirmation.md`, 124 lines,
>     verified). **Direct trigger replaced: `+page.svelte` now
imports/renders `GitSshKeyRegenerationDialog` (`:10/:141`) and
>     routes regeneration through the guarded
>     `confirmGitSshKeyRegeneration` helper (`:44-52`) instead of
>     a direct one-click PUT.** Behavior ledger-verified STATICALLY:
>     helper comment 'Run the PUT only after an explicit
>     confirmation' (`git-ssh-key-regeneration.ts:33`), regenerate
>     callback (`:38/:46`), **`publicGitSshKey` keeps ONLY public
>     metadata in cache/rendered output (`:57-61`)**; dialog
>     pending state (`:12`), `onEscape` (`:17/:28`), focus return
>     to trigger (`:40-44`) and explicit focus management
>     (`:48-60`). **Files verified present: `+page.svelte` (M),
>     NEW `git-ssh-key-regeneration-dialog.svelte`, NEW
>     `git-ssh-key-regeneration.ts`, NEW
>     `git-ssh-key-regeneration.test.ts`, `route.test.ts`, report.
>     ZERO install references in the dialog/helper — gate-114
>     installation-help remains a DOCUMENTED HANDOFF with no
>     installation files or invented URLs.** No compilation,
>     tests, formatters, generators, migrations or deployment
>     actions were run; tests WRITTEN, UNEXECUTED under the current
>     restriction. Required later (DEFERRED): `pnpm --dir site
>     check`; `pnpm --dir site test -- "src/routes/(app)/@me/
>     settings/ssh-keys"`; `pnpm --dir site lint`; `pnpm --dir
>     site format:check`; accessible dialog contract review. Expected
>     surface frontend-only, no new route/migration/OpenAPI schema
>     change; actual dialog/focus/ARIA behavior and public-only
>     cache metadata remain for diff + accessibility review.
>     **JOINT REVIEWS OPEN: gate-112 must keep CLI publickey/
>     pubkey retrieval/rotation confirmation semantics consistent
>     (wrong phrase/cancel/non-TTY ⇒ NO PUT, no private-half
>     disclosure); gate-114 must keep the installation-help link
>     as a REVIEWED HANDOFF, not an invented URL.** Uncommitted —
>     DO NOT commit/push/publish under the probe.**
> 114. **Deployment-local CLI installation (ACTIVE lane, NANO,
>     WRITE-ONLY; report `deployment-local-cli-installation.md`
>     pending)** — **Finding evidence ledger-verified: LibreDev
>     `/install` hits not-found (`[...catchall]/+page.svelte:7-11`
>     EmptyState); `app-shell.svelte` has ZERO install references
>     (account menu lacks install); `site/static/install.sh` does
>     NOT exist; `embedded.rs` serves only the static SvelteKit
>     bundle (`:4/:12-13/:34`); `.github/workflows/ci.yml` +
>     `publish-image.yml` exist.** User impact: no deployment-
>     local version-matched CLI instructions/artifact, onboarding
>     friction and version skew; external distribution not
>     checked. **REQUIRED: checksummed versioned CLI artifacts
>     ONLY after the existing full CI gate, preserving
>     full-CI-before-publication, no mid-release cancellation,
>     immutable SHA tags for all three images, verification before
>     latest promotion, pinned workspace images and atomic image
>     requirements; DO NOT run publication/deployment and show
>     honest unavailable until artifacts exist.** Add independently
>     written install endpoint/page injecting deployment
>     origin+version via canonical access_url/trusted-proxy rules,
>     NOT untrusted Host/Forwarded values; platform-specific
>     instructions+verification and account-menu link. Gate-113
>     owns the SSH-help page, so leave that link as a precise
>     handoff. If a script is used: independent static source
>     template with checksum verification BEFORE execution, NO
>     insecure curl|sh, no credential exfiltration or hidden
>     downloads; documented Linux/macOS/Windows architectures;
>     refuse version/artifact mismatches honestly; use existing
>     signing infrastructure if available without inventing keys.
>     Preserve security headers/canonical redirects/embedded static
>     handling; never expose secrets/tokens/private paths. **Owner
>     covers .github/workflows/ci.yml + publish-image.yml ONLY for
>     additive gated artifact publishing, server/src/embedded.rs +
>     direct install handler/minimal router registration, NEW
>     public site/src/routes/install/+page.svelte + direct
>     components/tests, app-shell.svelte account link, NEW site/
>     static/install.sh ONLY if chosen, and report. Do NOT edit
>     gate-112 CLI/client, gate-113 SSH page, generated/types.
>     gen.ts, OpenAPI, authz-core, migrations or other active
>     lanes.** Expected possible public install page/script/
>     artifact routes (+2/+2 or more) with final handler/registry/
>     drift probe; no migration expected; registration/generated
>     artifacts remain surface-owner handoffs. Tests (WRITTEN, NOT
>     COMPILED/EXECUTED/PUBLISHED/DEPLOYED): canonical origin/
>     version, hostile Host/Forwarded handling, missing artifact
>     unavailable, checksum mismatch refusal, CI gate/no-
>     cancellation/immutable tags, account keyboard accessibility,
>     platform mapping, script credential safety, version-skew
>     refusal.**
>     **UPDATE 19:55 — REPORT FILED: **SOURCE COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED —
>     PUBLICATION AND VALIDATION STILL REQUIRED**
>     (`deployment-local-cli-installation.md`, 86 lines,
>     verified). **Deliverables ledger-verified: `.github/workflows/
>     ci.yml` + `publish-image.yml` both M (post-CI six-platform
>     CLI artifact builds with SHA-256 sidecars + version/commit
>     manifests per report; full CI gating, non-cancelling
>     releases, immutable image tags and verification before
>     `latest` promotion PRESERVED — full-CI-before-publication,
>     no-mid-release-cancellation, pinned-workspace-image and
>     atomic control-plane/provisionerd/workspace image
>     requirements NOT weakened). Public routes ledger-verified:
>     `router.rs:93` merges `embedded::cli_install::routes()` and
>     `:177` mounts `/cli-install` metadata; `embedded.rs:256-257`
>     handles `/install.sh`, `:277-303` owns the public cli-install
>     resources with `INSTALL_TEMPLATE_PATH` (`router.rs` +
>     `embedded.rs` = the server half of the four public routes
>     `/install`, `/api/v1/cli-install`, `/install.sh`,
>     `/cli/{*path}`). `site/static/install.sh` NEW and verified:
>     source template with `__LIBREDEV_ORIGIN__`/`__LIBREDEV_
>     VERSION__`/`__LIBREDEV_COMMIT__` placeholders, SIX documented
>     platforms, binary+checksum fetched separately and **the
>     binary is NOT executed until both checks pass** (`:6/:86-97`
>     — no insecure curl|sh). Canonical access_url/trusted-proxy
>     origin handling, hostile-header refusal, artifact path/hash
>     validation and honest unavailable responses recorded per
>     report (missing artifacts and version/artifact mismatches
>     never fabricated). Account-menu **Install CLI** link
>     ledger-verified `app-shell.svelte:200` + `app-shell.test.ts`
>     M (keyboard accessibility). Gate-113 dialog/helper has ZERO
>     install references (re-verified) — SSH-help and gate-115
>     integration remain DOCUMENTED HANDOFFS. **Files changed
>     (all verified present/M): ci.yml, publish-image.yml,
>     embedded.rs, router.rs, NEW site/src/routes/install/
>     +page.svelte/+page.ts/install.ts/install.test.ts,
>     app-shell.svelte + test, NEW site/static/install.sh, report.**
>     **ACTUAL EXPECTED SURFACE: 4 paths / 4 GET operations
>     (supersedes the earlier +2/+2 estimate), plus any
>     install/artifact manifest schema content decided by the
>     final handler/registry/machine drift probe. No migration
>     expected; route registration and generated artifacts remain
>     SURFACE-OWNER handoffs after consolidated clearance.** No
>     compilation, tests, workflow execution, artifact publication
>     or deployment performed. Required later (DEFERRED): compilation,
>     focused server/route tests, workflow review WITHOUT running
>     publication, pnpm site check/test/lint/format:check,
>     install-script security review and later EXPLICITLY
>     AUTHORIZED publication. Tests written but unexecuted under
>     the current restriction.**
> 115. **CLI installation-help integration (QUEUED — NOT
>     DISPATCHED; report `cli-installation-help-integration.md`
>     expected)** — known dependency, NOT a newly discovered gap:
>     after gates 112 AND 114 file final reports and release their
>     owned files, ONE directed lane may integrate
>     installation-related CLI help/version/flag exposure only,
>     with focused tests. Must NOT duplicate gate-112 identity/
>     global flags or gate-114 installation workflow and must NOT
>     edit domain modules. **Do NOT dispatch now.**
>     **UPDATE 19:55 — DEPENDENCY STATUS: part 1
>     **SATISFIED** (gate 114 final report filed, waits 114);
>     part 2 **OUTSTANDING** — gate 112's CLI identity/global-flags
>     final report is still pending. **Gate 115 REMAINS QUEUED
>     until gate 112 is ALSO final; do NOT dispatch installation
>     CLI/help integration against a changing API and do NOT report
>     the queued handoff as a new gap.** Joint 113/114 review must
>     keep the SSH-help link REVIEWED rather than invented; joint
>     112/114 review must cover final CLI help/version exposure.**
>     **UPDATE 20:00 — **DEPENDENCIES NOW BOTH
>     SATISFIED — GATE 115 IS ACTIVE** ( Nano, WRITE-ONLY):
>     part 1 gate 114 final report filed (waits 114); part 2 gate
>     112 final report now filed (waits 112). **Owner LIMITED to
>     `cli/cli.rs` + `cli/lib.rs` for installation help/version/
>     flag exposure, focused tests and expected report
>     `cli-installation-help-integration.md`.** Must inspect
>     gate-114's ACTUAL routes (`GET /install`, `/api/v1/cli-
>     install`, `/install.sh`, `/cli/{*path}`) and six-platform
>     SHA-256 sidecars + version/commit manifests; expose ONLY
>     required installation help/version/flag information for the
>     deployment-local install page, canonical origin, artifact
>     version/commit and checksum-verification steps. **No new
>     server route or fabricated download URLs when
>     manifest/artifact unavailable — honest unavailable state.**
>     Use inventory-driven `flag_names()`/config binding and
>     command-tree patterns; **DO NOT add static Args that
>     duplicate registration and trigger clap duplicate-id
>     debug_assert/panics**; if existing help/version machinery
>     suffices, make and test a justified no-change. Help/version
>     output uses canonical access_url/trusted-proxy configuration,
>     NEVER untrusted Host/Forwarded; no credentials/tokens/
>     private paths/private keys. Include checksum verification
>     BEFORE script execution and version/artifact mismatch
>     refusal. **PRESERVE: gate-112 publickey/users oidc-claims/
>     global flags + intentional refusals, gate-85 operator
>     commands, gate-94 prebuild/external groups, hidden
>     migrate/healthcheck, default-no-flag behavior and usage-2/
>     handled-1 idioms. Do NOT alter gate-113's SSH-help handoff
>     or add an unverified URL there.** Tests (WRITTEN, NOT
>     COMPILED): install help/version output, canonical origin vs
>     hostile Host, artifact version/commit + checksum
>     instructions, honest unavailable, no duplicate flag IDs/
>     debug_assert, no secrets/private paths, precedence and
>     unchanged gate-85/94/112 trees/hidden verbs. Required later
>     (DEFERRED): cargo check/test/cli/clippy/fmt + help/version
>     smokes; **no publication**. Expected CLI-only surface, zero
>     new server route/migration/OpenAPI schema change;
>     gate-114's actual 4 paths/4 GET operations remain a separate
>     surface-owner handoff. **Joint 112/114 review and gate-113's
>     reviewed SSH-help link remain OPEN.**
>     **UPDATE 20:05 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`cli-installation-help-integration.md`, 73 lines,
>     verified). **Deliverables ledger-verified: `cli/cli.rs`
>     adds opt-in `libredev version --install` + expanded
>     installation help/update guidance (`:187-189/:2380`);
>     `cli/lib.rs` uses `BuildInfo` for version/commit identity
>     (`:725`), credential-free `/api/v1/cli-install` metadata
>     handling (`:700/:1993`), canonical-origin validation,
>     six-platform artifacts, release paths and checksums, version
>     skew reporting (`:918/:942`) and refusal of unavailable or
>     mismatched artifacts WITHOUT exposing URLs or secrets.
>     Focused tests for help/tree stability, precedence, hostile
>     headers, unavailable artifacts, platform mapping and secret
>     redaction present (incl. `tests/operations.rs` hostile
>     cases). Report documents exact changes, coverage, handoffs
>     and deferred validation. **Lane ran ONLY `git diff --check`
>     — no compilation, tests, generation, commits, pushes,
>     deployments or publications.** Required later (DEFERRED):
>     `cargo check -p libredev-cli --all-targets`; `cargo test -p
>     libredev-cli`; `cargo clippy -p libredev-cli --all-targets`;
>     `cargo fmt --all -- --check`; focused `--help` and version
>     smokes. Expected CLI-only surface, ZERO new server route/
>     migration/OpenAPI schema change; gate-114's actual 4
>     paths/4 GET operations remain a separate surface-owner
>     handoff; generated artifacts untouched. **Joint 112/114
>     review and gate-113's reviewed SSH-help link remain
>     OPEN.** Uncommitted — DO NOT commit/push/publish.**
> 116. **Rust client explicit-clearing for default schedules
>     (ACTIVE lane, NANO, WRITE-ONLY; report
>     `default-schedule-client-explicit-clearing.md` expected)** —
>     realizes gate 111's critical handoff (waits 111, report
>     `:159-160`): the Rust client cannot yet send explicit
>     false/[] because `types::UserDefaultSchedule` uses
>     `skip_serializing_if` (ledger-verified `workspaces.rs:120-
>     130`). **Owner LIMITED to `crates/libredev-types/src/
>     workspaces.rs` schedule DTO/presence serialization and
>     directly related Rust client schedule methods/tests +
>     report.** Must distinguish ABSENT from explicit false/[]/
>     empty string/null TTL so clients can clear intentionally
>     while omitted fields still preserve server state. **Do NOT
>     remove every skip attribute and reintroduce silent clears;
>     use Option/presence-aware fields with
>     `skip_serializing_if="Option::is_none"` or a custom presence
>     serializer matching the server's `present_*` pattern and
>     EXACT wire names.** Keep `ttl_ms:null` clearing distinct
>     from null elsewhere=body error. Preserve source
>     compatibility where possible and document any unavoidable
>     public-type migration. **FORBIDDEN: gate-111 server/Svelte
>     files, gate-112 CLI identity files, gate-114 installation
>     files, generated/types.gen.ts, OpenAPI, authz-core,
>     boot/config, migrations or other active lanes.** Required
>     tests (WRITTEN, NOT COMPILED): absent omitted; explicit
>     false/[] included; true/nonempty included; null TTL included
>     only when intended; other nulls follow body-error contract;
>     exact wire JSON; legacy two-field preservation; explicit
>     clearing through server sparse merge; no per-workspace
>     fan-out. Required later (DEFERRED): focused types/client
>     tests, gate-111 PG scheduling suites, xtask route-contract
>     review. Expected no new route/migration and no intended
>     schema-shape change, but DTO optionality/serialization
>     changes REQUIRE final handler/registry/drift review.
>     **Joint 111/116 review OPEN until tests execute green.**
>     **UPDATE 19:57 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`default-schedule-client-explicit-clearing.md`, 150 lines,
>     verified). **New sparse DTO ledger-verified in types
>     `workspaces.rs`: `UpdateUserDefaultScheduleRequest` (`:405`)
>     with presence semantics — `autostart_schedule:
>     Option<String>`, **`ttl_ms: Option<Option<i64>>`** (outer
>     None=omitted, Some(None)=JSON null clear, Some(Some(n))=value),
>     `apply_to_existing_workspaces: Option<bool>`,
>     `excluded_workspace_ids: Option<Vec<uuid::Uuid>>`, all with
>     `skip_serializing_if="Option::is_none"` (`:405-434`) —
>     absent fields serialize omitted; Some(false)/Some(vec![])
>     serialize explicit clears; Some(String::new()) sends empty
>     autostart; null on non-TTL fields rejected at
>     deserialization. Serialization/presence tests present in-file
>     (incl. `:562` absent deserialization). **Client: additive
>     request trait `DefaultSchedulePutRequest` (`endpoints.rs:190-
>     192`) implemented for BOTH legacy `UserDefaultSchedule` AND
>     the new sparse DTO; schedule PUT methods accept
>     `&impl DefaultSchedulePutRequest` (`:1888-1903`) — existing
>     call syntax preserved, exactly ONE atomic PUT, no workspace
>     fan-out.** NEW `crates/libredev-client/tests/
>     default_schedule_client.rs` present. **Behavioral migration
>     honestly recorded (report): legacy DTO callers remain
>     source-compatible, but intentional clearing REQUIRES the NEW
>     sparse DTO — this is NOT unchanged behavior for every
>     caller.** Compilation/tests NOT run. Required later
>     (DEFERRED): focused libredev-types/libredev-client tests,
>     gate-111 PG workspaces_pg/workspace_authz_pg scheduling
>     suites, xtask route-contract/drift review. Expected no new
>     route/migration and no intended schema-shape change, BUT the
>     new public sparse DTO + changed serialization/optionality
>     REQUIRE final handler/registry/machine drift review — gate
>     111's 'registry already optional, no drift expected' is NOT
>     assumed without the probe, especially if the new DTO registers
>     as a new schema. **Joint 111/116 review remains OPEN until
>     tests execute green.** Uncommitted — DO NOT commit/push/
>     publish.**
> 117. **Typed-client custom-CA seam (ACTIVE lane, QWEN,
>     WRITE-ONLY; report `client-custom-ca-seam.md` expected)** —
>     HANDOFF 1 from gate 112 (waits 112): gate 112 reports that
>     `libredev-client` lacks a custom-CA seam, so typed-client
>     commands still use default roots under `--client-tls-ca-
>     file`. **Owner covers the ACTUAL libredev-client shared
>     client/transport construction + tests and `cli/src/
>     client.rs` ONLY for passing the already-reviewed config into
>     the SDK; `cli/lib.rs` and `cli/cli.rs` are FORBIDDEN because
>     gate 115 is ACTIVE.** Required: additive builder/parameter
>     seam preserving `Client::new` syntax and default roots when
>     unset, REPLACEMENT roots when configured, one reviewed
>     policy across reqwest/HTTP and all three WebSocket dial
>     sites, eager local credential-safe unreadable/malformed-PEM
>     failure BEFORE network, flag>env precedence and legacy
>     `CODER_*` aliases, and no private keys/tokens/PEM/credential
>     URLs in errors/Debug/logs. Tests (WRITTEN, NOT COMPILED):
>     self-signed CA over HTTP+WSS, unchanged public roots unset,
>     replacement-not-additive roots set, invalid/unreadable PEM
>     before network, precedence/aliases, all three WebSocket
>     sites sharing config, no token/private-key leakage and
>     `Client::new` source compatibility. Required later
>     (DEFERRED): focused client/CLI transport tests, local TLS
>     smokes, cargo check/clippy/fmt and joint 112/117 review.
>     Expected client/CLI-only surface, zero new server route/
>     migration/OpenAPI schema change.**
>     **UPDATE 20:10 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`client-custom-ca-seam.md`, 293 lines, verified).
>     **SDK seam ledger-verified in `libredev-client/src/lib.rs`:
>     private `tls: Option<Arc<rustls::ClientConfig>>` (`:181`)
>     excluded from Debug; additive `with_tls` (`:434`) /
>     `anonymous_with_tls` / `cookie_jar_with_tls` +
>     `tls_policy()` for `Arc::ptr_eq` proofs (`:431-434`);
>     `new`/`anonymous`/`cookie_jar`/`with_cookies` keep exact
>     call syntax + default roots. ONE reviewed config serves
>     EVERY dial: reqwest `tls_backend_preconfigured`
>     (`:484/:524`), parameter-evaluation WebSocket via
>     `connect_async_tls_with_config` + `Connector::Rustls`, and
>     shared `probe_client()` (`:521`, used `:655`) for browser-
>     handoff redirect probes — **LEDGER NOTE: `account.rs`
>     contains redirect types (`:241/:247`) but no direct
>     `probe_client` reference; the account.rs probe siting is
>     report-claimed, not independently confirmed.** Replacement
>     semantics preserved (SDK never merges bundle roots with
>     defaults). **CLI handoff verified: `pub fn typed_client(ctx)`
>     (`cli/src/client.rs:380`) passes the exact `Arc` from
>     `Context::resolve` (flag > env > deprecated `CODER_*`
>     alias, eager credential-safe PEM failures), with identity
>     test `:957-962`; gate-112 code untouched.** Tests WRITTEN,
>     NOT RUN: `client/tests/client_tls.rs` (real rustls wire
>     servers, rcgen CA + CA-signed localhost leaf, self-signed
>     trust over HTTPS+WSS, default roots unchanged unset,
>     exactly-bundle trust incl. empty-bundle-trusts-nothing,
>     shared-Arc proof, no credential/key leakage) and
>     `cli/tests/gate117_client_custom_ca.rs` (policy identity
>     through Context::resolve, zero-wire-traffic local failures,
>     flag > env > alias precedence + deprecation notice, plain-
>     HTTP unaffected) + inline unit tests in both crates. Report
>     records exact API diff, zero compatibility impact (additive),
>     honest offline-invariant replacement-check and rustls
>     provider notes; all edits cross-verified against vendored
>     sources (rcgen 0.14, tokio-tungstenite 0.30, reqwest 0.13) —
>     **nothing compiled or run.** **REMAINING HANDOFF verified:
>     exactly 5 `Client::new` sites in `cli/lib.rs` + 1 in
>     `external_workspaces.rs` (six total) must swap to
>     `client::typed_client(&ctx)`; those files belonged to gate
>     115 and are now released; report contains the call-shape
>     table. Until rewiring, typed commands behave exactly as
>     before.** Required before merge (DEFERRED): cargo
>     check/clippy/fmt + Cargo.lock refresh (client gains rustls +
>     4 dev-deps, no new lock crates expected), `cargo test -p
>     libredev-client --test client_tls`, `-p libredev-cli` client
>     tests + gate117 + gate112 suites, local TLS smokes after
>     rewiring. Expected client/CLI-only additive surface, zero
>     new server route/migration/OpenAPI schema change. **Joint
>     112/117 review OPEN until rewiring and tests complete.**
> 118. **Verbose injected-stream integration (QUEUED — NOT
>     DISPATCHED; report `verbose-injected-stream-integration.md`
>     expected)** — HANDOFF 2 from gate 112 (waits 112): per-
>     request verbose lines currently go to PROCESS stderr rather
>     than the injected stream. **Known dependency, NOT a newly
>     discovered gap: after gate 115 files its final report and
>     releases `cli/lib.rs` + `cli/cli.rs`, ONE nano lane may
>     route those lines through the injected stderr while
>     preserving the initial `debug:` block, `redact_secrets`
>     coverage (bearer/authorization/secret query params/userinfo
>     passwords), process-stderr fallback when no stream is
>     injected, flag>env precedence and legacy `CODER_*` aliases.
>     Owner LIMITED to `cli/lib.rs` and `cli/src/client.rs` for
>     stream plumbing + tests + report; NO gate-115 installation-
>     help or gate-117 SDK/domain edits, generated/OpenAPI/
>     authz-core/boot/config/migrations/other active lanes.** Tests
>     (WRITTEN, NOT COMPILED): injected-buffer capture,
>     process-stderr fallback, redaction, no duplicate logs and
>     unchanged existing commands. **Do NOT dispatch now.**
>     **UPDATE 20:05 — DEPENDENCY REFINEMENT: part 1
>     **SATISFIED** (gate 115 final report filed and released
>     `cli/cli.rs` + `cli/lib.rs`, waits 115), BUT gate 118
>     **REMAINS QUEUED**: gate 117's ACTIVE typed-client custom-CA
>     lane also owns `crates/libredev-cli/src/client.rs` for the
>     configuration handoff — dispatching verbose injected-stream
>     integration now would create CONCURRENT EDITS in that shared
>     file. **Keep gate 118 queued until BOTH gate 115 AND gate
>     117 file final reports and release their owned files. Do
>     NOT dispatch now and do NOT report the delay as a new
>     gap.** When eventually dispatched, owner remains limited to
>     `cli/lib.rs` + `cli/src/client.rs` for stream plumbing +
>     tests + expected report
>     `verbose-injected-stream-integration.md`: route gate-112's
>     per-request verbose lines through the injected stderr while
>     preserving the initial `debug:` block (version, URL, token
>     SOURCE never value, header names, TLS policy, TTY state),
>     `redact_secrets` (bearer/authorization/secret query
>     params/userinfo passwords), process-stderr fallback when no
>     stream is injected, flag>env precedence and legacy `CODER_*`
>     aliases. NO gate-115 installation-help or gate-117 SDK/
>     domain edits, generated/OpenAPI/authz-core/boot/config/
>     migrations/other active lanes. Tests (WRITTEN, NOT
>     COMPILED): injected-buffer capture, process-stderr fallback,
>     redaction, no duplicate logs, unchanged existing commands.
>     Required later (DEFERRED): cargo check/test/cli/clippy/fmt
>     + focused verbose smokes; **joint 112/118 review OPEN**.
>     Expected CLI-only surface, zero new server route/migration/
>     OpenAPI schema change.**
>     **UPDATE 20:10 — **BOTH DEPENDENCIES NOW
>     SATISFIED — GATE 118 IS ACTIVE as a COMBINED CLI
>     transport/diagnostics lane (QWEN, WRITE-ONLY)**: gate 115
>     installation help final (waits 115) AND gate 117 custom-CA
>     seam final (waits 117) have released their files. **Combining
>     is REQUIRED because verbose stream plumbing and the six
>     call-site swaps share `cli/lib.rs`; do NOT create a separate
>     gate 119 or dispatch concurrent edits.** Owner LIMITED to
>     `cli/lib.rs`, `cli/src/client.rs`, `cli/src/external_
>     workspaces.rs`, focused tests and expected report
>     `verbose-injected-stream-integration.md` **including gate
>     117's call-site table**. FORBIDDEN: gate-115 installation-
>     help behavior changes, gate-117 SDK/domain modules, cli/cli.
>     rs unless a genuinely required registration fix is reported,
>     generated/types.gen.ts, OpenAPI, authz-core, boot/config,
>     migrations, Svelte or other active-lane files. **WORK PACKAGE
>     A (verbose): route gate-112's per-request verbose lines
>     through INJECTED stderr instead of PROCESS stderr,
>     preserving the initial `debug:` block (version, URL, token
>     SOURCE never value, header names, TLS policy, TTY state),
>     `redact_secrets` for bearer/authorization/secret query
>     params/userinfo passwords, process-stderr fallback when no
>     stream is injected, flag > env precedence and legacy
>     `CODER_*` aliases; avoid duplicate logs; preserve
>     handled-error/exit-code behavior and every command tree/
>     hidden verb. **WORK PACKAGE B (TLS call sites): swap the six
>     `Client::new` sites (5 in cli/lib.rs + 1 in
>     external_workspaces.rs — ledger-recounted exactly 5+1)
>     to `client::typed_client(&ctx)` using gate 117's call-shape
>     table; preserve the exact `Arc` from Context::resolve;
>     do NOT miss targeted sites or change unrelated `Client::new`
>     uses; document intentional remaining uses.** Preserve the
>     gate-117 transport contract across every rewired command
>     (one reviewed config for reqwest + parameter-evaluation
>     WebSocket + both browser-handoff redirect probes; default
>     roots unchanged unset; configured bundle REPLACES not
>     merges; `Client::new`/`anonymous`/`cookie_jar`/
>     `with_cookies` source-compatible; private tls excluded from
>     Debug; `tls_policy()` for Arc::ptr_eq; plain HTTP
>     unaffected). **PRESERVE gate-115 `version --install`,
>     BuildInfo identity, credential-free cli-install metadata
>     handling, canonical-origin/six-platform/release-path/
>     checksum validation, version-skew reporting and
>     unavailable/mismatched-artifact refusal — do NOT alter
>     installation help or artifact behavior while rewiring.**
>     Tests (WRITTEN, NOT COMPILED): injected-buffer capture,
>     process-stderr fallback, bearer/authorization/secret-query/
>     userinfo redaction, no duplicate logs, all six call sites on
>     typed_client, self-signed CA trust over HTTPS+WSS through
>     rewired commands, default roots unchanged unset,
>     exactly-bundle trust incl. empty-bundle-trusts-nothing,
>     shared-Arc identity, invalid/unreadable PEM failing before
>     wire traffic, flag > env > alias precedence + deprecation
>     notice, plain-HTTP behavior, installation help/version
>     stability, no credential/key leakage — following
>     `client/tests/client_tls.rs` + `cli/tests/
>     gate117_client_custom_ca.rs` patterns without re-
>     implementing domain fakes. Required later (DEFERRED): cargo
>     check/clippy/fmt + Cargo.lock refresh; `cargo test -p
>     libredev-client --test client_tls`; `cargo test -p
>     libredev-cli` incl. client tests, gate117, gate112, gate-115
>     help tests and new verbose/call-site tests; local TLS smokes
>     after rewiring. Expected CLI/client-only surface, zero new
>     server route/migration/OpenAPI schema change; generated
>     artifacts other than Cargo.lock resolution untouched.
>     **Joint 112/117/118 review OPEN until tests execute
>     green.**
>     **UPDATE 20:18 — REPORT FILED: **COMPLETE /
>     REPORT RECEIVED / VALIDATION PENDING, NOT CLEARED**
>     (`verbose-injected-stream-integration.md`, 303 lines,
>     verified). **Sink seam ledger-verified in `cli/src/client.
>     rs`: `VerboseSink` (`:403`), task-installed static (`:406`),
>     `with_verbose_sink` (`:413`), `buffering_verbose_sink`
>     (`:426`), `verbose_sink_installed` (`:435`), emit/flush/
>     eprintln!-fallback docs (`:398-453`) — design chosen over
>     signature/Context changes that would have broken ~20 call
>     sites and 9 non-owned struct literals (report-claimed
>     rationale). `execute_with_input` installs a buffering sink
>     and drains captured lines into the caller's injected `err`
>     (`lib.rs:651-652`); `main()` installs a live
>     `Mutex<Stderr>` sink so the real binary keeps streaming
>     (`lib.rs:729/:736-737`); exact `eprintln!` process-stderr
>     behavior remains the no-sink fallback — one destination per
>     line, no duplicates. `debug:` block, `redact_secrets`
>     vocabulary, flag > env > `CODER_*` precedence, exit codes
>     and command tree untouched. **Six-site typed-client
>     rewiring executed in full and ledger-verified: `cli/lib.rs`
>     `:1149/:1374/:1706/:2241` (publickey, users oidc-claims,
>     prebuilds, vault batch-import arms) + `:6281`
>     (`profile_client`); `external_workspaces.rs:301`
>     (`TypedCredentials::new`). **Grep `Client::new` hits in
>     both files are COMMENTS ONLY** (`lib.rs:1148`,
>     `external_workspaces.rs:299`) documenting the swap — no
>     constructor calls remain; intentional remaining uses
>     (test-local clients in prebuilds.rs, SDK suites) documented
>     in the report.** Tests WRITTEN, NOT COMPILED/RUN: NEW
>     `tests/gate118_verbose_injected_stream.rs` present
>     (injected-buffer capture with no-duplication + single-
>     request pins, fallback self-spawn subprocess, userinfo/
>     secret-query redaction, `-vv`-over-env and
>     `CODER_SESSION_TOKEN` deprecation honesty, source scan
>     pinning all six sites, real rustls HTTPS server with rcgen
>     CA + CA-signed localhost leaf driving actual rewired
>     `users oidc-claims` and `publickey` over a private CA,
>     default-roots-unchanged + foreign-bundle rejection,
>     zero-socket local PEM failures, shared-Arc `ptr_eq` proof,
>     WSS round trip, plain-HTTP stability, gate-115
>     `version --install` credential-free/help/refusal/tree
>     stability) + inline `client.rs` sink unit tests.
>     **TWO CONSEQUENTIAL OWNERSHIP EXCEPTIONS FLAGGED AND KEPT
>     VISIBLE: (1) `tests/gate94_cli_registration.rs` prebuilds-
>     arm text pin updated to `client::typed_client(&ctx)?` with
>     delegation contract preserved (verified `:312-317`);
>     (2) `crates/libredev-cli/Cargo.toml:71` adds ONE dev-
>     dependency `tokio-rustls = "0.26"` (diff +7 lines),
>     mirroring gate-117's client pin, already vendored so no new
>     lock crates expected, required for HTTPS/WSS wire tests —
>     documented ownership exceptions, NOT silent scope creep.**
>     Report includes the six-site rewiring table (replacing
>     gate-117's handoff table), mechanism docs, honest
>     ordering/fallback caveats, remaining intentional
>     `Client::new` uses, risks and full validation checklist.
>     **STILL REQUIRED (not done, DEFERRED): `cargo check`/
>     clippy/fmt + Cargo.lock refresh; `cargo test -p
>     libredev-client --test client_tls`; `cargo test -p
>     libredev-cli` (client tests, gate117, gate112, gate-94/95/
>     115/118 suites); local private-CA smoke plus one public-CA
>     replacement check. Joint 112/117/118 review stays OPEN
>     until those run green.** Expected CLI/client-only surface,
>     zero new server route/migration/OpenAPI schema change;
>     generated artifacts other than Cargo.lock/Cargo.toml
>     dependency resolution untouched. **GATE-117 HONESTY NOTE
>     PRESERVED: `account.rs` holds redirect types but no direct
>     `probe_client` reference was independently confirmed
>     there — that probe siting remains REPORT-CLAIMED, not
>     verified fact; inspect gate 118's report/current code
>     before marking it resolved. Do NOT claim shared
>     `probe_client()` in `account.rs` is proven merely because
>     gate 117's summary described it.** All work uncommitted; no
>     commits/pushes/deploys.**
> 119. **Loadtest CLI registration (ACTIVE lane, NANO,
>     WRITE-ONLY; report `loadtest-cli-registration.md` pending)** —
>     retry audit finding. **EVIDENCE ledger-verified:
>     `libredev-loadtest/Cargo.toml` defines a `cli` feature
>     (`cli = ["dep:clap"]`) and `src/cli.rs:1-5` documents the
>     intended `Command::Loadtest` + `run_cli` seam with scenario
>     names incl. `stream_fanout` (`:30-36`); `libredev-cli/
>     Cargo.toml` has ZERO loadtest refs and `cli/cli.rs` has ZERO
>     Loadtest refs — the documented workflow is UNREACHABLE;
>     `e2e/load/stream_fanout.toml:9-11` instructs `libredev
>     loadtest stream_fanout`.** REQUIRED: add libredev-loadtest
>     with cli feature to libredev-cli dependencies WITHOUT
>     duplication; register `Command::Loadtest` + dispatch using
>     existing run_cli/scenario parser APIs, preserving scenario
>     names incl. stream_fanout, output rendering and
>     success/usage/operational exit codes. **Keep experimental
>     status honest: do NOT claim stable API or live measurements
>     until gate 120's real AgentControl lands — registration alone
>     does NOT make live scenarios operational (joint 119/120
>     rule).** Owner LIMITED to libredev-cli/Cargo.toml, cli/cli.
>     rs, cli/lib.rs, Cargo.lock resolution, focused command-tree/
>     dispatch tests + report. FORBIDDEN: driver.rs/run.rs (gate
>     120), logging/config files (gate 121), generated/OpenAPI/
>     authz-core/boot/config/migrations/Svelte/other active lanes.
>     Expected CLI-only additive dependency/command, no new server
>     route/migration/OpenAPI schema change. Tests (WRITTEN, NOT
>     COMPILED): clap variant/help/scenario parsing incl.
>     stream_fanout, dispatch calling correct run_cli scenario/
>     args, output, success/usage/operational exit codes,
>     exactly-once dependency/feature/command registration and
>     unchanged gate-85/94/112/115 trees/hidden verbs. Required
>     later (DEFERRED): cargo check/test/cli/clippy/fmt +
>     loadtest --help/scenario smokes AFTER gate 120 lands.
>     Coder cli/root.go:165-178 + cli/exp_scaletest.go:257-330
>     are behavioral reference only; respect LICENSE.enterprise.**
>     **UPDATE 20:29 — REPORT FILED: **REGISTRATION
>     COMPLETE / REPORT RECEIVED / VALIDATION PENDING, NOT
>     CLEARED — LIVE SCENARIOS STILL DEPENDENT ON GATE 120**
>     (`loadtest-cli-registration.md`, 128 lines, verified).
>     **Deliverables ledger-verified: `libredev-cli/Cargo.toml:38`
>     adds `libredev-loadtest = { path = "../libredev-loadtest",
>     features = ["cli"] }`; `Cargo.lock` libredev-cli dependencies
>     include `"libredev-loadtest"` (parsed and confirmed);
>     `cli/cli.rs:144` registers `Loadtest(Box<libredev_loadtest::
>     cli::LoadtestArgs>)` with the experimental/unstable doc
>     (`:143` 'unstable; not a stable public API'); `cli/lib.rs`
>     validates scenarios through `ScenarioId` (`:1196`) and
>     delegates to `libredev_loadtest::cli::run_cli` (`:1201`).
>     NEW `tests/gate119_loadtest_cli_registration.rs` present
>     (9 test attrs counted — parsing, help, dispatch, rendering,
>     exit-code, registration-count, blocked-report and
>     earlier-command-tree coverage per report). Report documents
>     exact changes, limitations and handoff; lane ran only
>     read-only whitespace checks — **no compilation, tests,
>     formatters, generators, commits, pushes, deployments or
>     live-system access**. Required later (DEFERRED): `cargo
>     check -p libredev-cli --all-targets`; `cargo test -p
>     libredev-cli`; `cargo clippy -p libredev-cli --all-targets`;
>     `cargo fmt --all -- --check`; after gate 120 lands, `libredev
>     loadtest --help` and authorized scenario smokes. **Registration
>     alone does NOT make live scenarios operational — real
>     AgentControl remains gate 120's responsibility.** Expected
>     CLI-only additive dependency/command surface, zero new server
>     route/migration/OpenAPI schema change; experimental status,
>     exactly-once registration, run result codes, operational
>     exit-1 mapping, blocked-report coverage and earlier command
>     trees/hidden verbs preserved. **Joint 119/120 review OPEN
>     until real scenarios pass.** Uncommitted — DO NOT
>     commit/push/publish.**
> 120. **Loadtest live AgentControl (ACTIVE lane, QWEN,
>     WRITE-ONLY; report `loadtest-live-agent-control.md`
>     pending)** — retry audit finding. **EVIDENCE ledger-
>     verified: `driver.rs:211-215` `LoadDriver::as_agent_control`
>     default returns None; `:1060-1063` explicitly says live
>     implementation is deliberately not implemented (BLOCKED);
>     ONLY the fake driver supplies capability (`:981-982`
>     `self.opts.agent_control.then_some(...)`); scenarios report
>     BLOCKED in run.rs (BLOCKED mechanics + separate payload-seq
>     limitation at `:549` ledger-verified).** USER IMPACT: even
>     after CLI registration, live reconnect-churn, metadata-
>     batch, transition and synthetic-fanout scenarios remain
>     BLOCKED rather than measuring real behavior — DISTINCT from
>     the accepted payload-seq limitation. **REQUIRED: implement
>     AgentControl for RestDriver using the existing agent API with
>     explicit harness-owned connection/kill lifecycle, bounded
>     polling/honest errors and mock-server tests for reconnect
>     detection, metadata visibility, transitions and fanout. Do
>     NOT substitute fake measurements.** Create/connect actual
>     agent session with existing credentials and close/kill via
>     RAII-style guard on success/error/panic/timeout — no leaked
>     sessions/tasks/sockets/processes. Bounded poll intervals/
>     deadlines/response-byte/participant/message caps and honest
>     unavailable/unsupported errors. Reconnect detection uses
>     actual connection state; metadata batch uses actual agent
>     metadata reports; transition/fanout uses real publish/
>     subscribe flows with bounded participants/messages and real
>     measurements. **PRESERVE the separate payload-seq limitation:
>     real AgentLog/JobLog payloads lack seq, so log_payload_gaps
>     remains BLOCKED pending product sequence/completeness
>     decision — do NOT invent seq fields or claim it is fixed;
>     if a scenario requires per-source sequence, return honest
>     BLOCKED/unsupported with reason rather than fabricated
>     completeness.** Owner LIMITED to libredev-loadtest/src/driver.
>     rs, run.rs only for scenario capability wiring if required,
>     directly related existing agent API/client modules in the
>     loadtest crate, focused mock-server tests + report. FORBIDDEN:
>     libredev-cli/Cargo.toml, cli/cli.rs, cli/lib.rs or Cargo.lock
>     (gate 119), logging/config files (gate 121), generated/OpenAPI/
>     authz-core/boot/config/migrations/Svelte/other active lanes.
>     No new public server route expected; essential route need
>     leaves a reviewed handoff. Tests (WRITTEN, NOT COMPILED, no
>     live systems contacted): actual reconnect detection, metadata
>     visibility, transition/fanout behavior, cleanup on
>     success/error/panic/timeout, bounded polling/no hangs,
>     response/message bounds, honest unsupported errors and
>     preserved payload-seq BLOCKED where required. Required later
>     (DEFERRED): focused loadtest/mock-agent tests, cargo
>     check/test/cli/clippy/fmt for libredev-loadtest, and live
>     scenario smokes ONLY after gate 119 registration AND explicit
>     environment authorization. **Joint 119/120 review OPEN until
>     real scenarios pass; CLI registration alone is insufficient.**
>     Coder coderd/coderd.go:1903-1958 + scaletest/agentconn/run.go:
>     58-75 are behavioral reference only; respect LICENSE.enterprise.**
> 121. **File logging sink (QUEUED — NOT DISPATCHED; report
>     `file-logging-sink.md` expected)** — retry audit finding +
>     known dependency. **EVIDENCE ledger-verified: config
>     `lib.rs:1516-1525` documents `LogConfig` (file output
>     option) and `:3490` binds `--log-file`/`LIBREDEV_LOG_FILE`/
>     `log.file`; `cli/lib.rs` calls `guard_log_file` before tracing
>     init (`:5204`, fn `:5359` — PATH/LINE REFINEMENT vs the
>     dispatched `:5201-5209/:5354-5367`) and rejects configured
>     paths; `server/src/ops/mod.rs:93-102` maps ONLY filter/format
>     into LogOptions and DISCARDS the path.** Operator can set
>     log.file/LIBREDEV_LOG_FILE/--log-file but server startup
>     rejects it, so the documented optional output file cannot be
>     used. **DEPENDENCY: gate 121 stays QUEUED until gate 119 files
>     its final report and releases `cli/lib.rs`, which is shared
>     with loadtest dispatch. Do NOT dispatch now or edit that file
>     concurrently; this is a KNOWN DEPENDENCY, not a new gap.**
>     Eventual owner LIMITED to libredev-config/src/lib.rs, cli/lib.
>     rs for guard_log_file/tracing initialization, server ops/mod.
>     rs, libredev-common/src/logging.rs, directly related logging
>     tests + report. Required eventual implementation: thread the
>     optional path through BOTH logging initialization paths and
>     add a redacting file MakeWriter with appropriate permissions,
>     flushing, rotation and error handling. **Remove the boot
>     refusal ONLY after the sink works**; tests for default stderr
>     behavior, human/JSON output, redaction and invalid paths. If
>     file logging is intentionally excluded, the public option
>     should instead be explicitly removed/deprecated rather than
>     accepted then rejected. FORBIDDEN: cli/cli.rs, loadtest files
>     (gates 119/120), generated/OpenAPI/authz-core/migrations/other
>     active lanes. Expected logging behavior/config content only,
>     no new public route/migration/OpenAPI schema change; final
>     diff review. Eventual tests (WRITTEN, NOT COMPILED): default
>     stderr unchanged, human/JSON file output, secret redaction,
>     restrictive permissions where supported, flush on
>     events/shutdown, bounded rotation, invalid/unwritable paths
>     failing early with credential-safe errors, no private logs,
>     concurrent-write integrity, boot refusal removed only after a
>     working sink. Required later (DEFERRED): focused logging/
>     config/server tests, cargo check/clippy/fmt, local file-sink
>     smokes. Coder codersdk/deployment.go:1492-1497 +
>     cli/clilog/clilog.go:76-125 are behavioral reference only;
>     respect LICENSE.enterprise. **Joint 119/121 review required,
>     with optional gate-120 coordination for loadtest logging.**
>     **UPDATE 20:29 — **DEPENDENCY SATISFIED — GATE 121
>     IS ACTIVE** ( Nano, WRITE-ONLY): gate 119's final report is
>     filed and has released `cli/lib.rs` (waits 119). **Owner
>     LIMITED to `libredev-config/src/lib.rs`, `cli/lib.rs` for
>     `guard_log_file` and tracing initialization,
>     `libredev-server/src/ops/mod.rs`, `libredev-common/src/
>     logging.rs`, directly related logging tests and expected
>     report `file-logging-sink.md`. Do NOT edit `cli/cli.rs` (no
>     new command required), gate-119/120 loadtest files, generated/
>     OpenAPI/authz-core/migrations/Svelte/other active lanes.**
>     **EVIDENCE PRESERVED (ledger-verified): config `lib.rs:1516-
>     1525` documents `LogConfig.file` as optional output and
>     `:3490-3493` binds `--log-file`/`LIBREDEV_LOG_FILE`; `cli/lib.
>     rs` calls `guard_log_file` before tracing init and rejects
>     every configured path — latest ledger refinement places the
>     guards at `:5204` and `:5359` rather than the initially
>     dispatched ranges; `server/src/ops/mod.rs:93-102` maps ONLY
>     filter/format into LogOptions and DISCARDS the path;
>     `libredev-common/src/logging.rs:72-80/:273-280` has no file
>     destination in LogOptions or subscriber initialization.
>     Operator can set log.file/LIBREDEV_LOG_FILE/--log-file but
>     startup rejects it, so the documented optional output file
>     cannot be used.** **REQUIRED implementation: thread the
>     optional path through BOTH logging initialization paths (CLI
>     and server/ops), preserving filter/format mapping and ensuring
>     the path is no longer discarded. Add a redacting file
>     MakeWriter with appropriate restrictive permissions where
>     supported, flushing on events and shutdown, bounded rotation
>     and honest error handling. Preserve default stderr when no
>     file is configured and avoid duplicate output to unintended
>     destinations. **Remove the boot refusal ONLY after the file
>     sink works end-to-end.** Invalid/unreadable/unwritable paths
>     must fail early with credential-safe errors and no partial/
>     private log disclosure. If file logging is intentionally
>     excluded instead, explicitly remove or deprecate the public
>     option rather than an accepted-then-rejected no-op. Preserve
>     human/JSON formats, existing secret redaction, filter/format
>     behavior, concurrent-write integrity and graceful shutdown.
>     **Never log private keys, tokens, PEM contents or
>     credential-bearing URLs.** Tests (WRITTEN, NOT COMPILED):
>     default stderr unchanged, human and JSON file output, secret
>     redaction, restrictive permissions where supported, flush on
>     events and shutdown, bounded rotation, invalid/unwritable
>     paths failing early with credential-safe errors, no private
>     logs, concurrent-write integrity, and boot refusal removed
>     only after a working sink. Required later (DEFERRED): focused
>     logging/config/server tests, `cargo check -p libredev-common
>     -p libredev-config -p libredev-server -p libredev-cli`,
>     `cargo clippy --all-targets` for those crates, `cargo fmt
>     --all -- --check`, and local file-sink smokes. **Joint 119/121
>     review REQUIRED, with optional gate-120 coordination for
>     loadtest logging.** Expected logging behavior/config content
>     only, no new public route/migration/OpenAPI schema change;
>     final actual diff review required. Coder codersdk/
>     deployment.go:1492-1497 and cli/clilog/clilog.go:76-125 are
>     behavioral reference only; respect LICENSE.enterprise.**
>
> **UPDATE 2026-12-25 — LIVE STATUS INTEGRATION (gates 108/109/120/
> 121; WRITE ONLY; all earlier entries preserved as dated history):**
>
> - **Gate 121 — REPORT FILED; IMPLEMENTATION COMPLETE BUT WRITE-ONLY /
>   VALIDATION-PENDING, NOT CLEARED.** `reports/file-logging-sink.md`
>   is filed and records `log.file` implementation through CLI/server
>   plain and OTLP initialization, removal of the old guard, and a
>   redacting `FileWriter` with Unix `0600`, read/write open validation,
>   5 MiB rotation with one backup, per-event flush and explicit
>   shutdown, mutex-protected writes, and exactly one destination (file
>   or stderr, never both). Human/JSON formatting and existing redaction
>   are preserved, including PEM and sensitive-query scrubbing. Tests
>   are **WRITTEN BUT NOT COMPILED OR EXECUTED**. No new route,
>   migration, OpenAPI schema, or generated surface is claimed.
>   Compilation, focused tests, clippy, formatting, local smokes, final
>   actual diff review, and joint 119/121 review remain **OPEN**. The
>   report's accidental `rustc --version` probe is retained only as
>   report history: it did not compile project code or produce build
>   artifacts and is not evidence of project compilation.
> - **Gate 120 — RESUMED / EXISTING CHECKPOINT CODE UNDER VERIFICATION,
>   NOT COMPLETE OR VALIDATED.** The user explicitly resumed this gate
>   on 2026-12-25 in **WRITE ONLY** mode. `reports/loadtest-live-agent-
>   control.md` was absent at dispatch and remains absent at this
>   integration. Current HEAD `d92981f` already contains substantial
>   `RestDriver` `AgentControl` code in
>   `crates/libredev-loadtest/src/driver.rs` (session/heartbeat
>   lifecycle around `:1587-1613`, `as_agent_control()` returning
>   `Some(self)` at `:1910-1912`, and `impl AgentControl for RestDriver`
>   beginning at `:2064`). Therefore the old cancelled/default-`None`
>   handoff and ledger wording remain history, not a description of
>   current HEAD. This source presence is **not** completion,
>   compilation, test, or live-scenario evidence; verification remains
>   open. Payload-`seq` remains **separately BLOCKED** pending a product
>   sequence/completeness decision; do not invent `seq` or claim that
>   limitation is fixed.
> - **Gate 109 — INSPECTION LAUNCHED / NOT COMPLETE.** A 2026-12-25
>   inspection was launched. The existing
>   `reports/idle-reaper-connection-close-fix.md` claims earlier
>   `cargo check --offline -p libredev-db --lib` **PASS** and
>   `cargo test --offline -p libredev-db --lib idle_reaper` **PASS**
>   (6 passed), while separately recording two out-of-scope pool-test
>   failures; the 2026-12-24 wrap-up calls the lane **PAUSED**. Both
>   are preserved as dated claims. **No new validation was run in this
>   wave**, and the report alone does not make gate 109 complete or
>   cleared.
> - **Gate 108 — QUEUED / NO BUILD AUTHORIZATION.** The 53-error client
>   compile triage remains queued and must not be dispatched for builds
>   under the current restrictions.
> - **Surface and restrictions:** the consolidated OpenAPI/SDK **HOLD**
>   and **WRITE ONLY** restrictions remain active. The generated
>   baseline remains **246 paths / 330 operations / 169 schemas** and
>   **200 TypeScript exports** unless actual mounted review proves
>   otherwise. No mounted surface review, regeneration, or generated-
>   artifact hand edit was performed for this update.
>
> This integration made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new
> validation**.
>
> **UPDATE 2026-12-25 — COORDINATION STATUS INTEGRATION (gates 109/122–131;
> WRITE ONLY; all earlier entries preserved as dated history):**
>
> - **Gate 109 — INSPECTION RESULT RECORDED / NOT CLEARED.** The production
>   `close(conn)` repair is statically correct for SQLx's by-value
>   `Connection::close`; that source inspection is not a new compile or test
>   pass. The current close-wait test is nondeterministic because its single
>   `yield_now()` does not prove that the reaper entered `wait_closed`: close
>   can win the race and the join can pass without interrupting an existing
>   wait. The two `pool.rs` failures are separate test-contract failures,
>   handled under gate 123 rather than folded into gate 109. The broad
>   server/drop shutdown claim is unsubstantiated; explicit `Pool::close`
>   behavior does not establish actual server/database shutdown or drop/
>   strong-`PgPool`/reaper ownership behavior. **No new validation ran for
>   this inspection or coordination update.**
> - **Gate 122 — ACTIVE / WRITE ONLY / NOT CLEARED.** Narrow `idle_reaper`
>   test-only handshake and documentation hardening: the test signals only
>   after the real wait future is polled `Pending`, and the docs are narrowed
>   to proven explicit `Pool::close` behavior without claiming server
>   shutdown integration. Expected report:
>   `reports/idle-reaper-close-wait-hardening.md` (present and inspected);
>   the rewritten test is written, not run.
> - **Gate 123 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/pool-test-contract-repairs.md` is filed. `RecordingSigner` now
>   counts failed invocations before returning `SignerFailed`; the factory
>   test compares `factory.base` directly so both sides use the matching
>   inner `PgConnectOptions` `Debug` shape. No production logic changed, and
>   the focused tests and complete pool module were not run.
> - **Gate 124 — ACTIVE READ-ONLY / NOT CLEARED.** Review actual
>   server/database shutdown and strong-`PgPool`/reaper ownership. No source
>   edit or live shutdown was performed; the broad shutdown claim remains
>   unsubstantiated until this review returns.
> - **Gate 125 — ACTIVE WRITE ONLY / NOT CLEARED.** Gate 65 trailer-preserving
>   timeout body wrapper. Trailer loss remains a **blocker until the source
>   fix and later validation**; expected report:
>   `reports/http-trailer-preservation.md`. Any `Cargo.lock` refresh remains
>   a handoff; this coordination update makes no generated edit.
> - **Gate 126 — ACTIVE WRITE ONLY / NOT CLEARED.** Gates 64/73 coordinated
>   credential mint/retire atomicity and reference-aware expired-material
>   clearing. The semantics guardrail requires a **main-agent decision if a
>   reference-blind sweep is intended**; it must not be silently treated as
>   equivalent. Expected report:
>   `reports/agent-credential-retirement-coordination.md`.
> - **Gate 127 — ACTIVE WRITE ONLY / NOT CLEARED.** Gate 75 follow-up for
>   defensive foreign-row verification of `owner=me` resolution in both CLI
>   and SDK. Expected report: `reports/owner-me-resolution-verification.md`.
> - **Gate 128 — ACTIVE WRITE ONLY / NOT CLEARED.** Gate 76 follow-up for the
>   undefined `deleteOpen` and three variables-page identity-losing links.
>   Expected report: `reports/template-identity-variable-links-repair.md`.
> - **Gate 129 — ACTIVE WRITE ONLY / NOT CLEARED.** Gate 110 follow-up for
>   sensitive URL-scheme redaction in server and browser. Expected report:
>   `reports/coordinator-scheme-redaction.md`.
> - **Gate 130 — ACTIVE WRITE ONLY / NOT CLEARED.** Gates 111/116 follow-up
>   for per-user serialization of sparse schedule read-merge-write,
>   including the absent-first-write case. Expected report:
>   `reports/default-schedule-concurrent-merge.md`.
> - **Gate 131 — ACTIVE WRITE ONLY / NOT CLEARED.** Svelte TTL tri-state/
>   inheritance, `owner=me` workspace scope, and the all-seen cursor-cycle
>   failure. Expected report: `reports/schedule-ui-ttl-owner-pagination.md`.
> - **Previous-wording qualification — CURRENT STATUS IS NOT CLEARED.** The
>   newly evidenced findings in gates 127–131 qualify earlier dated
>   completion/clearance wording for gates **75, 76, 110, 111 and 116**.
>   Those old entries are not rewritten; **none of those gates is cleared by
>   the current ledger status**, and the follow-up lanes above remain active.
> - **Surface rows — OWED / NOT EDITED; consolidated HOLD remains.** Gate 77's
>   optional `organization` query on the existing available-owners operation;
>   gate 110's **+1 path / +1 GET**, DTO registration/reference and inventory
>   classification; and gates 111/116's nullable `ttl_ms` request content and
>   careful `UpdateUserDefaultScheduleRequest` schema registration/nullability
>   all remain **OWED**. No surface row, inventory classification, OpenAPI/SDK
>   artifact, or generated file was edited; the consolidated **HOLD** remains
>   active.
> - **Audit, queue and restrictions:** a fresh cumulative gap audit remains
>   **QUEUED** until the active implementation/review lanes return, avoiding
>   an audit of transient edits. Gate 108 remains **QUEUED / NO BUILD
>   AUTHORIZATION**. **WRITE ONLY** and **no commit/push/deploy** remain
>   active.
>
> This coordination update made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new
> validation**.
>
> **UPDATE 2026-12-25 — COORDINATION ADDENDUM (gates 122–143; WRITE ONLY;
> all earlier entries preserved as dated history):** Report presence was
> re-checked immediately before this insertion. Only the four named reports
> now present are marked **REPORT FILED** below; expected reports still absent
> remain **ACTIVE** or **QUEUED** as assigned, not cleared.
>
> - **Gate 122 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/idle-reaper-close-wait-hardening.md` exists. The test-only
>   `SignaledSqlxPool` handshake signals after the real wait future returns
>   `Pending`; production logic is unchanged and validation remains pending.
> - **Gate 123 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/pool-test-contract-repairs.md` exists. The signer counter and
>   `factory.base` repairs are test-only; no production logic changed and
>   validation remains pending.
> - **Gate 124 — ACTIVE READ-ONLY / NOT CLEARED.** The assigned shutdown review
>   remains actual server/database shutdown and strong-`PgPool`/reaper
>   ownership; no broad shutdown claim is cleared by gates 122/123.
> - **Gate 125 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/http-trailer-preservation.md` now exists. The trailer-preserving
>   timeout body wrapper scope is retained; its tests and wire validation
>   remain pending, and its direct dependency remains subject to the lockfile
>   blocker below.
> - **Gate 126 — ACTIVE WRITE ONLY / NOT CLEARED.** Coordinated credential
>   mint/retire atomicity and reference-aware expired-material clearing retain
>   their assigned scope. Expected report:
>   `reports/agent-credential-retirement-coordination.md` (absent at this
>   check).
> - **Gate 127 — ACTIVE WRITE ONLY / NOT CLEARED.** Defensive foreign-row
>   verification of `owner=me` resolution in both CLI and SDK retains its
>   assigned scope. Expected report:
>   `reports/owner-me-resolution-verification.md` (absent at this check).
> - **Gate 128 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/template-identity-variable-links-repair.md` now exists. The
>   assigned `deleteOpen` and three variables-page identity-losing-link repairs
>   retain their scope; validation remains pending.
> - **Gate 129 — ACTIVE WRITE ONLY / NOT CLEARED.** Sensitive URL-scheme
>   redaction in server and browser retains its assigned scope. Expected
>   report: `reports/coordinator-scheme-redaction.md` (absent at this check).
> - **Gate 130 — ACTIVE WRITE ONLY / NOT CLEARED.** Per-user serialization of
>   sparse schedule read-merge-write, including the absent-first-write case,
>   retains its assigned scope. Expected report:
>   `reports/default-schedule-concurrent-merge.md` (absent at this check).
> - **Gate 131 — ACTIVE WRITE ONLY / NOT CLEARED.** Svelte TTL tri-state/
>   inheritance, `owner=me` workspace scope, and the all-seen cursor-cycle
>   failure retain their assigned scope. Expected report:
>   `reports/schedule-ui-ttl-owner-pagination.md` (absent at this check).
> - **Gate 132 — ACTIVE WRITE ONLY / NOT CLEARED.** Coordinated installer
>   manifest/platform parsing plus safe script, verification, and metadata
>   contracts retain their assigned scope. Expected report:
>   `reports/cli-installation-contract-repair.md` (absent at this check).
> - **Gate 133 — ACTIVE WRITE ONLY / NOT CLEARED.** SSH GET/PUT public-only
>   cache projection retains its assigned scope. Expected report:
>   `reports/ssh-key-public-cache-projection.md` (absent at this check).
> - **Gate 134 — ACTIVE WRITE ONLY / NOT CLEARED.** Deterministic JSON ordering
>   and stale ops docs retain their assigned scope. Expected report:
>   `reports/logging-contract-corrections.md` (absent at this check).
> - **Gate 135 — ACTIVE WRITE ONLY / NOT CLEARED.** TLS Arc/cart claim
>   addendum, account probe tests, and the stale-lock blocker retain their
>   assigned scope. Expected report: `reports/client-tls-identity-claims.md`
>   (absent at this check).
> - **Gate 136 — QUEUED / NOT CLEARED.** Loadtest delegation must honor
>   injected `Env`/out/err and the resolved TLS context. It waits for gates
>   **120 and 132** because `cli/lib.rs` and loadtest files are shared.
> - **Gate 137 — QUEUED / NOT CLEARED.** Verbose identity must use `BuildInfo`
>   consistently; it waits for the `cli/lib.rs` release.
> - **Gates 138–142 — ACTIVE WRITE ONLY from the support-debug review / NOT
>   CLEARED.** Their assigned scopes and report presence are:
>   - **138:** oversized 401/403 fatal denial status; expected report
>     `reports/support-bundle-denial-status.md` (absent at this check).
>   - **139:** debug-log no-follow confinement plus enumeration truncation
>     marker; expected report `reports/debuglog-confinement-enumeration.md`
>     (absent at this check).
>   - **140:** bounded head allocation plus one whole-exchange deadline/
>     cancellation; expected report
>     `reports/agent-local-bridge-bounded-exchange.md` (absent at this check).
>   - **141:** dial server/accepted-session epoch teardown; expected report
>     `reports/mesh-dial-epoch-teardown.md` (absent at this check).
>   - **142:** invalid `Content-Length`/chunk framing plus two proxy test
>     fixtures; expected report `reports/debug-proxy-framing-contract.md`
>     (absent at this check).
> - **Support-debug reconciliation — ESTABLISHED INPUT, NOT A NEW FINDING.**
>   Cancellation enforcement is reconciled as **owner-role-only**, and test
>   counts are reconciled as **4+1 additions**; do not rediscover either.
>   Real mesh/socket/Postgres validation remains **UNAUTHORIZED** and was not
>   performed.
> - **Gate 143 — QUEUED / NOT CLEARED.** Coordinated cancellation
>   owner-role-only comments/UI plus gate 69 live `allow_user_autostart`
>   deadline calculation, overflow-vs-disabled handling, and activity-bump
>   docs. It waits for gates **128/130 file release** and shared
>   types/scheduling ownership.
> - **Cargo.lock — BLOCKED / NO HAND EDITS.** Refresh for gates **117/118**
>   and any gate **125** direct dependency remains blocked pending explicit
>   dependency-resolution authorization. No lockfile refresh or hand edit was
>   made.
> - **Surface, audit, and restrictions — OWED / HOLD / QUEUED.** Installer
>   surface rows (four external paths, embedded inventory classification, and
>   cli-install API row/schema) and the prior gate **77/110/111/116** rows
>   remain **OWED under HOLD**. A fresh cumulative audit remains **QUEUED**
>   until active lanes return. **WRITE ONLY** and **no commit/push/deploy**
>   remain active; no OpenAPI/SDK generation is authorized by this addendum.
>
> This coordination addendum made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new validation**.
>
> **ADDENDUM 2026-12-25 — GATE 124 READ-ONLY REVIEW COMPLETE / SOURCE DEFECT
> CONFIRMED / IMPLEMENTATION STAGED (gates 122–146; WRITE ONLY; all earlier
> entries preserved as dated history):**
>
> - **Confirmed production defect — no explicit server-pool close.** Production
>   does not explicitly close the server pool. The `idle_reaper` spawn detaches a
>   task holding a strong `PgPool`, and AWS IAM token rotation is a second
>   detached strong owner. Dropping CLI/`AppState` handles is therefore
>   insufficient in a long-lived runtime. Standalone process exit eventually
>   lets the OS reclaim resources, but that is **not graceful DB shutdown**.
> - **OIDC migration and post-connect error paths — CLEANUP MISSING.** Direct
>   OIDC migration connect/early-return paths also lack cleanup, and post-connect
>   assembly/bind/serve errors bypass cleanup. The existing migration
>   single-connection close is unrelated and does not close these pool owners.
> - **Required close semantics — EXPLICIT, BOUNDED, AND OWNER-AWARE.** Explicit
>   SQLx `Pool::close` synchronously refuses new acquisitions and wakes close
>   listeners; awaiting it drains idle connections and waits for checked-out
>   connections, but does not cancel queries. LISTEN/background owners can make
>   an unbounded close wait hang. The reaper `JoinHandle` must be awaited after
>   close/stop so the detached reap finishes and releases its strong clone;
>   abort is a forced fallback, not the first-line stop.
> - **Placement ruling — COMPOSITION ROOT, NOT DROP.** A bare `close` appended in
>   the CLI is unsafe. Pool close belongs to the composition root that created
>   the pool, not `AppState::drop` or unconditional `shutdown::drive`.
> - **Gate 144 — QUEUED / NOT CLEARED.** Stage an additive managed DB lifecycle
>   primitive in `libredev-db` `idle_reaper.rs`/`pool.rs`: spawn returns/owns its
>   `JoinHandle`; a managed connect owner holds the reaper and AWS rotation
>   handles; bounded explicit close and task join are provided; existing
>   unmanaged callers remain unchanged. Wait for the current focused read-only
>   review of gates **122/123** to release those files. Expected report:
>   `reports/managed-pool-lifecycle.md`.
> - **Gate 145 — QUEUED / NOT CLEARED.** Stage server background/LISTEN/prober/
>   daemon task ownership and bounded stop/join integration. Make **no claim of
>   full graceful drainage** until these owners are fixed.
> - **Gate 146 — QUEUED / NOT CLEARED.** Stage CLI composition-root managed-pool
>   retention and identical bounded cleanup on success and every post-connect
>   error, including OIDC migration. It waits for gate **132** and queued
>   **136/137** `cli/lib.rs` release, plus **144/145** interface review.
> - **Reconciliation and restrictions.** Gate **122**'s narrowed doc is correct:
>   explicit `Pool::close` is required, while server integration remains
>   unresolved. Gates **123/125/128/131** reports remain filed and
>   validation-pending. A fresh audit remains **QUEUED** until active lanes
>   return. **WRITE ONLY** and the **lockfile authorization block** remain in
>   force.
>
> This addendum is a read-only source-review record and implementation staging
> note; it made no cargo/rustc/pnpm/test/build/generator/formatter/migration/
> network/live-system runs and claims **no new validation**.
>
> **ADDENDUM 2026-12-25 — REMAINING-HANDOFFS COORDINATION (gates 129–151;
> WRITE ONLY; all earlier entries preserved as dated history):** Report presence
> was re-checked immediately before this insertion. The gate **129/130/131**
> reports are present and are marked **REPORT FILED** below. The expected reports
> for gate **143** and gates **147–151** remain absent; those lanes retain their
> assigned ACTIVE status and are not cleared by this coordination record.
>
> - **Gate 129 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/coordinator-scheme-redaction.md` exists. It records the mirrored
>   sensitive-scheme policy in Rust and the browser and the shared 29-case
>   Rust/browser fixture tables. Focused validation and the coordinator route/
>   DTO/inventory surface handoffs remain **OPEN**.
> - **Gate 130 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/default-schedule-concurrent-merge.md` exists. It records a
>   namespaced per-user `pg_advisory_xact_lock` acquired before the stored
>   schedule read and held through sparse merge, upsert, bulk application, and
>   commit/rollback; because the lock is independent of the document row, it also
>   covers absent/first writes. Four focused PostgreSQL concurrency tests are
>   **WRITTEN BUT NOT RUN**.
> - **Gate 131 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/schedule-ui-ttl-owner-pagination.md` exists. It records the
>   accessible TTL tri-state and sparse `null`/zero/positive-duration updates,
>   `owner=me` workspace scope with an owner-specific cache key, and failure on
>   any repeated cursor across the complete pagination cycle. Its tests are
>   **WRITTEN BUT NOT RUN**; validation and the recorded surface/schema handoffs
>   remain open.
> - **Gate 143 — NOW ACTIVE / WRITE ONLY / NOT CLEARED.** The coordinated
>   owner-role-only cancellation comments/UI, live `allow_user_autostart`
>   deadline calculation, overflow-versus-disabled handling, and activity-bump
>   documentation are now dispatched. Expected report:
>   `reports/cancellation-deadline-contract-repair.md` (absent at this check).
> - **Gates 144/145/146 — REMAIN QUEUED / NOT CLEARED, as recorded in the
>   shutdown addendum.** Gate **144**'s managed DB lifecycle primitive still
>   waits for the focused gate **122/123** review. Gate **145**'s server
>   background ownership follows that interface release; gate **146**'s CLI
>   composition-root cleanup then waits for the **144/145** interfaces and the
>   `cli/lib.rs` release. Do not dispatch these queued lanes into released or
>   active files early.
> - **Gates 147–151 — ACTIVE WRITE ONLY from the remaining-handoffs review /
>   NOT CLEARED.** Their expected reports were all absent at this presence check:
>   - **147:** server/SDK/CLI `has_external_agent` filter; expected report
>     `reports/workspace-external-agent-filter.md`; the query surface row remains
>     **OWED**.
>   - **148:** value-free build-secret GET plus typed client; expected report
>     `reports/build-secret-read-path.md`; route/DTO surface work remains
>     **OWED**, and the current generated docs mismatch remains recorded rather
>     than hand-edited.
>   - **149:** OIDC retired-envelope CAS rewrap/boot plus token-inventory
>     runtime-byte assertion; expected report
>     `reports/oidc-envelope-rewrap-inventory.md`.
>   - **150:** real agent firewall enforcement/reporter/epoch attachment;
>     expected report `reports/agent-firewall-runtime-attachment.md`; retention
>     config/boot remains **QUEUED**, not part of this active write lane.
>   - **151:** metrics collector serve attachment plus config documentation;
>     expected report `reports/metrics-collector-serve-attachment.md`.
> - **Remaining review classifications — PRESERVED.** Vault/workspace rewrap,
>   token legacy rewrap/boot ring, OIDC legacy plaintext upgrade, HSTS meta
>   allowlist, agent firewall server/API/surface, built-in daemon retention
>   worker, IdP-sync slice 2/migration 0053, prebuild P0-1 substrate, Coder
>   Agents slices 1–4, and account probe siting/call sites/verbose sink are
>   **SOURCE-PRESENT / validation-only, not new gaps**. The dbcrypt shorthand has
>   **no distinct code item**. Optional IdP HA cache, pre-0052 backfill,
>   historical OAuth grant backfill, camelCase port-share rename, hosted
>   gateway/spend, and the other listed non-goals remain **EXCLUDED**.
> - **QUEUED backlog — DO NOT DISPATCH INTO ACTIVE FILES.** Firewall retention
>   config/boot; real profiling backend plus route/DTO surface; daemon retention
>   operator config/boot/metrics; IdP-sync slices **1/3/4/5/7/8**; prebuild
>   **P0-2/P0-3/P1**; Coder Agents provider pagination/org resolution and slices
>   **5–13**; scheduling/OAuth2/bulk-cleanup/initial-setup/external-Git/custom-
>   tag/provisioner-job CLI slices; port-share DTO registration; OAuth2
>   plural-secret routes; bulk-cleanup and setup-status surface rows; custom-tag
>   closed-schema drift; and provisioner-job query rows all remain queued. Gate
>   **30** operator docs and gate **115** smokes are **documentation/validation
>   only**. Installation `/install` is a **Svelte page, not a fourth OpenAPI
>   operation**; the SSH-help link remains optional/deferred.
> - **Audit, lockfile, and restrictions.** A fresh cumulative audit remains
>   **QUEUED** until the active implementation/review lanes return. Gate **108**
>   and the `Cargo.lock` refresh remain **BLOCKED**; no lockfile hand edit is
>   authorized. **WRITE ONLY**, **no commits/pushes/deploys**, and the
>   consolidated **HOLD** remain active; no OpenAPI/SDK generation or generated
>   edit is authorized by this addendum.
>
> This coordination addendum made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new validation**.
>
> **ADDENDUM 2026-12-25 — REPORT-PRESENCE / ACTIVE-LANE COORDINATION
> (gates 132–153; WRITE ONLY; all earlier entries preserved as dated history):**
> Report presence was re-checked immediately before this insertion. Every named
> report now present is marked **REPORT FILED / WRITE-ONLY VALIDATION-PENDING /
> NOT CLEARED**; an absent expected report leaves its lane ACTIVE or QUEUED as
> assigned.
>
> - **Gate 132 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/cli-installation-contract-repair.md` exists. It records verified
>   manual binary installation with no unverified script execution, the exact
>   six-platform paths, sidecar + manifest + actual-hash verification and exact
>   identity, and Svelte/CLI metadata alignment. The surface owner still must
>   classify the `/install`, `/install.sh`, and `/cli/{*path}` exclusions and
>   review/register `/api/v1/cli-install`; no regeneration is authorized.
> - **Gate 133 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/ssh-key-public-cache-projection.md` exists. It records the shared
>   public runtime projection on both GET and PUT; the real QueryClient cache
>   tests are **WRITTEN BUT NOT RUN**.
> - **Gate 134 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/logging-contract-corrections.md` exists. It records explicit
>   `BTreeMap` JSON key ordering independent of `preserve_order` and the
>   corrected ops docs.
> - **Gate 135 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/client-tls-identity-claims.md` exists. The reqwest clone-versus-Arc
>   claim is corrected; account probe tests are **WRITTEN BUT NOT RUN**, and
>   `Cargo.lock` remains **STALE/BLOCKED**.
> - **Gate 138 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/support-bundle-denial-status.md` exists. Oversized 401/403 responses
>   preserve `Api` status, and fatal denial produces no ZIP/summary; tests were
>   **NOT RUN**.
> - **Gate 141 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/mesh-dial-epoch-teardown.md` exists. It records managed dial
>   accept/handshake/session task teardown; the strengthened resource-closure
>   tests were **NOT RUN**.
> - **Gate 142 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/debug-proxy-framing-contract.md` exists. It records malformed/
>   conflicting framing sanitized to 503 and the fixture repairs; tests were
>   **NOT RUN**.
> - **Gate 152 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/http-trailer-terminal-state.md` exists. It records explicit
>   `Open`/`Ended`/`Failed` terminal states, continued `None` after end or the
>   first error, and consistent hints; all seven focused tests were **NOT RUN**.
> - **Gate 144 — ACTIVE WRITE ONLY / NOT CLEARED.** The managed DB lifecycle
>   primitive and bounded gate-122 close test remain assigned. Expected report:
>   `reports/managed-pool-lifecycle.md` (absent at this check).
> - **Gate 153 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/template-identity-executable-tests.md` is present, so the active
>   executable template identity/navigation/query/dialog test follow-up is
>   report-filed rather than merely awaiting its expected report. Its tests are
>   **WRITTEN BUT NOT RUN**; the recorded source-only/browser-validation limits
>   and browser handoff remain open.
> - **Gate 137 — NOW ACTIVE WRITE ONLY / NOT CLEARED.** Unified `BuildInfo`
>   verbose/version identity is dispatched. Expected report:
>   `reports/cli-buildinfo-identity.md` (absent at this check).
> - **Gate 136 — REMAINS QUEUED / NOT CLEARED.** It remains behind gate **120**
>   and its loadtest files. Gates **145/146** remain queued behind gate **144**/
>   interface review and CLI composition-root review; do not dispatch them into
>   active files early.
> - **Gate 143 — REMAINS ACTIVE WRITE ONLY / NOT CLEARED.** Expected report:
>   `reports/cancellation-deadline-contract-repair.md` (absent at this check).
> - **Focused review assignments — RECORDED.** Gate **125**'s terminal defect is
>   assigned to **152**; gate **122**'s unbounded test close is assigned to
>   **144**; gate **128**'s source-only tests are assigned to **153**. Gate
>   **125**'s direct `http-body` source edges exist, but the `Cargo.lock` direct-
>   edge refresh remains unauthorized and stale/blocked.
> - **Audit, lockfile, surface, and restrictions — UNCHANGED.** A fresh
>   cumulative audit remains **QUEUED** until active lanes return. Gate **108**
>   and the lock refresh remain **BLOCKED**. The consolidated **HOLD**, **WRITE
>   ONLY**, and **no commit/push/deploy** restrictions remain active; no
>   OpenAPI/SDK regeneration or generated edit is authorized.
>
> This coordination addendum made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new validation**.

> **ADDENDUM 2026-12-25 — FRESH CUMULATIVE AUDIT / ACTIVE-LANE COORDINATION
> (gates 120–165; WRITE ONLY; all earlier entries preserved as dated history):**
> The fresh cumulative audit returned **3 NEW source-evidenced findings**, now
> assigned as gates **163–165**. These are new findings, not rewrites of the
> earlier history. Report presence was re-checked for the filed items named
> below; the expected reports for gates **163–165** remain absent at this check.
>
> - **Gate 163 — ACTIVE WRITE ONLY / NOT CLEARED.** Scheduler fixed-`LIMIT`
>   persistent no-op candidate starvation: the same fixed-limit candidate page
>   can repeatedly produce no-ops and starve other eligible candidates. The
>   assigned repair is a **keyset drain with execution concurrency 10** and
>   **active-job/backoff predicate alignment**. Expected report:
>   `reports/scheduler-candidate-keyset-drain.md`. **No surface delta expected.**
> - **Gate 164 — ACTIVE WRITE ONLY / NOT CLEARED.** External-auth requirements
>   are absent from the ordinary, automatic, and delegated creation workflows,
>   and template status answers a zero-provider **503**. The assigned repair is
>   a shared accessible panel with readiness/refetch behavior, plus a
>   status-specific `[]` / `configured: false` fallback. Expected report:
>   `reports/workspace-creation-external-auth.md`. **Existing status routes
>   only; no new route expected**, and other external-auth **503** behavior
>   remains unchanged.
> - **Gate 165 — ACTIVE WRITE ONLY / NOT CLEARED.** The users directory's
>   terminal older-page `null` cursor falls back to the first cursor, causing
>   repeated page 2 and duplicates. The assigned repair is a **length-aware
>   terminal check** plus **repeated-cursor honesty**. Expected report:
>   `reports/users-directory-terminal-cursor.md`. **No surface delta expected.**
>
> - **Gate 120 — REPORT FILED / NOT CLEARED; BLOCKERS REMAIN.**
>   `reports/loadtest-live-agent-control.md` exists. The payload-`seq` and
>   telemetry blockers remain open; the filed report is not operational or
>   validation proof.
> - **Gate 126 — REPORT FILED / NOT CLEARED; SCOPE REVIEW ACTIVE.**
>   `reports/agent-credential-retirement-coordination.md` exists. The shared-ring
>   population scope review remains **ACTIVE**; no global shared-ring safety
>   claim is cleared by the filed report.
> - **Gate 139 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   `reports/debuglog-confinement-enumeration.md` exists for the debug-log
>   confinement/enumeration lane.
> - **Gate 143 — REPORT FILED / NOT CLEARED; FOLLOW-UP ACTIVE.**
>   `reports/cancellation-deadline-contract-repair.md` exists. The cancellation/
>   deadline report is filed, with the direct/delegated create-validation
>   follow-up assigned to gate **161**.
> - **Gate 151 — REPORT FILED / NOT CLEARED; CONFIG/SERVER LIB RELEASED FOR
>   GATE 157.** `reports/metrics-collector-serve-attachment.md` exists. The
>   metrics attachment report releases the config/server lib area for gate
>   **157**; validation remains pending.
> - **Gate 156 — REPORT FILED / NOT CLEARED; FIXTURE FOLLOW-UP OPEN.**
>   `reports/agent-firewall-mesh-integration.md` exists. The mesh firewall
>   report is filed with the gate **160** fixture follow-up still open.
> - **Gate 158 — REPORT FILED / NOT CLEARED; RBAC HANDOFF PRESERVED.**
>   `reports/idpsync-rbac-groundwork.md` exists. The built-in
>   `organization-admin` grant/backfill decision remains an explicit handoff,
>   and the separate **`assign_org_role.update` ceiling is preserved**; an
>   IdP-sync grant does not implicitly include it.
> - **Gates 157/159/161/162 — ACTIVE / WRITE ONLY / NOT CLEARED.** Their assigned
>   work remains active; gate **161** includes the gate-143 create-validation
>   follow-up above.
> - **Gate 136 — NOW ACTIVE / WRITE ONLY / NOT CLEARED.** Its loadtest delegation
>   work is no longer merely queued; no completion or validation is claimed.
> - **Gates 145/146 and the other previously queued backlog — REMAIN QUEUED /
>   NOT CLEARED.** Do not dispatch queued lanes into active or released files
>   early.
> - **Gates 154/155/137 — REPORTS FILED / JOINT REVIEW ACTIVE / NOT CLEARED.**
>   `reports/owner-me-fixture-updates.md`,
>   `reports/bridge-flood-test-compatibility.md`, and
>   `reports/cli-buildinfo-identity.md` exist for the fixture/identity lanes;
>   their joint review remains active.
>
> - **Next cumulative audit — BEING DISPATCHED WITH EXCLUSIONS.** The fresh next
>   cumulative audit is being dispatched with gates **163–165** and **all
>   active/queued areas excluded**, avoiding another audit of transient edits.
> - **Gate 108 / `Cargo.lock` — REMAIN BLOCKED.** No build authorization or
>   lockfile refresh/hand edit is granted. The consolidated **HOLD**, **WRITE
>   ONLY**, and **no commit/push/deploy** restrictions remain unchanged; no
>   OpenAPI/SDK generation or generated edit is authorized by this addendum.
>
> This coordination addendum made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new validation**.

> **ADDENDUM 2026-12-25 — SECOND CUMULATIVE REAUDIT / ACTIVE-LANE COORDINATION
> (gates 159–171; WRITE ONLY; all earlier entries preserved as dated history):**
> The second cumulative reaudit returned **2 NEW findings**, now assigned as
> gates **169–170**. These are new findings, not rewrites of the earlier history.
>
> - **Gate 169 — ACTIVE WRITE ONLY / NOT CLEARED.** The app-status handler never
>   feeds the existing workspace-activity path. Previous/current `working`
>   transitions must call that existing **best-effort activity** path with
>   **verified agent identity**. Expected report:
>   `reports/app-status-activity-pipeline.md`. **No realtime/gate-162 edits and
>   no public usage-ping route** are authorized.
> - **Gate 170 — READ-ONLY DESIGN ACTIVE / IMPLEMENTATION QUEUED / NOT CLEARED.**
>   The built-in HTTPS Git askpass consumer is absent: `retrieve_external_auth`
>   is uncalled, and there are no `GIT_ASKPASS`, dispatch, or manifest
>   requirements. The design must define **immutable build provider resolution**,
>   the **hidden askpass mode/environment/prompt/redaction** contract, and
>   **exact ownership**. Server `external_auth` files are shared with **ACTIVE
>   gate 164**, so **no concurrent implementation yet**; implementation remains
>   queued pending that ownership release.
>
> - **Gate 165 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   The users-directory terminal-cursor report is filed.
> - **Gate 159 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   The provider-pagination report is filed.
> - **Gate 160 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   The mesh-firewall fixtures report is filed.
> - **Gate 161 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   The create-TTL validation report is filed.
> - **Gate 167 — REPORT FILED / WRITE-ONLY VALIDATION-PENDING / NOT CLEARED.**
>   The CLI identity fixture-hardening report is filed.
> - **Gate 168 — ACTIVE WRITE ONLY / NOT CLEARED.** The Coder Agents chat-routes
>   lane remains active; no completion or validation is claimed.
> - **Gate 171 — QUEUED / NOT CLEARED.** The comment-only `cli/lib.rs`
>   clarification that the synthetic `BuildInfo` fixture is **NON-GOLDEN**
>   remains queued behind gate **136**. Do not dispatch it into active files
>   early.
>
> - **Next cumulative audit — BEING DISPATCHED WITH EXCLUSIONS.** The next
>   cumulative audit is being dispatched with gates **169/170** and **all
>   active/queued areas excluded**, avoiding another audit of transient edits.
> - **Gate 108 / `Cargo.lock` — REMAIN BLOCKED.** No build authorization or
>   lockfile refresh/hand edit is granted. The consolidated **HOLD**, **WRITE
>   ONLY**, and **no commit/push/deploy** restrictions remain unchanged; no
>   OpenAPI/SDK generation or generated edit is authorized by this addendum.
>
> This coordination addendum made no cargo/rustc/pnpm/test/build/generator/
> formatter/migration/network/live-system runs and claims **no new validation**.

>
> Plus the pending `notify_pg` confirmation and the cross-lane full-matrix
> validation. (`reports/secret-inventory-coordination.md`, filed 12:25,
> tracks the ALLOWLIST work on a **separate lane** — this lane consumes
> none of it and keeps generated files and feature code untouched.) Then
> all owed rows land and ONE exact delta issues versus 246/330/169.> **Pending alongside:** the cross-lane **full-matrix validation**
> (central integration's run) must land green before the next delta ships.
>
> **UPDATE 18:03 — VALIDATION AUTHORIZATION CHANGED (user):
> builds, tests and generators are NOW ALLOWED, but (a) the probe
> still FORBIDS commits, pushes and deploys; (b) **OpenAPI/SDK
> regeneration STILL requires consolidated surface-owner clearance
> and must NOT run merely because generators are allowed**;
> (c) edits to generated files/feature implementation outside a
> gate's owned files remain out of scope; (d) the feature finder
> stays STRICTLY READ-ONLY — its assignment is NOT changed to
> building; (e) active lanes should report before a fresh audit.
> **The consolidated HOLD itself STANDS: centralized regeneration +
> full integrated suite are only NOW BEGINNING as targeted offline
> checks — NOT complete, and the baseline 246/330/169 + 200 TS
> exports + consolidated delta discipline are unchanged.**
> **INITIAL AUTHORIZED RESULTS (first runs, exact):** `cargo check
> --locked -p libredev-client --all-targets` DID NOT COMPILE —
> Cargo.lock was stale and `--locked` forbade updating it (ledger:
> Cargo.lock now M, resolution change UNCOMMITTED as required).
> Follow-up `cargo check --offline -p libredev-client --all-targets`
> (local cache only) reached **libredev-types and FAILED with E0271
> at `crates/libredev-types/src/deployment.rs:244`** (`is_some_and`
> expects `bool`, `serde_json::Value::as_bool` returns `Option<
> bool>` — ledger-verified as a real type error) plus an **unused-
> doc-comment warning at `profiling.rs:15-19`** (`///` before the
> `wire_enum!` macro invocation — ledger-verified). Spawned ACTIVE
> GATES 102 + 103 (waits 102/103). **NO tests have run; NO client
> check has passed; no client/libredev-client compilation verdict
> exists yet.**
>
> **UPDATE 18:06 — BUILD COORDINATION (while gates 102/103/
> 104 ACTIVE): gates 102 (E0271 fix) + 103 (doc-warning fix) remain
> ACTIVE; **do NOT start server validation or retry the client
> build until the type fixes report** (avoids replaying the known
> `deployment.rs:244` E0271). Gate 101 is now **parse-repaired
> (ledger: parens 34/34) and ELIGIBLE** for server validation
> AFTER 102/103 report. Feature finder has RETURNED with gate 104
> as its assigned fix (waits 104; ledger-verified zero site
> consumers of the mounted notification streams) — **no duplicate
> audit while gates 102–104 are active.** Regeneration still
> clearance-gated; commits/pushes/deploys still forbidden.**
>
> **UPDATE 18:21 — MODEL GUIDANCE (user): ALL NEW
> implementation, audit and coordination SUBAGENTS now use
> `odu-cs/nemochonk-nano-95b` (user reports verified active in the
> models tool). The active qwen Utoipa lane was INTERRUPTED and
> re-dispatched with Nano as gate 106 (waits 106); existing Nano
> lanes continue. **Do not start new Flash/Qwen lanes under this
> instruction.** Build coordination: offline builds/tests/generators
> remain user-permitted, but NO network, commits, pushes, deploys or
> OpenAPI regeneration until consolidated surface clearance; gates
> 106/107/109 should report before gate 108 is dispatched and
> before any fresh audit; gate 104 remains active independently.**
>
> **UPDATE 18:22 — WRITE-ONLY RESTRICTION RESTORED (user,
> effective immediately): ALL implementation and coordination lanes
> are again WRITE ONLY. FORBIDDEN: cargo, rustc, pnpm, vitest,
> playwright, builds, compilation, tests, generators, formatters
> that compile, and migrations. **Do not run any such command.** A
> user-reported process check found NO active build processes (only
> the checking shell) — recorded as reported, not re-run here. **Lane
> directives: active gates 104, 106, 107 and 109 were told to STOP
> all build/test/generator commands and continue ONLY code/report
> edits that require no compilation; gate 108 remains QUEUED and
> must NOT be dispatched for building; the feature finder remains
> STRICTLY READ-ONLY.** All earlier validation results and pinned
> discrepancies are PRESERVED as historical records — **no new
> validation is claimed by this update**. OpenAPI/SDK regeneration
> remains FORBIDDEN under the consolidated HOLD; commits, pushes and
> deploys remain forbidden. This ledger edit ran no cargo/rustc/
> pnpm/test/generator/formatter/migration command.**
>
> **UPDATE 18:25 — RENEWED WRITE-ONLY RESTRICTION (user;
> supersedes the prior authorization for builds, dated history
> preserved): all implementation/coordination lanes are again
> forbidden from cargo, rustc, pnpm, vitest, playwright, builds,
> compilation, tests, generators, formatters that compile and
> migrations. **Stop acknowledgments: gates 104/106/107/109 were
> notified; gate 106 and gate 109 EXPLICITLY confirmed no
> build/test/generator commands remain running from their side;
> gate 107 confirmed all Cargo commands were FOREGROUND invocations
> completed before the stop request.** Fresh user-reported process
> check: no active build processes (only the checking shell) —
> recorded as reported, not re-run. **Gate 108 remains QUEUED and
> must NOT be dispatched for building; the feature finder remains
> STRICTLY READ-ONLY. No commits, pushes, deploys, network access
> or OpenAPI/SDK regeneration.** All earlier validation results and
> pinned discrepancies preserved; no new validation claimed.**
>
> **UPDATE 18:26 — RESTRICTION REITERATED (user): ALL
> implementation/coordination lanes are WRITE ONLY again — no
> cargo, rustc, pnpm, vitest, playwright, builds, compilation,
> tests, generators, compiling formatters or migrations. Latest
> user-reported process check: no active build processes (only the
> checking shell). Feature finder remains STRICTLY READ-ONLY. No
> commits, pushes, deploys or OpenAPI/SDK regeneration. Gate 104's
> now-filed result (above) adds focused PASS results with
> pre-existing blockers; gates 106 (investigation PASS) and 107
> (test-only repairs PASS) results stand as recorded before the
> stop; gate 109 remains PAUSED with existing idle_reaper.rs/
> report edits and no running commands; gate 108 remains QUEUED
> with no build authorization; gate 105's delimiter fix and gate
> 101's earlier failed validation remain dated history, NOT a
> current pass.**
>
> **Re-release checklist (unchanged discipline):**
>
> 1. Diff mounted routers + `libredev-types/src/openapi.rs` registrations
>    against 246/330/169; classify every new mount/DTO as wire-change vs
>    authorization-only; verify the no-route lanes.
> 2. Update `crates/xtask/src/surface.rs` rows (+ `document.rs` DSL/generator
>    only for handler-verified facts the DSL cannot express; MANIFEST flips
>    per handoff). No feature-code or generated-file edits.
> 3. Rerun: `cargo test -p xtask`, `openapi_inventory`,
>    `cargo test -p libredev-types` (both feature sets),
>    `cargo check --workspace`, `openapi --check` (stale-only once rows
>    land; green until), machine drift (table == fresh, snapshot drift
>    line-by-line, dangling-ref + secret canaries), `cargo fmt --check`
>    (owned), full `git diff --check`.
> 4. Replace this HOLD with ONE exact delta versus the then-current
>    snapshot and release for regeneration.


# ✅ FINAL consolidated delta — delegated-creation (A) + Coder Agents provider (B): HOLD RELEASED (2026-12-23, post-11:35)

> Both wave prerequisites are **CLEARED, handler-verified, and integrated**
> into `surface.rs`. Central regeneration (`cargo run -q -p xtask --
> openapi --write`, then TS/SDK regen) may proceed and must produce
> **exactly** the consolidated delta below versus the executed
> **10:25:54 snapshot (238 paths / 317 ops / 157 schemas)**. `openapi
> --check` currently fails stale-only (fresh = 246/330/169);
> `openapi_inventory` is 3/4 with the sole failure listing **exactly**
> the 13 pending routes (no unclassified panic —
> `coder_agents/routes.rs::routes` is now classified
> `Mount::Api("/api/v1")`; nothing snapshot-side is unmounted). Both
> regenerate gates pass only if the output matches this record line for
> line.

## THE exact consolidated A+B delta (machine-verified fresh generation)

- **Operations: 317 → 330 (+13 / −0).** Surface table == fresh == 330
  rows, zero duplicates. A (delegated-creation): `POST
  /users/{user}/workspaces`, `GET /templates/{template_id}/
  available-owners`. B (provider slice): `GET`+`POST
  /coder-agents/v1/ai/providers`; `GET`+`PATCH`+`DELETE
  /coder-agents/v1/ai/providers/{provider_id}`; `POST
  …/credentials`; `PUT`+`DELETE …/credentials/{credential_id}`; `GET
  /me/ai-provider-credentials`; `PUT`+`DELETE
  /me/ai-provider-credentials/{provider_id}`.
- **Paths: 238 → 246 (+8).**
- **Schemas: 157 → 169 (+12 / −0):** `AvailableWorkspaceOwners` (A) plus
  `AiProvider`, `AiProviderType`, `AiProviderModel`,
  `AiProviderCredentialSummary`, `UserAiProviderCredentialSummary`,
  `CredentialKind`, `CoderAgentPage_AiProvider`,
  `CoderAgentPage_UserAiProviderCredentialSummary`, `CreateAiProvider`,
  `UpdateAiProvider`, `CredentialWrite` (B — the 11 registered DTOs the
  mounted rows reference; the one registration gap, the
  `CoderAgentPage<UserAiProviderCredentialSummary>` generic instance, was
  added to `openapi.rs`). No other coder-agents component appears:
  chat/run/attachment/MCP/skills DTOs stay registered-but-unreferenced
  and pruned, exactly as their lanes state they are unimplemented.
- **Operation content diffs: 0. Shared-schema content diffs: 0.** The
  other 157 components stay byte-identical.
- **No dangling `$ref`s** (full scan of the fresh document) and a
  **secret canary passed**: no schema in the document exposes plaintext,
  ciphertext, or sealed bytes; `CredentialWrite` renders `secret` as
  `{"type":"string","writeOnly":true}` with `additionalProperties:
  false`, matching the mounted parser and the Rust type that *fails
  serialization* rather than re-emit a secret.

## B clearance record (provider slice — verified against final code)

The provider agent formally closed its session; its **final** result
reports **6/6** `coder_agents_provider_pg` tests (one more than the
filed report's 5 — final code confirmed: 6 `#[tokio::test]`), provider
store 2, base store 4+3, parity, RBAC PG 6, scope contract 3, security
grep 5, migration 7, both types feature sets, full crypto, affected-
crate + all-target checks, clippy (new files), rustfmt, diff checks.
Every row fact was verified in the mounted handlers, not the report:
`{provider_id}`/`{credential_id}` uuid-or-name path params; the
collection's **required** `organization_id` query (a supplied `cursor`
answers 400 — documented, not listed as an accepted param);
`expected_revision` required queries on all three deletes;
`CredentialWrite.expected_revision` = 0 on create / current on rotation;
personal PUT answers **201 create / 200 rotation** (`json_alt`); all
deletes answer the final redacted view (200, not 204); existence-hiding
404 / readable-but-unpermitted 403; org credential writes gate on
`update`+`read_secret`, provider create on the coder-agents create
scope with restricted-PAT refusal, and the `/me` trio on
`read_personal`/`update_personal` (the shared-core personal-verb switch
landed here) with current org membership for create/rotate and
post-membership revocation allowed. `CreateAiProvider`,
`UpdateAiProvider`, `CredentialWrite` joined `STRICT_WRITE_SCHEMAS`
(mounted parsers = these DTOs, all `deny_unknown_fields`); the new xtask
test `coder_agents_provider_rows_reference_registered_dto_schemas` pins
all refs, the required query, the 201/200 alternation, and the
writeOnly-secret rendering.

## Checks on the final integrated tree

`cargo test -p xtask` **11/11**; `cargo test -p libredev-types` green on
`--all-features` AND `--no-default-features`; `cargo check --workspace`
0 errors; `openapi --check` **stale-only**; machine drift table ==
fresh == 330/246/169 with snapshot drift fully accounted line-by-line
above; `cargo fmt`/`rustfmt` clean on all lane-owned files; full
`git diff --check` exit 0. Generated files untouched: `openapi.json`
still the 10:25:54 snapshot; no `types.gen.ts` write.

## Post-regeneration consumer steps (in order)

1. `cargo run -q -p xtask -- openapi --write`; regenerate
   `site/…/types.gen.ts` from the new snapshot. Gates: `openapi --check`
   green and `openapi_inventory` **4/4**.
2. Replace the lane-marked **hand-written** `AvailableWorkspaceOwners`
   interface in `site/src/lib/api/workspaces.ts` with the generated
   import.
3. **Run the full-matrix validation** (still pending — the only
   outstanding cross-lane item) and record its result.
4. Re-issue nothing else: later coder-agents slices (chat/run/
   attachments/MCP/skills/rewrap sweep) own their own future route
   slices and surface handoffs; nothing here pre-documents them.

# ✅ Consolidated wave delta — EXECUTED (snapshot 10:25:54: 238/317/157)

The regeneration the previous HOLD authorized was performed at 10:25:54
and landed exactly as specified below — nothing more, nothing less. The
section that follows is preserved as the executed record; the earlier
"123 → 144 / 12 content diffs" numbers in the SCHEMA-ACCURACY section
below were subsumed by this consolidated record (+13 schemas, +5 content
diffs) before generation.

## THE consolidated final delta — machine-verified fresh generation vs the 08:10:08 snapshot

- **Operations: 310 → 317 (+7 / −0).** The surface table, the fresh
  generation, and the mounted routers agree at 317 rows / zero duplicates;
  no snapshot operation disappeared (`every_snapshot_operation_is_mounted`
  green). New: `PUT /notifications/inbox/read-all`,
  `PUT /notifications/inbox/{id}/read`, `GET /prebuilds/reconciliation`,
  `PUT /prebuilds/reconciliation`,
  `POST /templates/{template_id}/presets/{preset_id}/invalidate`,
  `GET /deployment/stats`, `GET /deployment/ssh`.
- **Paths: 232 → 238 (+6).**
- **Component schemas: 123 → 157 (+34 / −0).** 21 carried from the
  schema-accuracy record (template-extra/template-lane set) plus exactly 13
  this wave: `DeploymentStats`, `WorkspaceDeploymentStats`,
  `WorkspaceConnectionLatencyMs`, `SessionCountDeploymentStats`,
  `SessionCountApp`, `SshConfigResponse`, `MarkInboxReadResponse`,
  `SetInboxReadResponse`, `MarkInboxRead`, `PresetInvalidationView`,
  `ReconciliationView`, `ReconciliationRequest`, `TokenConfig` (the last
  two were registered-but-pruned; they became referenced).
- **Operation content diffs: exactly 17** = the schema-accuracy pass's 12
  (strict create/activate/archive bodies, builder trio, evaluate,
  schedule ×2, permissions ×3) plus `POST /notifications/read` and
  `PUT /notifications/read` (response now `Ref(MarkInboxReadResponse)`,
  request closed `additionalProperties:false`), `GET /tokens/config`
  (response promoted to `Ref(TokenConfig)`, shape identical), and
  `POST /workspaces` + `POST /workspaces/claim-prebuild` (summary-only
  annotation of the deprecated-template 409; no shape change).
- **Shared-schema content changes: exactly 3** — `Template`,
  `UpdateTemplateRequest`, `CreateTemplateVersionRequest` (unchanged from
  the schema-accuracy record). The remaining 120 shared components are
  byte-identical.

## Wave wire changes (every ref handler-verified)

- **Inbox (`backfill/notifications.rs::inbox_write_routes`)** —
  `PUT /notifications/inbox/read-all` takes no body and answers
  `MarkInboxReadResponse {updated}` (idempotent replay updates 0 rows);
  `PUT /notifications/inbox/{id}/read` body `MarkInboxRead {read}` →
  `SetInboxReadResponse {updated, read}`, both directions, foreign and
  unknown ids 404 identically. The mounted parser
  (`SetRowReadRequest`) is `deny_unknown_fields`, so `MarkInboxRead` joined
  `STRICT_WRITE_SCHEMAS`; the pre-existing `POST`/`PUT
  /notifications/read` rows keep their shapes, gained the shared response
  ref, and closed their ids bodies (`Req::ObjStrict`, matching
  `MarkReadRequest`). The MANIFEST entry in
  `crates/libredev-server/tests/openapi_inventory.rs` was flipped
  `Excluded → Mount::Api("/api/v1")` exactly as the lane's handoff
  instructed.
- **Prebuild controls (`prebuilds/handlers.rs`)** — `GET`/`PUT
  /prebuilds/reconciliation` serialize the registered
  `ReconciliationView`/`ReconciliationRequest` DTOs directly (handlers
  verified; the PUT body deliberately stays **tolerant** — the mounted
  parser *is* the DTO and carries no `deny_unknown_fields`), gated on the
  deployment pseudo-resource with fail-closed refusal of allow-listed
  PATs (documented in the summaries).
  `POST /templates/{template_id}/presets/{preset_id}/invalidate` takes no
  body → `PresetInvalidationView {preset_id, invalidated_at}`;
  `template:manage` scope + template `Update`; idempotent re-stamp; 404
  unknown template/preset. The 409 deprecation claim was verified in code
  (`WorkspaceService::create` gate + `claim::check_claim_preflight` before
  member consumption) and documented in the two affected existing
  operation summaries. Durable storage (migration 0049) is contract-
  invisible behind `ReconciliationView`.
- **Deployment metadata (`meta.rs`)** — `GET /deployment/stats` →
  `DeploymentStats` (nested `WorkspaceDeploymentStats`,
  `WorkspaceConnectionLatencyMs`, `SessionCountDeploymentStats`,
  `SessionCountApp`; nullable telemetry means *not observed*), `GET
  /deployment/ssh` → `SshConfigResponse`. `GET /tokens/config`'s
  hand-built JSON emits exactly the registered `TokenConfig` fields, so
  the row now refs the DTO — wire shape unchanged. No `PUT /tokens/config`
  exists (client-side `Unsupported` contract preserved). The 11
  never-registered DTOs (6 deployment, 2 notifications-response, 3
  prebuild) were added to `libredev-types/src/openapi.rs` registrations so
  every promoted ref resolves.

## Authorization-only — verified zero wire changes (not assumed)

- Personal scope gates (gitssh/notify/webpush/inbox gates, deployment
  notification administration fail-closed) changed behavior behind
  existing rows only; the router scan found no other new mounts in those
  files. The `read_personal`/`update_personal` switch-over the report
  defers is future *authorization* work, not contract.
- Prebuild pool re-authorization, claim-transaction re-checks, and
  migration 0049: internal. Only the reconciliation/invalidate routes are
  wire-visible, and they are in the +7 above.
- The earlier authorization/file/scope reports (template-sharing PAT,
  scheduling-authorization, scope-contract/file-upload, app-token HA,
  connection-PAT-scope): zero additions — the fresh 317-op set contains
  exactly the 7 new routes above, so those lanes are confirmed
  no-wire-change.
- **Shared authorization/core lanes: final verification still running.**
  The current router/DTO scan shows zero wire-visible change from them;
  their final green report is a post-regeneration confirmation item, NOT
  a regeneration blocker. If they later land a shape change, rerun the
  machine-drift probe before shipping it.
- **Coder Agents DTO/store slices mounted no routes** — none invented;
  confirmed no coder-agents component name appears in either the snapshot
  or the fresh document (registered-but-unreferenced ⇒ pruned by design).
- Concurrent lanes not integrated here (do not duplicate): custom-role/
  user admin, shared PAT core, CLI lifecycle, Coder migration, read-only
  Coder Agents vertical plan.

## Tooling changes shipped with this wave

- `document.rs`: `STRICT_WRITE_SCHEMAS` gained `MarkInboxRead` (rationale
  comment; `ReconciliationRequest` deliberately excluded); xtask tests
  8 → 9 — new `wave_rows_reference_registered_dto_schemas` pins every
  promoted ref, and the strict-body and retention tests cover the new
  names.
- `openapi_inventory.rs`: `inbox_write_routes` MANIFEST flip (above).

## Checks on the final tree

`cargo test -p xtask` **9/9**; `cargo test -p libredev-types` green on
both `--all-features` and `--no-default-features`; `openapi_inventory`
**3/4** with the sole failure being the *expected* staleness drift
(7 mounted-not-in-snapshot = exactly the pending delta, 0
snapshot-not-mounted; resolves on regeneration); `cargo run -q -p xtask
-- openapi --check` fails **stale-only**; machine drift table == fresh at
317 rows / 238 paths, snapshot drift fully explained line-by-line above;
`cargo check --workspace` 0 errors; clippy clean for `xtask` and
`libredev-types --all-features` (two warnings sit in `apps.rs`/
`builds.rs` — other lanes' files, untouched); owned files rustfmt-clean;
full `git diff --check` exit 0. Generated files untouched: `openapi.json`
still the 08:10:08 baseline, `types.gen.ts` untouched.

## SCHEMA-ACCURACY PASS + template-extra handoff — exact delta (2026-12-23)

A final audit found the generated contract contradicting mounted template
handlers in four ways. All four are fixed at the source (DTO annotations,
generator, surface rows) — no generated file was written or hand-edited.

### 1. `Template.default_ttl_ms` is required non-null on the response

`TemplateRecord` always emits the TTL as a non-null `i64`, but the shared
DTO's tolerance made OpenAPI offer `null`/omission as valid server output.
The DTO field keeps tolerant Rust decoding (`Option<i64>`, absent and
`null` both land as `None`, `skip_serializing_if` round-trips) while
`#[cfg_attr(feature = "utoipa", schema(value_type = i64, required))]`
renders the property as a required, non-null `integer/int64`. Pinned by
`template_ttl_decodes_present_absent_and_round_trips` (Some(0) stays a
distinct wire fact — never conflated with absence) plus the new
`templates_lifecycle_pg` assertion that every PATCH response answers
`default_ttl_ms` as a number and `0` round-trips ("autostop disabled").

### 2. `require_active_version` — explicit unsupported, not advertised

The lifecycle PATCH rejects every value of the Coder-style
`require_active_version` mode, yet the write schema advertised it. No
build-time active-version enforcement exists anywhere in this deployment
(the baseline column is dormant; enforcement points live outside this
lane's ownership), so the sanctioned alternative was taken: the field is
**explicitly removed from the OpenAPI write contract** via
`schema(ignore)` while still decoding, so the mounted handler keeps
answering the explicit `VALIDATION_FAILED` 400 naming it — never a silent
accept. Runtime behavior documented at the rejection site in
`templates/lifecycle.rs`; pinned by the new pg test
`require_active_version_is_an_explicit_unsupported_field` (both spellings
400, mixed-in patches apply nothing, response TTL stays non-null) and the
types test `require_active_version_decodes_for_the_explicit_refusal`.

### 3. Strict write bodies render `additionalProperties: false`

utoipa 6 cannot emit `additionalProperties: false` at struct level, so the
surface generator gained `mark_strict_write_schemas` (a
`STRICT_WRITE_SCHEMAS` component stamp, applied in `build_document`) and a
`Req::ObjStrict` inline variant. Handler-verified members:
`CreateTemplateVersionRequest` (mounted `CreateVersionBody`),
`CreateTemplateVersionDryRunRequest` (`CreateDryRunBody`),
`TemplateBuilderComposeRequest` (builder `ComposeRequest`), and
`TemplatePermissionMutation` (`acl::PermissionMutation`) — each carries
`deny_unknown_fields` on the mounted parser; plus the inline
`POST /templates` (`CreateTemplateBody`), `PUT .../versions/active`
(`ActivateBody`) and `PATCH .../versions/{version_id}`
(`SetVersionArchivedRequest`) rows. Response DTOs stay tolerant. Pinned by
`strict_write_bodies_close_additional_properties`.

### 4. Write enums exclude the SDK-only `unknown` fallback

`UpdateTemplateRequest.max_port_share_level` now renders via
`schema_with` (`port_share_level_write_schema`): `oneOf[ closed
string enum (owner|authenticated|organization|public), null ]` — exactly
what the lifecycle handler validates. The response-side
`AppSharingLevel` component keeps the tolerant `unknown` variant
separately for decode compatibility (asserted in
`template_write_schemas_stay_wire_honest`). Inline surface rows
(`POST /templates`) already used the closed `Ty::Enum` spelling.

### template-extra client-lane DTO handoff consumed (9 rows promoted)

Every promoted ref was verified against the mounted server structs, not
the lane report: builder rows → `TemplateBuilderBasesResponse`/
`TemplateBuilderModulesResponse`/`TemplateBuilderComposeRequest`/
`TemplateBuilderComposeResponse` (field-for-field vs
`CatalogBase`/`CatalogModule`/`CatalogVariable`/`CatalogPrerequisite`/
`CatalogBaseAgent` serialization and the strict `ComposeRequest`,
`{bases|modules,total}` envelopes confirmed); one-shot evaluation →
`EvaluateParametersRequest`/`EvaluateParametersResponse` (vs tolerant
`EvaluateParametersBody` and `EvaluationResponse` with
`EvaluatedParameter{name,schema,value}`/`ParameterDiagnostic{severity,
field,code,message}` — request deliberately NOT closed, the mounted
parser accepts unknown keys); schedule GET/PUT → `TemplateScheduleView`/
`UpdateTemplateScheduleRequest` (scheduling.rs uses exactly these shapes,
bitmaps + `can_update`); template permissions all three verbs →
`TemplatePermissionsView`/`TemplatePermissionMutation` (vs `acl.rs`
`PermissionsView`/`PermissionGrant`/`PermissionMutation`; the mutation is
deny-unknown, hence strict). The two external-auth alias rows already
named `TemplateVersionExternalAuth` — verified unchanged. The WebSocket
message DTOs (`EvaluateParametersWsRequest`/`Response`/`Error`) stay
unreferenced by design: the surface DSL documents the 101 upgrade only,
message frames have no OpenAPI media-type slot, so `prune_components`
drops them. `evaluate-ws` remains `Success::websocket()`.

### THE exact regeneration delta (vs the 08:10:08 committed snapshot, machine-verified)

- **Operations: 310 → 310 (+0/−0). Paths: 232 → 232 (+0).** Surface table,
  committed snapshot, and fresh generation are identical 310-row sets.
- **Component schemas: 123 → 144 — added exactly 21, removed none:**
  `EvaluateParametersRequest`, `EvaluateParametersResponse`,
  `EvaluatedParameter`, `ParameterDiagnostic`, `TemplateBuilderBase`,
  `TemplateBuilderBaseAgent`, `TemplateBuilderBasesResponse`,
  `TemplateBuilderComposeFile`, `TemplateBuilderComposeModule`,
  `TemplateBuilderComposeRequest`, `TemplateBuilderComposeResponse`,
  `TemplateBuilderModule`, `TemplateBuilderModulesResponse`,
  `TemplateBuilderPrerequisite`, `TemplateBuilderVariable`,
  `TemplateBuilderVariableOption`, `TemplatePermissionGrant`,
  `TemplatePermissionMutation`, `TemplatePermissionsView`,
  `TemplateScheduleView`, `UpdateTemplateScheduleRequest`.
- **Operation content diffs: exactly 12:** `POST /templates`,
  `PUT /templates/{template_id}/versions/active`,
  `PATCH /templates/{template_id}/versions/{version_id}` (strict inline
  bodies); `POST /templates/builder/compose` (strict ref body + response
  ref); `GET /templates/builder/bases`, `GET /templates/builder/modules`,
  `POST /templates/{template_id}/versions/{version_id}/parameters/
  evaluate`, `GET`+`PUT /templates/{templateId}/schedule`, `GET`+`PUT`+
  `DELETE /templates/{template_id}/permissions` (ref promotions).
- **Shared-schema content changes: exactly 3:** `Template` (TTL required
  non-null), `UpdateTemplateRequest` (`require_active_version` gone;
  closed sharing enum), `CreateTemplateVersionRequest`
  (`additionalProperties: false`). `CreateTemplateVersionDryRunRequest`
  already carries the strict stamp in the 08:10 snapshot; the remaining
  120 shared components are byte-identical.
- **Remaining free-form rows** are the previously documented deliberate
  set (group tri-state credit bodies, org role catalogs, dynamic operator
  views, SSE log pages); the workspace `permissions` trio intentionally
  keeps the shared inline ACL view (the promoted DTOs are
  template-named counterparts of the same engine shapes).

Checks on the final tree: `cargo test -p xtask` **8/8** (three new tests:
strict bodies, wire honesty, extended retention list); `cargo test -p
libredev-types --all-features` and `--no-default-features` all green
(two new TTL/field tests); `cargo test -p libredev-client` 76/76;
`openapi_inventory` **4/4**; `templates_lifecycle_pg` **14/14** against a
real database (incl. the new field/TTL pin); `cargo check --workspace` 0
errors; `cargo fmt --check` clean; full `git diff --check` clean (exit
0); machine drift table == snapshot == fresh at 310 rows / 232 paths.
Generated files untouched by this lane.


## FINAL — template-lane clearance executed (2026-12-23, 08:10)

All five template lanes landed and are recorded in
`reports/sdk-wire-contract-lane.md` (template CRUD/list, version
records, remaining files/source/variables, dry-run/examples) and
`reports/template-lifecycle-pat-ttl-lane.md` (server PAT/default-TTL).
The queued audit was executed against the **actual mounted handlers and
registered DTOs** (not report text): `CreateTemplateBody`/`TemplatePatch`
TTL fields, `TemplateRecord.default_ttl_ms: i64` always emitted
non-null, `ControlJobView` == `TemplateDryRunJob` field-for-field (dry-run
cancel confirmed **200**, not 204 — unlike the 204 import-cancel
siblings), `CreateDryRunBody` == `CreateTemplateVersionDryRunRequest`,
matched-provisioners handlers return registered
`types::jobs::MatchedProvisioners`, `ExampleTemplate`/`ExampleListBody`
== `TemplateExample`/`TemplateExampleList`, `VersionListBody`/
`TemplateListBody` == the registered `{items,total}` envelopes,
`ActivateBody` is strict `{version_id}`, and `upload_file` is
`Option<Multipart>` (400 without a `file` field) answering 201 first
insert / 200 content-addressed dedup with the `TemplateFileUpload
{id, hash}` receipt.

### Surface rows changed this clearance (22 operation entries)

- Template core: `GET /templates` → `Ref("TemplateList")` (+ the
  handler's `?organization=` query param, previously undocumented),
  `POST /templates` request gained `icon?`, `default_ttl_ms?`,
  `provisioner?`, `max_port_share_level?` (closed enum: owner|
  organization|authenticated|public — the handler's validated set) and
  201 → `Ref("Template")`; `GET`/`PATCH /templates/{id}` and the
  `PUT /templates/{tid}/versions/active` 200 → `Ref("Template")`;
  activate body inline `{version_id}` (strict handler).
- Versions: list → `Ref("TemplateVersionList")`; create → req
  `Ref("CreateTemplateVersionRequest")` / 201 `Ref("TemplateVersion")`;
  nested + flat GETs and the archive PATCH → `Ref("TemplateVersion")`;
  variables → `Arr(Ref("TemplateVariable"))`; nested parameters →
  `Arr(Ref("TemplateVersionParameter"))`; source →
  `Ref("TemplateVersionSource")`.
- Dry-run: create req `Ref("CreateTemplateVersionDryRunRequest")`; job
  read + both cancel verbs (POST/PATCH, 200 confirmed) →
  `Ref("TemplateDryRunJob")`; both matched-provisioners rows →
  `Ref("MatchedProvisioners")`; resources rows already honest
  (`Arr(Ref("Resource"))`) and logs already SSE — verified, unchanged.
- Files/examples: `POST /files` corrected from the wrong raw `Bytes`
  claim to `multipart/form-data` with a binary `file` part and **both**
  success codes (201 + 200) carrying `Ref("TemplateFileUpload")`;
  examples list/single → `Ref("TemplateExampleList")`/
  `Ref("TemplateExample")`; the two binary rows (example archive, file
  download) verified correct as `Success::binary()` and unchanged.

### Generator extensions (xtask, minimal, each pinned by the 5-test suite)

`Success.alt` + `Success::json_alt` (body-identical second success
code, rendered as a second response entry); `Req::Multipart(&[Field])`
(rendered under `multipart/form-data`); `Ty::Binary` (`string`+`binary`
format). The now-unconstructed `Req::Bytes` variant and the unused
`LIST_BODY` envelope were removed. No DTO-registration edits were
needed — all 14 template schemas were already registered.

### THE final regeneration delta (from the 07:23 snapshot — machine-verified)

- **Operations: 310 → 310 (zero added, zero removed). Paths: 232 → 232
  (zero).** Surface table, committed snapshot, and fresh generation are
  machine-verified identical sets (310 unique rows, no duplicates).
- **Component schemas: 104 → 123 — added exactly 19, removed none:**
  from the 07:45 tightening `AddOrganizationMember`, `Group`,
  `GroupMembersRequest`, `GroupSource` (emitted via `Group`),
  `OrganizationMember`; from this clearance `CreateTemplateVersion
  DryRunRequest`, `CreateTemplateVersionRequest`, `Template`,
  `TemplateDryRunJob`, `TemplateExample`, `TemplateExampleList`,
  `TemplateFileUpload`, `TemplateList`, `TemplateVariable`,
  `TemplateVersion`, `TemplateVersionList`,
  `TemplateVersionParameter`, `TemplateVersionSource`,
  `TemplateVersionSourceFile`.
- **Operation content diffs: exactly 35 entries** = the 13 tightening
  entries (batch `format` closed enum + twelve members/groups rows) plus
  the 22 template-file entries above. **No existing shared schema
  changes content** (verified: all 104 snapshot components byte-identical
  in the fresh document; `Template.default_ttl_ms` ships non-nullable
  inside the newly emitted `Template` schema).
- **Central integration action:** run `cargo run -p xtask -- openapi
  --write` then regenerate `types.gen.ts`/SDK maps. `openapi --check`
  currently fails ONLY with the expected staleness error (path counts
  match; content differs), and `openapi_inventory` passes **4/4** —
  nothing else is pending.

### Deliberately free-form at final (reasoned, nothing invented)

- `PATCH /groups/{group}` + `POST /organizations/{organization}/groups`
  bodies: server-local tri-state credit semantics (`null` clears the
  allowance) the registered request DTOs cannot express.
- `USER` static on `/users/*` rows: resolved by the user-DTO audit below;
  the four rows now use registered `Ref("User")` (the list uses `Page<User>`).
- `POST/PATCH /templates/{tid}/versions/{vid}/parameters/evaluate`
  diagnostics and the org role-catalog rows: internal dynamic grammars
  with no stable registered shape.
- Dynamic operator views (`/regions`, `/deployment/config`) and the SSE
  log rows (JSON-page variant shares the documented `JobLog` item).

Checks at final: `cargo test -p xtask` **5/5**; `openapi_inventory`
**4/4**; `openapi --check` stale-only; machine drift comparison
(table == snapshot == fresh, 310 unique, zero duplicate rows);
`cargo test -p libredev-types` all green; `cargo check --workspace` 0
errors; `cargo clippy -p xtask` 0 warnings attributable to xtask (two
pre-existing `libredev-types` warnings untouched); `cargo fmt --check`
clean; **full `git diff --check` clean (exit 0)**.

---

## UPDATE — post-generation surface-contract tightening (2026-12-23, 07:45)

Central integration regenerated `openapi.json` at 07:23 from the 310-row
table (**now 310 operations / 232 path entries / 104 component schemas**;
`openapi_inventory` passes 4/4). This update covers the two non-breaking
handoffs from `reports/sdk-wire-contract-lane.md`, addressed against the
actual mounted handlers and the generator:

### 1. Batch-import `format` is now a closed wire enum

`Ty::Enum(&[...])` was added to the surface DSL (rendered as
`{"type":"string","enum":[...]}` by `xtask/src/document.rs`), and the
`POST /users/{user}/secrets/batch` request documents
`format ∈ {env, json, yaml}` exactly — the same set
`parse_secrets_file` accepts. **Why inline rather than
`Req::Ref("BatchImportVaultSecretsRequest")`:** the registered DTO's
`format` is the `wire_enum!` type, and utoipa renders that macro's
`#[serde(other)] Unknown` fallback as a real enum member (verified:
committed `SharedActorType`/`AgentConnectionStatus` schemas include
`"unknown"`). For a REQUEST schema that would over-claim `unknown` as
accepted when the mounted parser 400s it, so the row documents the exact
closed set inline; the registered DTO stays available for SDK consumers.

### 2. Members/groups rows now reference the registered DTOs

Verified handler-by-handler (server `users/orgs_handlers.rs`,
`users/groups_handlers.rs`, `backfill::users::load`; DTO parity is pinned
by the SDK lane's byte-level server↔client tests). The generator gained
`Ty::Ref` + `Ty::Arr(&Res)` so envelope rows can nest registered schemas;
`Group`/`OrganizationMember` were previously pruned from the snapshot
because no row referenced them (`prune_components`).

| Row | Before | After (verified handler body) |
|---|---|---|
| GET `/organizations/{organization}/members` | `{members: [any]}` | `{members: [Ref(OrganizationMember)]}` |
| POST `/organizations/{organization}/members` | inline body / FREEFORM 201 | `Req::Ref("AddOrganizationMember")` / `{user: Ref(User)}` |
| DELETE `/organizations/{organization}/members/{user}` | FREEFORM | `{user_id, organization_id, deleted}` |
| PUT `/organizations/{organization}/members/{user}/roles` | FREEFORM response | `{user_id, organization_id, roles}` |
| GET/POST `/organizations/{organization}/groups` | ArrAny / FREEFORM | `{groups: [Ref(Group)]}` / `Ref(Group)` 201 |
| GET `/groups` | FREEFORM | `{groups: [Ref(Group)]}` |
| GET/PATCH `/groups/{group}` | FREEFORM | `Ref(Group)` (both handlers return `GroupResponse`) |
| DELETE `/groups/{group}` | FREEFORM | `{id, deleted}` |
| GET/PUT `/groups/{group}/members` | FREEFORM | `{users: [Ref(User)]}`; PUT body `Req::Ref("GroupMembersRequest")` (the mounted `{users: [...]}` name) |

### Deliberately left as-is (with reason, no invented schemas)

- **`POST /organizations/{organization}/members` roles and other inline
  request objects** (PATCH `/groups/{group}`, POST org groups): the
  server-local deserializers accept explicit `null` on
  `quota_allowance_credits` to clear the allowance (nested-`Option`);
  the registered request DTOs cannot express that distinction, so the
  inline shapes (already accurate at JSON level) stay — switching to the
  DTO Ref would claim the same schema while hiding the difference the
  server implements.
- **`USER` static** (`Res::Freeform`, used by `/users/*` rows): resolved by
  the user-DTO audit below. The four affected rows now name `Ref("User")`;
  no row using that static remains free-form.
- **`GET /organizations/{organization}/members/roles`** keeps
  `{roles: [any]}`: role rows embed grant pairs whose shape is the RBAC
  catalog's internal grant grammar, not a registered stable DTO.

### New generator tests (xtask, 4 total, all pass)

`closed_wire_enum_renders_exact_spellings`,
`batch_import_documents_the_closed_format_enum`,
`member_and_group_rows_reference_registered_dto_schemas`,
`built_document_retains_the_referenced_dto_schemas` (guards against
`prune_components` dropping newly referenced DTOs).

### New expected regeneration delta (from the 07:23 snapshot)

- **Operations: 310 → 310 (zero change). Paths: 232 → 232 (zero
  change).** The table's method+path set is machine-verified identical to
  the regenerated snapshot.
- **Component schemas: 104 → 109 — added exactly
  `AddOrganizationMember`, `Group`, `GroupMembersRequest`, `GroupSource`
  (pulled in by `Group`), `OrganizationMember`; removed: none.**
- Content diffs on existing rows: batch `format` free string → closed
  enum; the twelve members/groups table rows above (thirteen
  request/response schema entries, counting the PUT-members body) gain
  the exact envelope/`$ref` schemas listed; no other schema touched.
- Whitespace gate: a `git diff --check` finding of "new blank line at
  EOF" in `crates/xtask/src/document.rs` was residue from this lane's
  temporary stats-probe removal and was cleared whitespace-only by the
  final `cargo fmt -p xtask` pass; the final `git diff --check` run over
  the full diff is **clean (exit 0)**.
- Checks after the edits: `cargo test -p xtask` 4/4;
  `openapi_inventory` **4/4 pass** (no route/classification change);
  `cargo run -p xtask -- openapi --check` fails **only** with the
  expected staleness error ("committed snapshot has 232 path entries; a
  fresh generation differs"); `cargo check --workspace` and
  `cargo clippy -p xtask` 0 errors; `cargo test -p libredev-types` all
  green (21 tests across targets); fmt clean. Files touched by this
  update: `crates/xtask/src/surface.rs` and `crates/xtask/src/document.rs`
  only — no DTO registration changes were needed (all five schemas were
  already registered; only unreferenced-pruning hid them), and
  `openapi.json`/`types.gen.ts` were not regenerated or hand-edited.
  Central integration: rerun `cargo run -p xtask -- openapi --write` +
  SDK regen to emit the five schemas above.

---

## ADDENDUM (2026-12-23, post-regeneration): actual generated output — verified

Central integration has since run `cargo run -p xtask -- openapi --write`
and the FE regeneration; documentation only, re-verified against the
artifacts on disk (this addendum was written without touching any
generated file). Where this report **predicted**, the actual output:

- **Counts hit the prediction exactly.** The snapshot is now
  **232 paths / 310 operations / 104 schemas** (+48 ops, +37 paths,
  zero operation/path removals — verified set-superset against the
  previous snapshot). `cargo run -p xtask -- openapi --check` reports
  `openapi.json is current (232 paths, 310 operations, 104 schemas)`,
  and all **4** `libredev-server --test openapi_inventory` tests pass
  (the drift-only failure of `every_mounted_route_is_in_snapshot`
  recorded above is closed; re-run green).
- **Schema delta supersedes "no new/removed catalog entries expected
  (95 components re-derived)".** Actual: **9 added, 0 removed** —
  `BuildJob`, `BuildResource`, `CreateProvisionerKey`,
  `CreatedProvisionerKey`, `HealthSettings`, `ProvisionerKey`,
  `SharedActorType`, `SharedWorkspaceActor`, `UpdateTemplateRequest`
  (95 → 104). Changed existing schemas include `AuthMethods`, `Build`,
  `LoginType`, `Workspace`, `WorkspaceHealth`; spot-verified in the
  artifact: `Workspace.health → $WorkspaceHealth`,
  `Workspace.shared_with → [SharedWorkspaceActor]`,
  `Workspace.latest_build → [Build]`, `Build.job → $BuildJob`,
  `Build.initiator_id` uuid.
- **Batch-import schema expectation supersedes.** The row is tabled
  (`surface.rs`, `Req::Obj(format, content)` + `201 Arr($ref
  VaultSecret)` + `organization` query) and renders the request body
  **inline** (`{format: string, content: string}`, additionalProperties
  free). No fresh *named* schemas came from it:
  `BatchImportVaultSecretsRequest` and `VaultSecretsFileFormat` are
  **not** emitted as snapshot components (their `libredev-types`
  utoipa registrations remain source-of-truth for the Rust SDK; they
  would emit only if the row becomes `Req::Ref` — surface-owner call).
- **`types.gen.ts` final shape** (emitted by `site/scripts/gen-sdk.mjs`,
  self-checked, not hand-edited): **1271 lines / 137 unique exports =
  104 snapshot schemas + 31 compatibility exports (2 aliases + 29
  pinned shapes) + 2 preamble helpers (`JsonValue`, `Page`)**. The file
  no longer carries an `APITypes`/`Api`/`Routes` fetch layer — site and
  e2e consume the schema exports through hand-written domain modules,
  and the generator's import scan replaces the retired drift scripts.
  The stale duplicate `ProvisionerKey` compatibility entry was removed
  (single `export interface ProvisionerKey` verified); the `Group`
  compat shape matches the realigned `types::Group` (`members_count`,
  no `members`/`total_member_count`); `OrganizationMember` and
  `GroupMembersRequest` have no TS export (no live consumer imports).

**Open items for the surface owner** (no wire break; docs confirm both
ends agree): the batch row types `format` as free `string` while the
handler and both SDKs validate `env|json|yaml` exactly, and the
org-members / group rows stay free-form, so `Group`,
`OrganizationMember` and `GroupMembersRequest` will never emit from the
snapshot while the FE compat map (whose own header says to drop entries
once the snapshot emits them) carries them.

## ADDENDUM (resolved): instance-identity install follow-up — verified, delta unchanged

The install follow-up in `workspaces/external_agent.rs`
(`reports/external-agent-instance-identity-runtime.md`) landed at 07:21
and was re-audited against the actual code, exactly per the checklist:

- **Credentials response (only schema-affecting change).** The handler's
  `ExternalAgentCredentialsView` serializes `command: String` (always),
  `agent_token` (`skip_serializing_if` absent on identity responses), and
  `identity_provider` (`skip_serializing_if` absent on token responses) —
  matching the lane's reported wire contract. The table's
  `EXTERNAL_AGENT_CREDENTIALS` static was corrected from
  `{command req, agent_token req}` to
  `{command req, agent_token opt, identity_provider opt}` and its stale
  "whole payload is secret material" comment replaced with the honest
  identity/token split; the row summary now states the
  token-free-vs-legacy behavior. **No request schema changed; no route
  was added.**
- **Init-script rows verified unchanged.** Both handlers take path
  parameters only (no query extractors), so the token-optional
  POSIX/PowerShell behavior is script-body content only, not API schema;
  the script row's summary was reworded to mention the token-free
  `LIBREDEV_AGENT_AUTH` env path alongside token/token-file. Binary row
  untouched.
- **Re-verification after the edits (07:24):** table still **310 unique
  rows**; drift still **exactly 48** with `table == snapshot ∪ drift`
  exactly and zero removals; inventory 3/4 (drift-only failure, no
  unclassified router); `openapi --check` staleness-only; fmt/clippy/
  `cargo check --workspace` clean. The operation/path delta below is
  therefore final and unchanged by this follow-up; the addendum's
  clearing checklist is complete.

---

Owner: surface/inventory lane (shared-file owner of
`crates/xtask/src/surface.rs` and
`crates/libredev-server/tests/openapi_inventory.rs`).
Date: 2026-12-23, finalized after the OAuth security lane landed
(`reports/oauth2-security-lane.md`). `openapi.json`: still the parent's
02:56 regeneration — **untouched by this lane**. Central integration
regenerates; this lane does not, and neither does `types.gen.ts`.

## Final numbers (machine-verified against the current tree)

- Surface table (`xtask/src/surface.rs::OPS`): **310 rows, all unique**
  (zero duplicate method+path).
- Committed snapshot: **262 operations / 195 path entries / 95 schemas**.
- Scanner drift (mounted ∖ snapshot): **exactly 48 operations**;
  `in snapshot but not mounted: []`; **no unclassified router** — the
  previously panicking `secrets/batch.rs::routes` and every new lane
  surface are classified.
- **Machine-verified: `table == snapshot ∪ scanner-drift` exactly.**

### Exact regeneration delta for central integration

`cargo run -p xtask -- openapi --write` is expected to produce
**262 → 310 operations (+48), 195 → 232 path entries (+37), zero
operation/path removals**. Schema set: no new/removed catalog entries
expected (95 components re-derived); **content** diffs verified present
in current DTOs/handlers but absent from the 02:56 snapshot —
`AuthMethods.github` (new optional property),
`UpdateTemplateRequest.max_port_share_level`, `GET /health` `force`
query, `GET /agents/{agent_id}/startup-logs` `follow` query, the
external-agent credentials response (snapshot has
`{command req, agent_token req}` inline; the fresh render is
`{command req, agent_token opt, identity_provider opt}` per the verified
`ExternalAgentCredentialsView`), plus the fresh schemas for the new
operations themselves (e.g. the batch-import
body `{format: env|json|yaml, content}` → 201 `Arr<VaultSecret>`). The
OAuth lane changed **no** `libredev-types` DTO (verified) — its scope/
grant changes are behavior-only or live in excluded root surfaces, so
they add no schema delta. Summary/description text on the credentials and
init-script rows was also reworded (descriptions only, not schemas).

## OAuth security-lane reconciliation (closes the previous hold)

`GET /.well-known/oauth-protected-resource` and
`/.well-known/oauth-protected-resource/{*suffix}` are registered inside
the **existing** `oauth2/handlers.rs::oauth2_wellknown_router` (GET-only,
method-specific; verified at the router source). Classification:
**retained `Mount::Excluded`, same deliberate family as the RFC 8414
authorization-server document** — standards-fixed root paths outside the
`/api/v1` envelope (like the `/oauth2` data plane and the terminal JWKS),
every document provider-gated behind a runtime hidden `404` (the snapshot
documents the always-mounted surface), and the `{*suffix}` wildcard route
cannot be expressed as a method+path table row. The MANIFEST reason was
rewritten from the stale pre-9728 text to state this deliberately, citing
`tests/oauth2_provider*.rs` as coverage. Because the router was already
classified, no surface rows and no drift change result — verified:
drift stayed exactly 48 with the routes mounted. The `oauth2_app:manage`
scope addition (authn catalog + `scope_pair` mapping) and grant/token
behavior changes touch no `/api/v1` route or registered schema. The
stale `site/src/lib/api/oauth2-apps.ts` header comment was left for the
site lane, per the OAuth lane's handoff.

## All classification decisions (final state)

**Flipped/added to `Api` across this audit** (all verified unconditionally
mounted into `api_router_with_auth` with method-specific routes, so the
TRACE→405 probe holds post-regeneration): `workspaces/dormant` (1 row),
`workspaces/sharing` (3), `templates/sharing` (3), `builds/timings` (2),
`notify::template_method_routes` (1), `provisioners::key_routes` (4,
reusing registered `ProvisionerKey`/`Create*`/`Created*` DTOs),
`meta::routes` (2), `firewall::{routes,agent_routes}` (8),
`instance_identity_routes` (`Api("/api/v1/agent")`, 3 public rows),
workspace-proxy/connection-log/ports-watch (9),
`agents/detail.rs` detail + metadata-watch (2 drift ops; startup-logs was
already snapshotted — `follow` is query-only), `secrets/batch.rs::routes`
(1), `sharing_policy/handlers.rs::routes` (2), plus template
dry-run projection rows (4) and `GET /files/{file_id}` (binary, `format`
query documented) — all already tabled by their lanes and re-verified
against handler code.

**DTO reconciliation (no new routes):** `libredev-types::AuthMethods`
gained `github` (`#[serde(default)]`, the only DTO edit; flows through
the `Res::Ref("AuthMethods")` row); `PATCH /templates/{template_id}` row
now `Req::Ref("UpdateTemplateRequest")` (`max_port_share_level` flows);
`POST /users` row documents the **server-local** `CreateUserRequest`
inline (`service_account` included — the handler does not deserialize the
registered types DTO). Service-account/template-cap changes are fully
represented through these existing rows.

**Retained `Excluded` — deliberate structural reasons, none stale:**
`base_router`, `oauth2_provider_router`, `oauth2_wellknown_router` (now
covering RFC 8414 + RFC 9728 + wildcard, provider-gated), `terminal_auth`
JWKS (root protocol surfaces); `oidc_routes` and `github_routes`
(conditional mounts — routers absent unless a provider is configured, so
a fixture can never pass the probe); SCIM 2.0 (RFC 7644 media types,
provider gate, `any(...)` catch-alls); ops listeners (`health.rs`
listener, `metrics`), notify ops metrics twin, `devcontainers` thin
wrapper. No "reclassify once regeneration happens" text remains anywhere
in the MANIFEST.

## Expected regeneration diff — exact 48 operations

`DELETE`: provisioners/keys/{key}, templates/{template_id}/permissions,
workspaceproxies/{proxy}, workspaces/{workspaceId}/permissions.
`GET`: agent/firewall/rules, agents/{agent_id},
agents/{agent_id}/listening-ports/watch, agents/{agent_id}/metadata/watch,
agents/{agent_id}/network-decisions, builds/{buildId}/timings,
connectionlog, debug/health/settings, deployment/config, files/{file_id},
organizations/{organization}/firewall/policy,
organizations/{organization}/firewall/policy/versions,
organizations/{organization}/network/decisions,
organizations/{organization}/network/sessions,
organizations/{organization}/settings/workspace-sharing,
provisioners/keys, provisioners/keys/{key}, regions,
templates/{template_id}/permissions,
templates/{template_id}/versions/{version_id}/dry-run/{job_id}/matched-provisioners,
templates/{template_id}/versions/{version_id}/dry-run/{job_id}/resources,
versions/{version_id}/dry-run/{job_id}/matched-provisioners,
versions/{version_id}/dry-run/{job_id}/resources, workspaceproxies,
workspaceproxies/{proxy}, workspaces/{workspaceId}/permissions,
workspaces/{workspaceId}/timings.
`PATCH`: organizations/{organization}/settings/workspace-sharing.
`POST`: agent/exchange/aws-instance-identity,
agent/exchange/azure-instance-identity,
agent/exchange/google-instance-identity, agent/firewall/logs,
provisioners/keys, users/{user}/secrets/batch, workspaceproxies,
workspaceproxies/me/{register,heartbeat,deregister}.
`PUT`: debug/health/settings,
notifications/templates/{notification_template}/method,
organizations/{organization}/firewall/policy,
templates/{template_id}/permissions, workspaces/{workspaceId}/dormant,
workspaces/{workspaceId}/permissions.
(all `/api/v1`-relative; the RFC 9728 root routes are intentionally
absent — excluded root surface.)

## Check results (final tree, after the OAuth lane landed)

- `cargo test -p libredev-server --test openapi_inventory`: 3/4 pass;
  `every_mounted_route_is_in_snapshot` fails **only** with exactly the
  48-operation list above — no unclassified-router panic, no
  in-snapshot-but-not-mounted rows. Closes the moment central integration
  runs `openapi --write`.
- `cargo run -p xtask -- openapi --check`: renders fully; fails only with
  the expected staleness error.
- `cargo check --workspace`: 0 errors. `cargo clippy -p xtask
  -p libredev-types`: 0 errors/warnings. `cargo fmt` / `rustfmt --check`:
  clean on all touched files.
- `cargo test -p libredev-client --test client` 27 passed,
  `cargo test -p libredev-types` 16 passed (`AuthMethods.github` wire
  compatibility proven).
- Files touched by this lane (nothing else): `crates/xtask/src/surface.rs`,
  `crates/libredev-server/tests/openapi_inventory.rs`, one DTO field in
  `crates/libredev-types/src/auth.rs`, and this report.

## Coordination notes

- If any lane later re-excludes the workspace-proxy registration plane,
  drop its 3 rows and re-run the drift comparison; no other classification
  interacts with another.
- 304-on-unchanged handlers (dormancy, notification template method) are
  documented at their primary 200 with the 304 flagged in the summary
  (the table carries one success per operation).
- `GET /regions` / `GET /deployment/config` remain `FREEFORM` by choice:
  dynamic secret-safe operator views; pinning richer schemas is a meta-lane
  follow-up, not a correctness gap.

## ADDENDUM — user DTO surface audit (2026-12-23): final clearance

### Audit result

- Audited every row that referenced the former `USER` static:
  `GET /users/me`, `PATCH /users/me`, `GET /users`, and `GET /users/{user}`.
  The first, second, and fourth mount `backfill::users::{me, update_me, get}`;
  the list mounts `backfill::users::list`. The user mutation handlers use the
  same `backfill::users::load` projection through `load_one`, so there is no
  row-specific dynamic or tri-state response to preserve.
- The stable item shape is exactly
  `{id, username, name, avatar_url, email, created_at, updated_at,
  last_seen_at, status, login_type, is_service_account, organization_ids,
  roles}`. `last_seen_at` and each role's `organization_id` are always
  serialized, with `null` when unset. `organization_ids` and `roles` are
  arrays; `is_service_account` is a required boolean. Service accounts project
  `login_type: "none"`; the mounted login values also include `password`,
  `oidc`, `token`, `oauth2_app`, and `unknown`.
- `types::User` has the same field set and Serde field order, and the new
  byte-for-byte types test round-trips the mounted service-account payload,
  including explicit nulls and the nested role. The registered `UserStatus`
  schema retains the repository-wide `unknown` SDK fallback; the mounted
  status constructor currently emits `active`, `dormant`, or `suspended`.
  This is the existing wire-enum compatibility convention, not a dynamic or
  free-form response row. The compact bootstrap `UserView` and `UserRef` are
  not substitutes: they omit the profile, service-account, membership, and
  role fields returned by these mounted handlers.
- `GET /users` is exactly `Page<User>`: required `items: User[]` and required
  `next_cursor: string | null`, with no additional properties. The generator
  already supports nested registered refs in `Res::Page`; no production
  generator change was needed.

### Exact additional regeneration delta attributable to this lane

- **Four operation content entries:** `GET /users/me`, `PATCH /users/me`, and
  `GET /users/{user}` change their 200 JSON schema from free-form object to
  `{"$ref":"#/components/schemas/User"}`. `GET /users` changes only the
  `items` element from free-form object to that same `User` ref; its
  `{items,next_cursor}` envelope remains required and `next_cursor` remains
  nullable.
- **Two existing component content entries:** `User.required` gains
  `last_seen_at`, and `SlimRole.required` gains `organization_id`. Their
  property types already included `null`; the change makes the always-emitted
  presence explicit. `User`, `LoginType`, `SlimRole`, and `UserStatus` remain
  registered and reachable through the refs.
- **Zero operation, path, or component-name additions/removals from this
  lane.** In particular, this lane adds no new component schema.
- For coordination context, the fresh render in this tree is **232 paths /
  310 operations / 123 schemas**, versus the committed **232 / 310 / 104**.
  An in-memory fresh-vs-committed comparison (no files written) found the
  19 pre-existing pending additions `AddOrganizationMember`,
  `CreateTemplateVersionDryRunRequest`, `CreateTemplateVersionRequest`,
  `Group`, `GroupMembersRequest`, `GroupSource`, `OrganizationMember`,
  `Template`, `TemplateDryRunJob`, `TemplateExample`, `TemplateExampleList`,
  `TemplateFileUpload`, `TemplateList`, `TemplateVariable`, `TemplateVersion`,
  `TemplateVersionList`, `TemplateVersionParameter`, `TemplateVersionSource`,
  and `TemplateVersionSourceFile`, with zero removals. The only changed
  pre-existing component schemas in that comparison were `User` and
  `SlimRole`, exactly the two entries above. Those 19 names are not additional
  changes from this user audit.
- Central SDK regeneration should consequently expose the two required
  nullable fields and the `User`/`Page<User>` response types. No
  `openapi.json` or `types.gen.ts` file was regenerated or hand-edited here.

### Verification and files

- `cargo test -p xtask`: **6/6 pass**, including the new user-row/envelope and
  schema-retention coverage.
- `cargo test -p libredev-types`: **all targets green**, including the new
  byte-pinned user payload and nullable OpenAPI schema tests.
- `cargo test -p libredev-server --test openapi_inventory`: **4/4 pass**.
- `cargo run -p xtask -- openapi --check`: expected stale-only failure
  (committed snapshot has 232 path entries; fresh generation differs); no
  route inventory failure.
- `cargo fmt --all -- --check`: clean; full `git diff --check`: clean.
- Files changed by this audit: `crates/xtask/src/surface.rs`,
  `crates/xtask/src/document.rs`, `crates/libredev-types/src/users.rs`,
  `crates/libredev-types/src/auth.rs`,
  `crates/libredev-types/tests/openapi.rs`,
  `crates/libredev-types/tests/struct_golden.rs`, and this report.
- **Remaining free-form rows using `USER`: none.** Other free-form surface
  rows and the unrelated `USER_DEFAULT_SCHEDULE` inline view were not changed.
  No runtime client/server mismatch was found in these four response rows;
  no owner handoff is required for them.

**Final clearance:** the targeted `USER`-static hold is cleared. Central
integration may proceed with its queued OpenAPI/SDK regeneration using the
delta above; all unrelated pending lane changes remain as previously
documented.
