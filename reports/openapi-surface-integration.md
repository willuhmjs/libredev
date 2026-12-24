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

>
> Plus the pending `notify_pg` confirmation and the cross-lane full-matrix
> validation. (`reports/secret-inventory-coordination.md`, filed 12:25,
> tracks the ALLOWLIST work on a **separate lane** — this lane consumes
> none of it and keeps generated files and feature code untouched.) Then
> all owed rows land and ONE exact delta issues versus 246/330/169.> **Pending alongside:** the cross-lane **full-matrix validation**
> (central integration's run) must land green before the next delta ships.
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
