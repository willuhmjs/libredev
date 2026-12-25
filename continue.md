# continue.md — LibreDev continuation handoff

> **Current wrap-up:** 2026-12-24, through surface gate 121. Earlier sections retain the gate-77 snapshot for history; use the final **Laptop handoff wrap-up** section for current status. Active subagent sessions were stopped at the user’s request: gate 120 was cancelled and gate 121 completed before the stop. Verify current reports, sessions, and git state before acting; do not duplicate active work or repeat the completed checkpoint push.

## Objective

Bring `/home/will/git/libredev` to Coder OSS/self-hosted Enterprise feature and UX parity, fixing security and correctness gaps through repeated audit/fix waves. Use `/home/will/git/coder` only as behavioral reference. Read and respect `LICENSE.enterprise`; implement independently in Rust/Svelte rather than copying Enterprise source.

The main agent coordinates. Development and audits are delegated. Preserve Coder-like accessible UX, clear loading/error/empty states, animated skeletons, and reduced-motion support.

## Standing audit/fix cycle

On **every** gap-audit return:

1. Dispatch evidenced WRITE-ONLY implementation lanes—up to **20 concurrent**, using `odu-cs/qwen3-8-flash-next` for additional lanes. Group findings only when shared files make separate lanes unsafe.
2. Give every lane explicit file ownership, focused tests, and its report path. No generated-file edits, commits, pushes, deploys, live systems, or subagent spawning by implementation lanes.
3. Update `reports/openapi-surface-integration.md` with actual route/DTO/migration impacts and preserve dated history.
4. Immediately launch a fresh `odu-cs/nemochonk-flash-422b` read-only audit with the cumulative completed/active/queued/accepted-exclusion map and `FEATURES_IMPLEMENTED.md` as the blacklist.
5. Repeat on every return. If an audit reports exactly `No new gaps found`, do not invent work; integrate any active lane reports and keep the hourly probe active unless the user explicitly requests another audit.

## Current restrictions

- Implementation is **WRITE ONLY**: code and report edits are allowed, but do not run `cargo`, `rustc`, `pnpm`, `vitest`, `playwright`, builds, compilation, tests, generators, or migrations. Validation requires explicit user authorization.
- Never hand-edit generated SDK files. Regenerate only through prescribed generators after actual handler/DTO/migration review, machine drift probe, surface clearance, and user permission. Format `types.gen.ts` only after final generation.
- Do not revert the extensive modified/untracked user and concurrent-agent work, including generated artifacts, `.svelte-kit/`, and `reports/`.
- Do not deploy. Deployment requires a valid replacement kubeconfig and token rotation, proven off-cluster PostgreSQL backup/restore, required credentials/inventory, explicit go-ahead, atomic control-plane/provisionerd/workspace image tags, and a rollback plan.

## Historical active work at the gate-77 snapshot

Verify whether final reports have since landed before assigning anything new.

| Work | Session / owner | Expected output |
|---|---|---|
| Broad cumulative read-only audit through gate 77 | `ses_d59e3e692ffeMqBFNGTGA2dHxP` | New-gap report or `No new gaps found` |
| Gate 75: organization-safe CLI template+workspace resolution | `ses_d59e51608ffePjAmuarahWSlVR` | `reports/cli-organization-safe-resolution.md` |
| Gate 76: Svelte template organization identity | `ses_d59e51607ffe8jrP7d0TvT6nmx` | `reports/svelte-template-organization-identity.md` |
| Gate 77: server available-owners organization resolution | `ses_d59e51606ffe2B71A8WtMGZGEp` | `reports/available-owners-organization-resolution.md` |
| Surface ledger coordination | `ses_d5e582fc6ffeXo9NQVseGOLkgv` | `reports/openapi-surface-integration.md`, gates 1–77 |

- Gate 75 combines template and workspace CLI findings to avoid `cli/lib.rs` conflicts. It covers configured-org template lookup, create/409 reconciliation, `owner=me`, `limit=2`, and UUID-shaped ID→name retry only on 404.
- Gate 76 carries organization identity through Svelte routes, links, mutations, and all dependent query keys. ID routes remain unchanged.
- Gate 77 preserves the UUID fast path and delegated-create owner-list scope. Its exact query/route delta is undecided until actual handler and machine drift review.
- All implementation lanes through gate 74 have filed reports. Use `FEATURES_IMPLEMENTED.md` for the complete blacklist.
- A second feature-finder audit was explicitly requested but **had not been dispatched** at this snapshot. After the checkpoint, dispatch a fresh read-only Flash agent with `FEATURES_IMPLEMENTED.md` as blacklist, focused on fully missing features and avoiding duplication of the broad active audit/current gates.
- The documentation writer `ses_d59e2318fffeIblZDe3J5Bh2De` was intentionally interrupted because it had produced neither document and the user requested immediate direct writing. Do not wait for it or duplicate its cancelled assignment.

## Historical audit context through gate 77

- The cumulative audit through gate 74 returned `No new gaps found`.
- The following audit returned four target-resolution findings, now assigned as gates 75–77: CLI template organization scoping, Svelte template organization identity, server `available-owners` organization ambiguity, and CLI workspace bare-name/UUID-shaped resolution.
- Do not rediscover those findings or any completed work in `FEATURES_IMPLEMENTED.md`.

## Open decisions and handoffs—not new gaps

- **Gates 64/73:** agent retirement semantics are reconciled, but main review and full validation remain. Open proof gaps are harness time-travel, no live stranded-agent re-mint post-deadline test, deliberately unfabricated unreachable state, HA/rotation suites, and the unexecuted 0060 Down mirror.
- **Gate 65:** HTTP trailers are not propagated while the body-deadline wrapper is active. Requires trailer-preserving code or explicit main-agent acceptance. This is **not accepted** and blocks clearance.
- **Gate 66:** email-change OpenAPI/inventory/client/Svelte integration and validation.
- **Gates 57/58/62/67:** joint support-debug contract review and real mesh/socket validation.
- **Gates 60/61/63/68:** joint cancellation diff review and test-count reconciliation (+4 functions versus five listed additions; the 409 assertion rides an existing test).
- **Gate 69:** joint review with gate 61’s live template-policy propagation.
- **Gates 70/71/74:** joint CLI/Svelte contract review and all tests.
- **Gate 72:** actual resync/byte-budget frame diff and authorized-child-read review.
- Metrics collector `serve()` attachment/config docs; runtime-profiling real-backend boot/OpenAPI; HSTS `meta.rs` review; owed OpenAPI rows; external-provider `token_uses_basic_auth`/site fixture; resource-stat generated types; daemon config/boot/spawn/metrics wiring.
- GitHub-conversion and agent-external-auth compiler reruns; `tests/notify_pg.rs` lifecycle `.execute(pool)` errors; token-rotation inventory tests; custom-tag/port-share/provisioner-query/OAuth2-secret handoffs.
- Remaining IdP-sync and prebuild-reinit plan slices, CLI handoffs, later Coder Agents slices, and all validation-only work.

## Historical integration state at the gate-77 snapshot

- Generated baseline: **246 paths / 330 operations / 169 schemas**, **200 TypeScript exports**.
- Centralized OpenAPI/SDK regeneration and the full integrated test matrix remain pending under the consolidated surface HOLD.
- Migrations: **60 unique contiguous files, 0001–0060**. Gate 66 claimed `0059_verified_email_change.sql`; gate 64 claimed `0060_agent_token_expiry.sql`. Next free is **0061 only after fresh claim-time re-audit**.
- The duplicate-0056 collision HOLD was released; the consolidated surface HOLD remains active.

## Git checkpoint instruction already approved and completed

> **Completion update:** checkpoint `8f01e5a` (`Checkpoint LibreDev feature parity work`) was created and pushed to `origin/main`. Later work remains uncommitted; no new push is authorized by this handoff.

After being told the tree contained extensive modified/untracked work, generated artifacts, `.svelte-kit/`, reports, and active gates 75–77 with no full validation, the user explicitly selected **“Push current WIP”**, then said **“hurry up and write it and push.”**

The approved plan was:

1. Write `FEATURES_IMPLEMENTED.md` and `continue.md`.
2. Stage **all current modified and untracked files** with `git add -A`.
3. Create a checkpoint commit (`Checkpoint LibreDev feature parity work`).
4. Push to `origin main` (`git@github.com:willuhmjs/libredev.git`).
5. Run no builds or tests; active lanes may have advanced and later work will need another explicitly authorized push.

This was a **one-time authorization for the then-current WIP**, not standing permission for future pushes or deploys. Before acting, run:

```bash
git status --short --branch
git log -1 --oneline
```

If the checkpoint already exists, do not repeat it. If it is still pending and you are executing that explicit instruction, include both documentation files and all then-current modified/untracked files. Do not clean or reset the tree.

## Ordered next actions

1. Read `continue.md`, `FEATURES_IMPLEMENTED.md`, the full surface ledger, `reports/migration-coordination.md`, and every current report.
2. Inspect git status/log and gate 75–77 reports to determine what is already completed or pushed.
3. Integrate active-lane and audit returns into the ledger. For each new evidenced finding, dispatch up to 20 write-only qwen lanes, update the hold, and immediately launch the next cumulative Flash audit.
4. Dispatch the requested second feature finder with `FEATURES_IMPLEMENTED.md` if it has not already been dispatched.
5. Resolve main-owned gate-65 trailer and gate-64/73 proof-gap reviews without claiming validation.
6. Only after explicit user authorization, run the full validation matrix below.
7. Only after actual mounted handler/DTO/migration review, machine drift probe, all gates clear, and user permission, regenerate OpenAPI/SDK through prescribed generators.
8. Execute the one-time WIP push only if still pending and covered by the approval above. Never deploy under the current blocks.

## Validation commands—only when WRITE ONLY is lifted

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

Do not run these under the current restriction.

## Laptop handoff wrap-up — 2026-12-24

### Session and wrap-up status

- The user selected **stop sessions + update docs**. No documents were deleted.
- Gate 120 (`ses_d5532f5c0ffe477JfAhJ6dP6vK`) was interrupted and **cancelled**. Live `AgentControl` is incomplete and `reports/loadtest-live-agent-control.md` does not exist. Do not treat gate 120 as complete.
- Gate 121 (`ses_d552fa23effe8apqT2f6tA15CQ`) had already completed before the stop. `reports/file-logging-sink.md` is filed.
- A session-database query for `idle_outcome IS NULL` returned no rows: **no active subagent sessions remain**. Gate 108 is queued and gate 109 is paused with existing `idle_reaper.rs` edits/report and no running commands.
- Earlier gate 102/103/105/106/107 results are preserved as history. No new validation was authorized after the stop request.

### Latest audit and assigned work

- The stalled audit `ses_d5537c25effe2JE71XjP12YwK4` was cancelled. Retry `ses_d55363dccffezEHcTgnsg31M6J` returned **3 source-evidenced gaps**, assigned to gates 119–121.
- **Gate 119 is complete:** `libredev-loadtest` with `cli` feature was added at `libredev-cli/Cargo.toml:38` and `Cargo.lock`; experimental/unstable `Loadtest` was registered at `cli.rs:144`; `ScenarioId` validation is at `lib.rs:1196` and `run_cli` delegation at `:1201`. NEW `tests/gate119_loadtest_cli_registration.rs` has **9 test attributes**, all unexecuted. The 128-line report is `reports/loadtest-cli-registration.md`. Registration alone does **not** make live scenarios operational.
- **Gate 120 was cancelled before a final report.** `reports/loadtest-live-agent-control.md` is absent. `RestDriver::as_agent_control()` remains unimplemented/default `None`; reconnect churn, metadata batch, transitions and synthetic fanout remain blocked. Restart only with explicit authorization, using the existing agent API, RAII connection/kill cleanup, bounded polling/caps and real measurements—never fake measurements.
- **Gate 121 is complete:** `reports/file-logging-sink.md` implements `log.file` through CLI/server plain and OTLP initialization, removes the old guard, and adds a redacting `FileWriter` with Unix `0600`, read/write validation, 5 MiB rotation with one backup, per-event flush and explicit shutdown, mutex-protected writes, and exactly one destination (file or stderr, never both). Human/JSON formatting and PEM/sensitive-query scrubbing are preserved. `git diff --check` passed on owned paths. An accidental `rustc --version` probe was documented; it did not compile project code or produce build artifacts. Compilation, focused tests, clippy, formatting, local smokes, final diff review and joint 119/121 review remain required.
- The payload-`seq` limitation remains separate: real `AgentLog`/`JobLog` payloads lack `seq`, so `log_payload_gaps` remains **BLOCKED** pending a product decision. Do not invent `seq` fields or claim it is fixed.
- Waits numbering was corrected to **1–121** after a blockquote-formatting artifact. Final audit: **121 entries, max 121, no missing numbers and no duplicates**.

### Current restrictions for the laptop agent

- **WRITE ONLY again:** do not run `cargo`, `rustc`, `pnpm`, `vitest`, `playwright`, builds, compilation, tests, generators, compiling formatters or migrations unless the user explicitly reauthorizes them. Code and report edits only; no network or live systems.
- Never hand-edit generated SDK files. OpenAPI/SDK regeneration remains forbidden under the consolidated HOLD until actual handler/DTO/migration review, machine drift probe, all gates clear and explicit user permission. Format `types.gen.ts` only after final generation.
- **No commits, pushes, deploys or publication** without new explicit go-ahead. Checkpoint `8f01e5a` was already pushed; later work requires a new authorization. Do not repeat that checkpoint.
- Do not revert extensive modified/untracked work, including `Cargo.lock`, source files, reports and `.svelte-kit/`. Do not clean or reset the tree.
- Deployment remains blocked pending a valid replacement kubeconfig and token rotation, proven off-cluster backup/restore, required credentials/inventory, explicit go-ahead, atomic image tags and a rollback plan.
- Model guidance at wrap-up: the latest explicit preference was `odu-cs/nemochonk-nano-95b`; the user later permitted `odu-cs/nemochonk-flash-422b` again. The probe’s fix-lane mix is 50/50 Nano/Qwen, maximum five of each, but **no new lanes should be dispatched until the user resumes**. Temporary TPS benchmarks are paused (Flash 3.03 and Nano 2.32 end-to-end words/sec proxies; Qwen not started), not provider-reported token-level TPS.

### Integration state at wrap-up

- Generated baseline: **246 paths / 330 operations / 169 schemas**, **200 TypeScript exports**. Centralized OpenAPI/SDK regeneration and the full integrated matrix remain pending under the HOLD except for targeted offline checks; they are not complete.
- Migrations: **61 unique contiguous files, 0001–0061**, including gate 86’s `0061_template_browser_only.sql` with default `false` and a Down mirror. Next free is **0062 only after a fresh claim-time re-audit**. Gate 86’s final report is filed and config files were released; gate 95’s four security integrations are complete with discrepancies preserved (one `HttpConfig::default()` spread rather than two, and two standalone new test files rather than three plus in-module tests).
- Reports: **200** at the last integration before wrap-up; re-count on the laptop. Waits are verified at **1–121**.
- Git: checkpoint `8f01e5a` (`Checkpoint LibreDev feature parity work`) was pushed earlier. HEAD remains at that checkpoint with extensive uncommitted changes; **no new push is authorized by this document alone**.

### Ordered next actions for the laptop agent

1. Read this wrap-up first, then `FEATURES_IMPLEMENTED.md`, the full surface ledger, `reports/migration-coordination.md`, all current reports, and `git status --short --branch && git log -1 --oneline`. Verify session state before starting new workers and do not repeat `8f01e5a`.
2. Integrate gate 121’s report into the ledger if it is not already present and preserve gate 120’s cancelled/incomplete status. Do not mark gate 120 complete or the payload-`seq` limitation resolved.
3. Resume gate 120 `AgentControl` only with explicit user and environment authorization. Implement `RestDriver` using the existing agent API, RAII connection/kill cleanup, bounded polling/caps and real reconnect/metadata/transition/fanout measurements with mock-server tests. Do not substitute fake measurements or invent payload `seq`.
4. Keep gate 108’s 53-error client triage queued until type validation is reviewed and builds are reauthorized. Gate 109’s idle-reaper close-trait work remains paused; inspect its existing edits/report before deciding whether to resume, with no builds.
5. Work through existing joint reviews/handoffs without rediscovering them: gate 65 trailers; gate 64/73 proof gaps; gate 66 surface integration; support-debug, cancellation, scheduling and organization/group reviews; gate 110 coordinator route registration/schema drift; gate 111/116 schedule semantics and DTO optionality/drift; gate 114 installation route/manifest registration and joint 112/114/113 reviews; gate 115 help/version smokes; gate 117 `account.rs` `probe_client` siting (report-claimed, not independently confirmed) plus rewiring/local TLS validation; gate 118’s two ownership exceptions and cargo/TLS validation; the separate `has_external_agent=true` server filter; the build-secret read path; token rewrap/dbcrypt/OIDC rewrap; agent firewall; metrics/profiling/daemon wiring; remaining IdP-sync, prebuild-reinit and later Coder Agents slices.
6. Only with new explicit authorization, run the validation matrix in the preceding section and use prescribed generators after surface clearance. **Do not run OpenAPI/SDK generation now.**
7. Do not push, deploy or publish without new explicit go-ahead and every safety gate. The hourly probe automation `aut_2a16a815d001BEXE6pV3lo7oNB` was still active at wrap-up; the user/laptop agent should pause it before taking over if no new sessions are desired.
