# Prebuild agent-reinit — P0-1 durable substrate lane

Date: 2026-12-23
Status: slice **P0-1 (durable claim-reinit substrate) landed**. No emission
stream, no projector hook, no `Topic::prebuild_reinit`, no reinit route, no
agent wait loop, no DTO/wire module, no generated files, no OpenAPI surface.
The reinit row is written and durably readable — and read by nothing in
production code yet (later slices own that).

## 1. Migration prefix: audit, assignment, and the IdP-sync collision

`reports/prebuild-agent-reinit-plan.md` §2 and §8 said "re-audit before
claiming 0052; 0050/0051 were contested." Audit performed at implementation
time against the **actual directory**, not the plans:

- `crates/libredev-db/migrations/` contains **0001–0051, 51 files, unique and
  contiguous** (scripted check: no gaps, no duplicate prefixes).
  `0051_lifecycle_notification_kinds.sql` is the lifecycle-automation lane's
  **landed** file (its own report states "next free prefix is 0052"), so the
  chain head is 0051 even though `reports/migration-coordination.md` was last
  audited at 0050.
- **Two plans claimed `0052` on paper**: this lane
  (`0052_prebuild_agent_reinit`) and `reports/runtime-idp-sync-plan.md`
  (`0052_idpsync_runtime_settings.sql`). Neither had a landed file at audit
  time. A paper claim is not a reservation; the landed file is.

**Assignment: `0052_prebuild_agent_reinit.sql`** — the next actually available
contiguous prefix — is now landed by this lane and validated (chain tests
below). This is deliberately *not* "leave 0052 to IdP-sync because a plan
mentioned it first": that plan's own text ("claim via
migration-coordination") defers to the coordination process, and the
runner/`legacy_renames` suites only recognize landed files.

### Handoff required (record in `reports/migration-coordination.md` by its owner)

- **Claimed:** `0052_prebuild_agent_reinit.sql` — prebuild-agent-reinit lane
  (this report). Forward-only, no Down block.
- **Deferred:** `runtime-idp-sync` must **re-claim at 0053 or later** —
  re-audit the directory at its own implementation time (the coordination
  report's standing rule; 0050/0051/0052 were each contested on paper).
  Rename nothing; no legacy alias is needed for 0052 (never shipped under
  any other stem).
- The next audit of `migration-coordination.md` should record 52 unique
  contiguous prefixes `0001`–`0052`, reserved `0030` present, HA `0039`
  unchanged, 12 legacy aliases unchanged.

## 2. Schema (migration `0052`, forward-only)

Table `prebuild_claim_reinits` — one row per claim:

| Column | Contract |
| --- | --- |
| `workspace_id uuid PRIMARY KEY` | one row per claimed workspace (a workspace is claimable once: its member row is terminal and re-prebuild takes a new workspace) |
| `build_id uuid NOT NULL` | the claim's start build (member build #1 keeps prebuilds-system attribution); later the agent's applied-marker key |
| `build_number integer NOT NULL` | claim build's ledger number; drives derived supersede; CHECK > 0 |
| `owner_id uuid NOT NULL` | the **NEW** owner, from the claim transaction's rewrite target — never request-derived |
| `reason text NOT NULL DEFAULT 'prebuild_claimed'` | CHECK-pinned to the single current reason |
| `claimed_at timestamptz NOT NULL DEFAULT now()` | claim-transaction clock |
| `emitted_at timestamptz NULL` | stamped by the projector slice on claim-build job success; NULL = no event may be seeded yet |
| `terminal_status text NULL` | NULL (pending/succeeded) \| `'failed'` (fail **and** cancel terminalize); CHECK-pinned |

Deviations from the plan's §2 draft, per the task's "follow repository
conventions as applicable":

- **No `REFERENCES`/`ON DELETE CASCADE`** — the repo convention (validate.sh
  gates: "forward migrations retain the no-FK convention"; 0012 states it
  explicitly). Workspaces are soft-deleted (`deleted_at`), so rows are never
  orphaned by user deletes; the plan's §7-9 "CASCADE cleanup" check becomes a
  CHECK/constraint-shape test instead.
- **No `deleted_at`** — the row is a terminal claim audit fact, not a
  user-mutable entity.
- **CHECK constraints added** (`build_number > 0`, single reason, status
  domain, `emitted_at` XOR `terminal_status`) so the later slices cannot
  write an incoherent row (e.g. emit *and* terminal-fail one claim).
- **Supersede is derived, never stored** (plan §2 preserved): a row is
  superseded exactly when `EXISTS` a later `workspace_builds.build_number`
  for the workspace. The migration carries no supersede column, and a test
  proves a later build never rewrites the stored row.
- **No secondary index**: every planned reader keys on the `workspace_id`
  primary key (including the projector's "does a reinit row exist" gate,
  which knows the build's workspace). A later access path adds a follow-up
  migration.

## 3. Transaction semantics (the load-bearing property)

`claim::claim_one_pool` (the single producer both claim entry paths funnel
through — dedicated endpoint and inline preset-backed create) now calls
`reinit::insert_reinit_intent_tx(&mut tx, workspace_id, build_id,
build_number, owner_id)` **inside the existing claim transaction**,
immediately after `enqueue_claim_build_tx` and before the audit event +
outbox enqueue. Consequences, each covered by tests:

- **Rolled-back claim ⇒ no phantom row.** The insert shares the transaction
  with the ownership rewrite, member consumption, claim build, quota
  reservation, audit row, and outbox row; any later failure (including a
  forced audit-outbox failure *after* the intent insert) rolls all of it
  back. The claim keeps its all-or-nothing audit-sink shape.
- **Committed claim ⇒ exactly one durable record**, attributed to the claim
  build just created and the NEW owner just written (not the initiator, not
  the prebuilds system user). The primary key makes a second row a hard
  database error, never a silent duplicate.
- **No behavior change yet:** nothing in production reads the table;
  `emitted_at`/`terminal_status` stay NULL until the projector slice.

## 4. Files (this lane's ownership)

- `crates/libredev-db/migrations/0052_prebuild_agent_reinit.sql` — new.
- `crates/libredev-db/tests/prebuild_claim_reinit_migration.rs` — new (5 tests).
- `crates/libredev-server/src/prebuilds/reinit.rs` — new store:
  `REASON_PREBUILD_CLAIMED`, `ReinitRecord`,
  `insert_reinit_intent_tx` (pub(crate), claim-tx only), and
  `load_reinit_record(pool, workspace_id) -> Option<ReinitRecord>` — the one
  authoritative read the stream slice will build on (a pre-0052 claim simply
  reads `None`; no backfill, matching plan §8).
- `crates/libredev-server/src/prebuilds/claim.rs` — the single hook + one
  `use`, nothing else.
- `crates/libredev-server/src/prebuilds/mod.rs` — one `pub mod reinit;` line.
- `crates/libredev-server/tests/prebuild_claim_reinit_pg.rs` — new (4 tests).
- This report.

Not touched: `libredev-agent/*`, credential-consumers files,
`builds/project.rs`, `realtime/*`, `agents/*`, authorization core,
notification lanes, `cli/migrate.rs` (the runner loads `*.sql` from the
directory at runtime — a new file needs no code change), existing
migrations, generated files, OpenAPI surface.

## 5. Exact verification results

All PG suites ran hermetically against testcontainers Postgres 17 (no live
systems).

- `cargo test -p libredev-db --test prebuild_claim_reinit_migration` —
  **5 passed, 0 failed**: full column/type/nullable/default contract +
  single-PK + zero FK + zero trigger + exactly-four named CHECK + PK-only
  index; minimal claim-shape write defaults (`prebuild_claimed`, `now()`,
  NULL pending) + no-supersede-column; constraint refusals (duplicate PK,
  foreign reason, `'canceled'`, emit-XOR-terminal, build #0, missing owner);
  **concurrent startup applies 0052 exactly once** (advisory-lock race, two
  pools, observer counts one `schema_migrations` row, rerun no-op, table
  exists once); **manual Down/reapply** (drop table + un-record → reapply
  same file → clean empty table, defaults live again).
- `cargo test -p libredev-server --test prebuild_claim_reinit_pg` —
  **4 passed, 0 failed**, all through the real `try_claim` →
  `claim_one_pool` path with a reconciler-grown warm fleet:
  1. committed claim → exactly one record; owner = **new owner** (≠
     initiator, ≠ prebuilds system user); `reason='prebuild_claimed'`;
     `build_id` = the claim build the same transaction enqueued,
     `build_number` = ledger number 2 (member build #1 attribution
     untouched); `emitted_at`/`terminal_status` NULL.
  2. two committed claims → one record each, keyed to its own workspace and
     claim build (per-workspace count = 1).
  3. **commit/rollback atomicity:** forced trigger failure on
     `audit_export_outbox` (i.e. after the intent insert) → 500, zero reinit
     rows, member still `ready`, no claim build, `is_prebuild` still true —
     and the retried claim then commits exactly one record.
  4. supersede stays derived: seeding a later build leaves the stored row
     byte-identical while the ledger-side `EXISTS` derivation flips.
- `cargo test -p libredev-db` — **89 passed, 0 failed** total: full fresh
  chain (now through 0052), legacy upgrade/`legacy_renames` 5, drift
  detection, and every pre-existing migration test target green — proving
  the new file neither perturbs the chain nor any pinned checksum.
- `cargo test -p libredev-server --test prebuilds_pg` — **12 passed, 0
  failed** (claim semantics, quota re-attribution, the audit rollback test,
  concurrency, reconciler) — the claim path is behaviorally unchanged.
- `cargo test -p libredev-server --test delegated_workspace_create_pg` —
  **7 passed, 0 failed** (the inline preset-backed claim path also funnels
  through the hook, delegating the row onto the target owner).
- `cargo test -p libredev-server --test quota_pg` — **9 passed, 0 failed**
  (`prebuild_cost_is_exempt_until_claim_attribution` revalidates the quota
  interlock across the enlarged claim transaction).
- `bash crates/libredev-db/migrations/validate.sh` — **passed**; structural
  audit of the chain: 52 unique contiguous prefixes `0001`–`0052`.
- `rustfmt --check` on all five Rust files — passed (workspace `cargo fmt
  --check` separately flags pre-existing drift in `authn/handlers.rs`, not
  this lane's file); `cargo clippy -p libredev-db --test
  prebuild_claim_reinit_migration` and `cargo clippy -p libredev-server
  --test prebuild_claim_reinit_pg` — clean; `git diff --check` on edited
  files — clean.
- `cargo check -p libredev-db --tests` and `-p libredev-server` (lib + test
  target) — passed. Remaining lib warnings are pre-existing in other lanes'
  files.

Tree note: another lane was concurrently editing `templates/lifecycle.rs`
and `coder_agents/*` in this shared worktree during the session; two check
runs caught their mid-save states (94 transient `coder_agents` errors at
one point). Every suite above ran against a lib that compiled clean, and no
file outside this lane's ownership list was modified.

## 6. Handoffs to the later slices (unchanged plan; new facts)

- **P0-2 emission (projector):** stamp `emitted_at` on claim-build job
  success (`transition='start'`) and `terminal_status='failed'` on
  fail/cancel-terminalize, inside `project_job`'s terminal transaction —
  the CHECK makes emit+fail an incoherent write. Gate on
  `load_reinit_record` (PK read by the build's workspace id) so ordinary
  builds pay one indexed no-match read. `Topic::prebuild_reinit` + wake
  payload remain this slice's additions.
- **P0-3 stream:** read through `load_reinit_record` + the derived supersede
  `EXISTS`; pre-0052 legacy claims read `None` → derived `already_handled`
  per plan §1 (no backfill). Surface/OpenAPI regeneration happens there.
- **IdP-sync lane:** take **0053+** after re-auditing; record the 0052
  assignment here and the rename-free deferral in
  `reports/migration-coordination.md` (owner: coordination lane).
