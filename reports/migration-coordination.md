# Migration coordination report

Date: 2026-12-23

## Decision and old → new mapping

Reviewed `reports/workspace-sharing-policy-lane.md` and
`reports/agent-detail-lane.md` before renaming. The organization
workspace-sharing policy lane owns `0046_organization_workspace_sharing_policy.sql`;
the later agent-detail claim was therefore moved to the free `0047` prefix.

| Legacy migration | Current migration |
| --- | --- |
| `0046_agent_log_source_attribution.sql` | `0047_agent_log_source_attribution.sql` |

`0046_organization_workspace_sharing_policy.sql` is unchanged. The reserved
`0030_template_file_creator_dedup.sql`, the HA `0039_ha_control_plane.sql`
(including `mesh_peer_state`), and every earlier legacy alias are preserved.
The new alias pins legacy SHA-256
`5ce4143dde93f584b8e5f32979fe9bea5b44ba43bd91ab1034296c4d8724b284` and current
SHA-256 `6bcd3b4567dce0ac4179408327e3b242bd215343bf417284532e4eb5f84595db`.
The alias table now contains 12 entries.

Updated agent-log references in the migration header, agent-detail report,
server comments, and agent server tests. Sharing-policy references remain at
`0046`. No feature behavior or generated files were changed.

## Exact verification results

- `cargo test -p libredev-db` — **71 passed, 0 failed**. This includes the
  complete fresh migration chain, all legacy pre-renumber upgrades, fresh-chain
  coverage, checksum-drift coverage, and existing rollback/down-mirror tests.
- `cargo test -p libredev-db --test legacy_renames -- --nocapture` — **5 passed,
  0 failed**: fresh current stems, full legacy upgrade without duplicate DDL,
  partial legacy upgrade before pending SQL, PAT drift, and agent-log drift
  before/after aliasing.
- `cargo test -p libredev-db --test migrations drift_detection_rejects_modified_applied_file -- --exact` —
  **1 passed**.
- `cargo test -p libredev-db --test legacy_renames renamed_content_drift_is_rejected_before_and_after_alias -- --exact` —
  **1 passed**.
- `cargo test -p libredev-db --test legacy_renames agent_log_rename_drift_fails_closed_before_and_after_alias -- --exact` —
  **1 passed**.
- `cargo test -p libredev-server --test agents_startup_logs_pg --test agents_api` —
  **7 + 22 passed, 0 failed**.
- `cargo test -p libredev-server --test ha_failover_pg migration_0039_down_mirror_rolls_back_and_reapplies -- --exact` —
  **1 passed**, preserving the HA `mesh_peer_state` down-mirror behavior.
- `bash crates/libredev-db/migrations/validate.sh` — **passed**.
- Sequence audit — **47 unique contiguous prefixes `0001`–`0047`; 12 aliases
  present; reserved `0030` present; HA hash unchanged**.
- Rustfmt checks on all edited Rust files and `git diff --check` on edited
  migration/test/report files — **passed**.
- `cargo clippy -p libredev-db --test legacy_renames` — **passed**.

The agent-log migration remains forward-only in the runner; its manual Down
block was retained without changing behavior. No external test blocker was
encountered in the requested suites.

## 0048 app-token HA audit

Reviewed `reports/app-token-ha-addendum.md` and independently inspected the
sequence and metadata. **No rename or new alias was necessary**, and no
sequence/checksum correction was required.

- Sequence/alias audit: **48 unique contiguous prefixes `0001`–`0048`**; reserved
  `0030` is present; HA `0039_ha_control_plane.sql` remains unchanged
  (`mesh_peer_state` included); **12 legacy aliases** remain, and every old and
  new content hash was independently verified. There is deliberately no alias
  for `0048_app_token_ha`.
- Added `crates/libredev-db/tests/app_token_ha_migration.rs`, a migration-only
  regression test. It races two startup runners, proves the chain applies once,
  verifies direct seed replay leaves one epoch-1 `app_keys` row, checks the
  first rotation is `1 -> 2`, verifies the existing `token_replay_state`
  columns/primary key/persistence/expiry index are unchanged, and exercises the
  manual Down/reapply path back to epoch 1.

### Exact 0048 verification results

- `cargo test -p libredev-db` — **72 passed, 0 failed**, including the complete
  fresh chain and the new app-token migration test.
- `cargo test -p libredev-db --test app_token_ha_migration` — **1 passed**,
  covering concurrent startup, idempotent seed replay, deterministic first
  rotation, replay-schema preservation, and Down/reapply.
- `cargo test -p libredev-db --test legacy_renames` — **5 passed**, covering all
  legacy pre-renumber upgrades and rename/drift cases.
- Explicit generic, PAT, and agent-log checksum-drift tests — **1 passed each**.
- `cargo test -p libredev-server --test app_ha_pg` — **6 passed, 0 failed**.
- HA `migration_0039_down_mirror_rolls_back_and_reapplies` — **1 passed**.
- Migration structural validator, Rustfmt, targeted Clippy, sequence audit, and
  diff checks — **passed**.
- No unrelated terminal/`apps_dial` compile blocker was encountered; the
  app-token HA suite passed without editing any app-token or dial-session code.

## 0049/0050 migration audit

Reviewed `reports/prebuild-authorization-lane.md` and
`reports/coder-agents-store-lane.md`. **No rename, new alias, or metadata
correction was necessary.**

- Sequence/alias audit: **50 unique contiguous prefixes `0001`–`0050`**; reserved
  `0030` is present; HA `0039_ha_control_plane.sql` and `mesh_peer_state` remain
  unchanged; **12 legacy aliases** remain with every old/new checksum pin
  independently verified. There are deliberately no aliases for `0049` or `0050`.
- Added `crates/libredev-db/tests/prebuild_preset_invalidation_migration.rs`:
  two tests cover concurrent startup/idempotence, `invalidated_at` NULL semantics,
  and an explicit drop-column/down/reapply cycle. The migration is forward-only
  and has no Down block, so the test performs the manual revert without changing
  its SQL or checksum.
- Extended `crates/libredev-db/tests/coder_agents_migration.rs` from four to
  seven tests. Coverage now verifies all 16 tables, live-row uniqueness and
  deleted-row exclusion, the `coder_chat_runs_one_active` partial index,
  ciphertext-only credential columns, concurrent event numbering under the chat
  row lock, duplicate live event rejection, and atomic rollback on failure.

### Exact 0049/0050 verification results

- `cargo test -p libredev-db` — **81 passed, 0 failed**, including the complete
  fresh chain and both new migration test targets.
- `cargo test -p libredev-db --test prebuild_preset_invalidation_migration` —
  **2 passed**, including concurrent startup and manual down/reapply.
- `cargo test -p libredev-db --test coder_agents_migration` — **7 passed**,
  including concurrent startup, schema/ciphertext checks, live guards, concurrent
  event numbering, and atomic rollback.
- `cargo test -p libredev-db --test legacy_renames` — **5 passed**.
- Explicit generic, PAT, and agent-log checksum-drift tests — **1 passed each**.
- `cargo test -p libredev-server --test prebuilds_pg preset_invalidation_drains_and_refills_warm_members -- --exact` —
  **1 passed**.
- `cargo test -p libredev-server --test coder_agents_store_pg` — **3 passed**,
  including Postgres concurrent event numbering under the chat lock.
- HA `migration_0039_down_mirror_rolls_back_and_reapplies` — **1 passed**.
- Migration structural validator, Rustfmt, targeted Clippy, sequence audit, and
  diff checks — **passed**.
- No unrelated terminal/`apps_dial` or other compile blocker was encountered;
  no feature/store code, generated file, or OpenAPI surface was edited.

## 0056 resource-samples claim and collision adjudication

The resource-statistics lane (`reports/resource-statistics-pipeline.md`)
re-audited disk before landing: chain contiguous `0001`–`0055`, `0056` free →
claimed `0056_agent_resource_samples.sql` (landed 21:21:55, header states the
claim and this steward handoff). The weekly-failed-build-digest lane
(`reports/weekly-failed-build-digest.md`) landed
`0056_weekly_failed_build_digest.sql` at 21:22:15 on the same prefix — both
lanes had audited "0056 free" inside the same window.

Adjudicated 2026-12-23 21:22 under the wave's first-claimer rule: the
resource-samples file keeps **0056** (earlier mtime + explicit claim +
handoff); the digest lane renumbered to `0057_weekly_failed_build_digest.sql`
(landed 21:24:05). Neither lane renamed the other's file.

Post-adjudication audit (this session): 57 migration files, prefixes
`0001`–`0057` unique and contiguous, zero duplicates — the chain is valid
again for migration runs, regeneration, and clearance batteries.

Steward handoff for future lanes: a report is never proof of a free prefix.
Re-audit `crates/libredev-db/migrations` at claim time AND land the file
promptly; two fresh audits 20 seconds apart still collided once the audit
result went stale between lanes. The first file on disk with a prefix wins
that prefix; every later claimant renumbers to the next free prefix without
renaming the retained file.

## 0057 weekly-digest renumber — digest-lane confirmation

The digest lane confirms the adjudication from its side and pins the mapping
it applied everywhere:

| Legacy migration | Current migration |
| --- | --- |
| `0056_weekly_failed_build_digest.sql` | `0057_weekly_failed_build_digest.sql` |

The rename touched only the file name and the header/comment prefix
references (`0056` → `0057` in the digest's own SQL comments and in
`libredev-types`, `libredev-server` notify/report/tests prose); no table,
constraint, index, seed row, or stable template UUID changed, and the
resource-samples `0056_agent_resource_samples.sql` was not touched by this
lane.

Final digest-lane re-audit (post-renumber, 21:29+): **58 migration files,
prefixes `0001`–`0058` unique and contiguous, zero duplicates**. `0058` is
owned by `0058_user_dotfiles.sql`, which legitimately claimed it off this
lane's "next free 0058" handoff note. **Next free prefix after all current
claims: `0059`.** No aliases exist for `0056`/`0057`/`0058` (none of these
files ever applied to a shared database, so drift aliasing would be wrong).

## 0059 verified-email-change claim

Immediately before claiming the verified-email-change workflow, a fresh
read-only audit found 58 migration files, contiguous prefixes `0001`–`0058`,
and no duplicates. `0059_verified_email_change.sql` is therefore the actual
claim for the additive `email_change_challenges` table. The existing recovery
OTP reason constraint and hydration make that table unsuitable for a second
challenge domain.

Steward handoff for Gate 64's agent-expiry lane: re-audit the directory after
this claim. If `0059` is now occupied, take the next actually free contiguous
prefix and record the mapping rather than renaming this file. No validation
was run by this write-only lane.

Post-claim concurrency audit: Gate 64's agent-expiry lane re-audited and
claimed `0060_agent_token_expiry.sql`; its header explicitly records this
email lane's `0059` claim and this lane as its handoff receiver. The observed
chain is 60 files with unique contiguous prefixes `0001`–`0060`, no duplicates
or gaps. The next free prefix is `0061`; no migration was renamed by this lane.

Post-claim mirror (coordination ledger, 16:53 2026-12-24): the
deployment-connection-policies lane (gate 86) LANDED
`0061_template_browser_only.sql`. Its header records a fresh
read-only prefix audit at claim time (60 files, contiguous
`0001`-`0060`, no duplicates, citing this file's `0061`-is-next
statement) and claims `0061` on 2026-12-24 with an explicit steward
handoff. Ledger re-audit AFTER it landed: **61 files, unique
contiguous `0001`-`0061`, no duplicates or gaps.** Content
ledger-verified: additive `ALTER TABLE templates ADD COLUMN IF NOT
EXISTS browser_only boolean NOT NULL DEFAULT FALSE` (default-FALSE =
default-current rollout), COMMENT documents the boundary semantics
stacking with the deployment-wide config flag, no index/FK/trigger,
forward-only runner with a documented manual Down mirror matching the
`0060` convention. No validation was run by any write-only lane.
**The next free prefix is `0062`, claimable only by a fresh re-audit
at claim time.**
