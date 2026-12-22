-- 0011_quota_contract.sql
-- The C04 quota unit contract: uptime milliseconds, end to end. This is an
-- IDENTITY migration. No column renames, no type changes, no value
-- conversion: every quota column already carries its canonical *_ms name
-- with millisecond semantics, and every stored value keeps its exact value.
-- What this file adds is the contract made visible in the schema, so a
-- stored duration can never be silently reinterpreted:
--
--   * validated non-negative CHECKs on every quota and usage duration and
--     count column (a validated ADD CONSTRAINT scans existing rows, so a
--     database holding an out-of-unit negative value fails this migration
--     atomically; the offending row is rejected at preflight and stays
--     untouched for the operator, never clamped or rescaled);
--   * unit comments declaring millisecond semantics on every contract column
--     that lacked one, marking each value as under the unit contract;
--   * an organization read index on quota_policies (organization-scoped
--     policy reads are the canonical query shape).
--
-- The credit-flavored DTO fields retired by this contract live in
-- libredev-types and are renamed or removed there in the same wave; the full
-- old->new mapping is docs/src/content/docs/admin/quotas.mdx. No route
-- mounting and no enforcement ship with this file (build-time enforcement is
-- the R3.2 lane), and CommitQuota stays unactivated (spec 06 boundary).
--
-- daily_cost_ms keeps its legacy integer width: widening to bigint changes
-- the reader-side row type, so it ships with the enforcement lane that owns
-- those readers. This is a type-convention exception recorded in the mapping,
-- not a value change.

-- ---------------------------------------------------------------------------
-- 1. Unit-contract CHECKs. Each constraint validates existing rows at apply
--    time; violation aborts the whole migration transaction.
-- ---------------------------------------------------------------------------

ALTER TABLE workspace_builds
  ADD CONSTRAINT workspace_builds_daily_cost_ms CHECK (daily_cost_ms >= 0);

ALTER TABLE workspace_resources
  ADD CONSTRAINT workspace_resources_daily_cost_ms CHECK (daily_cost_ms >= 0);

ALTER TABLE quota_policies
  ADD CONSTRAINT quota_policies_allowance_ms CHECK (allowance_ms >= 0),
  ADD CONSTRAINT quota_policies_consumed_ms CHECK (consumed_ms >= 0),
  ADD CONSTRAINT quota_policies_fence_version CHECK (fence_version >= 0);

ALTER TABLE usage_rollups
  ADD CONSTRAINT usage_rollups_active_ms CHECK (active_ms >= 0),
  ADD CONSTRAINT usage_rollups_ping_count CHECK (ping_count >= 0);

-- groups.quota_allowance_ms already carries groups_quota_allowance from the
-- baseline; it is not re-added here.

-- ---------------------------------------------------------------------------
-- 2. Unit comments. These mark each contract column as millisecond-valued;
--    none of these columns carried a comment before this file, so the
--    mirrored down SQL clears them back to NULL.
-- ---------------------------------------------------------------------------

COMMENT ON COLUMN groups.quota_allowance_ms IS
  'Group quota allowance in uptime milliseconds (C04 unit contract).';

COMMENT ON COLUMN quota_policies.allowance_ms IS
  'Quota budget in uptime milliseconds for this owner and organization (C04 unit contract).';

COMMENT ON COLUMN quota_policies.consumed_ms IS
  'Quota consumption in uptime milliseconds (C04 unit contract). Enforced at build time in R3.2; this column is contract-complete today.';

COMMENT ON COLUMN usage_rollups.active_ms IS
  'Active workspace uptime rolled up for the day, in milliseconds (C04 unit contract).';

COMMENT ON COLUMN workspace_builds.daily_cost_ms IS
  'Uptime-millisecond cost booked by this build (C04 unit contract). Integer width is a legacy holdover; the bigint widening ships with the enforcement lane that owns the readers. No value conversion.';

COMMENT ON COLUMN workspace_resources.daily_cost_ms IS
  'Uptime-millisecond daily cost of this resource (C04 unit contract). Integer width is a legacy holdover; the bigint widening ships with the enforcement lane that owns the readers. No value conversion.';

-- ---------------------------------------------------------------------------
-- 3. Organization read path for policy lookups (hot read shape: policies for
--    one organization, per-owner rows included).
-- ---------------------------------------------------------------------------

CREATE INDEX IF NOT EXISTS quota_policies_org ON quota_policies (organization_id);
