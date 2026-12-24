-- 0018_generic_credit_quotas.sql
-- Versioned quota-unit migration: generic, whole credits/day (quota schema v2).
--
-- The C04 uptime-millisecond columns are legacy telemetry/compatibility data.
-- They are deliberately NOT converted, rescaled, or used as credit values.
-- Nullable credit-cost columns distinguish an unknown/legacy cost (NULL) from
-- a known zero-cost build (0). Legacy daily_cost_ms columns also become
-- nullable and lose their defaults so new credit-only rows cannot be mistaken
-- for uptime measurements; existing values and constraints are preserved.
-- New credit allowances are also nullable on
-- existing groups so an unconfigured legacy group is not silently granted a
-- credit budget derived from its old millisecond allowance.
--
-- workspace_builds.quota_consumed_credits is the current contribution of the
-- latest build to its owner's consumption. daily_cost_credits retains the
-- forecast/actual declared cost for forecasts and display; reserved_cost_credits
-- preserves the admission forecast when completion replaces the actual cost.
-- Stop/delete/failed-start paths set only quota_consumed_credits to zero;
-- declared forecasts and unknown costs remain distinguishable in history.
-- This makes latest-build consumption explicit and prevents completion from
-- overwriting another workspace's reservation.

ALTER TABLE groups
  ADD COLUMN quota_allowance_credits bigint,
  ADD CONSTRAINT groups_quota_allowance_credits
    CHECK (quota_allowance_credits IS NULL OR quota_allowance_credits >= 0);

COMMENT ON COLUMN groups.quota_allowance_credits IS
  'Generic whole credits/day allowed to each member (quota schema v2). Group allowances are additive. NULL means no credit allowance was configured; legacy quota_allowance_ms is never converted.';
COMMENT ON COLUMN groups.quota_allowance_ms IS
  'DEPRECATED legacy uptime-millisecond allowance (quota schema v1). Preserved unchanged for compatibility; never interpreted as credits/day.';

ALTER TABLE quota_policies
  ADD COLUMN allowance_credits bigint,
  ADD CONSTRAINT quota_policies_allowance_credits
    CHECK (allowance_credits IS NULL OR allowance_credits >= 0);

COMMENT ON COLUMN quota_policies.allowance_credits IS
  'Optional explicit per-user override in generic whole credits/day (quota schema v2). NULL uses the sum of the owner''s group quota_allowance_credits values. Legacy millisecond columns do not participate in credit enforcement.';
COMMENT ON COLUMN quota_policies.allowance_ms IS
  'DEPRECATED legacy uptime-millisecond allowance (quota schema v1). Preserved unchanged; never interpreted as credits/day.';
COMMENT ON COLUMN quota_policies.consumed_ms IS
  'DEPRECATED legacy uptime-millisecond consumption (quota schema v1). Credit consumption is derived from latest-build quota_consumed_credits instead; this value is never reinterpreted.';
COMMENT ON COLUMN quota_policies.fence_version IS
  'Optimistic-concurrency token shared by the versioned policy row. Credit admission also takes the owner/organization advisory lock before reading latest-build consumption.';

ALTER TABLE workspace_builds
  ALTER COLUMN daily_cost_ms DROP NOT NULL,
  ALTER COLUMN daily_cost_ms DROP DEFAULT,
  ADD COLUMN daily_cost_credits bigint,
  ADD COLUMN reserved_cost_credits bigint,
  ADD COLUMN quota_consumed_credits bigint NOT NULL DEFAULT 0,
  ADD CONSTRAINT workspace_builds_daily_cost_credits
    CHECK (daily_cost_credits IS NULL OR daily_cost_credits >= 0),
  ADD CONSTRAINT workspace_builds_reserved_cost_credits
    CHECK (reserved_cost_credits IS NULL OR reserved_cost_credits >= 0),
  ADD CONSTRAINT workspace_builds_quota_consumed_credits
    CHECK (quota_consumed_credits >= 0);

COMMENT ON COLUMN workspace_builds.daily_cost_credits IS
  'Declared generic whole credits/day for this build (quota schema v2). NULL means unknown or legacy; zero is a known zero-cost build. Start forecasts and completed actual costs use this column.';
COMMENT ON COLUMN workspace_builds.reserved_cost_credits IS
  'Admission forecast in generic whole credits/day, retained when actual completion cost is projected. NULL means no known forecast.';
COMMENT ON COLUMN workspace_builds.quota_consumed_credits IS
  'Current generic credits/day contributed by this build to the latest-build quota ledger. Only the latest build of each live, non-prebuild workspace counts. Stop/delete and failed starts release this contribution to zero without erasing daily_cost_credits history.';
COMMENT ON COLUMN workspace_builds.daily_cost_ms IS
  'DEPRECATED legacy uptime-millisecond cost (quota schema v1). Existing values are preserved; new credit-only rows use NULL. Never interpreted as or overwritten with generic credits/day.';

ALTER TABLE workspace_resources
  ALTER COLUMN daily_cost_ms DROP NOT NULL,
  ALTER COLUMN daily_cost_ms DROP DEFAULT,
  ADD COLUMN daily_cost_credits bigint,
  ADD CONSTRAINT workspace_resources_daily_cost_credits
    CHECK (daily_cost_credits IS NULL OR daily_cost_credits >= 0);

COMMENT ON COLUMN workspace_resources.daily_cost_credits IS
  'Declared generic whole credits/day contributed by this resource (quota schema v2). NULL means unknown or legacy. Fractional, negative, and non-finite Terraform costs are rejected rather than rounded.';
COMMENT ON COLUMN workspace_resources.daily_cost_ms IS
  'DEPRECATED legacy uptime-millisecond resource cost (quota schema v1). Existing values are preserved; new credit-only rows use NULL. Never interpreted as or overwritten with generic credits/day.';

CREATE INDEX workspaces_credit_consumption
  ON workspaces (owner_id, organization_id)
  WHERE deleted_at IS NULL AND is_prebuild = false;

-- Manual Down (the normal runner applies migrations forward-only):
-- DROP INDEX IF EXISTS workspaces_credit_consumption;
-- ALTER TABLE workspace_resources DROP COLUMN IF EXISTS daily_cost_credits;
-- ALTER TABLE workspace_builds DROP COLUMN IF EXISTS quota_consumed_credits;
-- ALTER TABLE workspace_builds DROP COLUMN IF EXISTS reserved_cost_credits;
-- ALTER TABLE workspace_builds DROP COLUMN IF EXISTS daily_cost_credits;
-- ALTER TABLE quota_policies DROP COLUMN IF EXISTS allowance_credits;
-- ALTER TABLE groups DROP COLUMN IF EXISTS quota_allowance_credits;
-- New credit-only rows have NULL daily_cost_ms. An operator must choose an
-- explicit legacy backfill before restoring the old NOT NULL/default constraints.
-- Restore the earlier legacy comments from 0011_quota_contract.sql if a
-- rollback must also restore their exact documentation text.
