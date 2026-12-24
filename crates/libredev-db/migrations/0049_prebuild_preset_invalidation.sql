-- 0049_prebuild_preset_invalidation.sql - durable per-preset drain stamps
--
-- The prebuilds lane gains an operational control: invalidating one preset
-- (an admin action on the pool settings surface, mirroring how a template
-- update drains the old version's members). The stamp is the only durable
-- piece — the reconciler does the rest:
--
-- * `template_presets.invalidated_at` records the instant the preset was
--   invalidated. NULL (every existing row) means "never invalidated", so
--   the migration changes no member's fate.
-- * On the next sweep, every member of that preset's pools created *before*
--   the stamp is drained through the standard delete-build path (claimed
--   workspaces belong to users and are never touched), and the deficit
--   refills with members created after the stamp.
--
-- A per-preset timestamp cannot live in the `settings` KV: pools resolve
-- their preset row per sweep and compare `prebuild_instances.created_at`
-- against the stamp in one join, which a key/value blob cannot index or
-- compare at row level.
--
-- No backfill, no index: the column is read per pool during the sweep (one
-- row per pool through the existing `template_presets` join) and written
-- only through the invalidation endpoint.

ALTER TABLE template_presets
  ADD COLUMN invalidated_at timestamptz;

COMMENT ON COLUMN template_presets.invalidated_at IS
  'When set, prebuild members created before this instant are drained on the '
  'next reconciliation sweep and the pool refills fresh. Written only by the '
  'prebuilds invalidation endpoint; NULL means never invalidated.';
