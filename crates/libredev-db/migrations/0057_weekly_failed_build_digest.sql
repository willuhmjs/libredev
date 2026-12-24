-- 0057_weekly_failed_build_digest.sql - weekly failed-build digest: durable
-- last-generated state + the administrator digest notification template.
--
-- Prefix note: this migration was first landed as
-- `0056_weekly_failed_build_digest.sql` and renumbered to 0057 by the
-- first-claimer rule after `0056_agent_resource_samples.sql` (resource
-- statistics, explicit claim at 21:21:55 + steward handoff) won prefix 0056
-- by an earlier claim; this digest lane landed at 21:22:15. The renumber
-- changed only this file's name and header — no object, seed, or constraint
-- was altered. See reports/weekly-failed-build-digest.md and
-- reports/migration-coordination.md. Prefix handoff at final audit: the
-- dotfiles lane claimed 0058 (`0058_user_dotfiles.sql`) off this renumber's
-- "next free 0058" note; next free prefix after this lane is 0059.
--
-- The weekly failed-workspace-build digest (reports/weekly-failed-build-digest.md)
-- is a separate HA-elected digest worker, deliberately NOT another immediate
-- lifecycle event. Two durable pieces land here:
--
-- 1. `weekly_failed_build_digest_state` is the per-template last-generated
--    ledger. Exactly one row per template that has ever been tracked by the
--    worker; the cadence anchor `last_generated_at` is advanced in the SAME
--    transaction that writes the digest inbox rows (the autostop-reminder
--    ledger posture from 0037/service.rs), so a crashed or partitioned leader
--    can never emit a duplicate digest for a window it already committed:
--    the next run's window starts at the committed anchor and finds no
--    stale failures. `window_start`/`last_generated_at` are NULL until the
--    first digest for that template commits (a row claiming the template
--    before generation is the race ticket, never a delivered digest).
--    `generated_by`/`fencing_token` record which leader term wrote the row
--    (observability per 0039; the state-row row lock is the race gate, the
--    session-lock election only avoids contention).
-- 2. The `weekly-failed-build-digest` notification template rides the generic
--    catalog (0035/0051 posture): a stable id keeps preference rows alive
--    across future template edits, `enabled_by_default = true`, inbox-only,
--    in the `Workspace Events` group so the existing preference and
--    system-catalog surfaces carry the new kind without a new management
--    route.
--
-- Repository conventions: no foreign keys, triggers, or functions; the
-- runner wraps each file in one transaction. This file is forward-only in
-- the migration runner. The manual Down mirror used by the migration tests
-- is:
--
--   DELETE FROM notification_templates WHERE name = 'weekly-failed-build-digest';
--   DROP INDEX IF EXISTS weekly_failed_build_digest_state_due;
--   DROP TABLE IF EXISTS weekly_failed_build_digest_state;
--   DELETE FROM schema_migrations WHERE version = '0057_weekly_failed_build_digest';

CREATE TABLE IF NOT EXISTS weekly_failed_build_digest_state (
    template_id       uuid PRIMARY KEY,
    window_start      timestamptz,
    last_generated_at timestamptz,
    failed_builds     integer NOT NULL DEFAULT 0,
    generated_by      uuid,
    fencing_token     bigint NOT NULL DEFAULT 0,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT weekly_failed_build_digest_window CHECK (
        (window_start IS NULL) = (last_generated_at IS NULL)
        AND (last_generated_at IS NULL OR last_generated_at > window_start)
    ),
    CONSTRAINT weekly_failed_build_digest_failed CHECK (failed_builds >= 0),
    CONSTRAINT weekly_failed_build_digest_fence CHECK (fencing_token >= 0)
);

-- The cadence scan reads exactly the due set (never generated, or older than
-- the weekly anchor); the table is one row per template, so this stays a
-- tiny partial scan on every worker tick.
CREATE INDEX IF NOT EXISTS weekly_failed_build_digest_state_due
    ON weekly_failed_build_digest_state (last_generated_at)
    WHERE last_generated_at IS NULL;

COMMENT ON TABLE weekly_failed_build_digest_state IS
  'per-template durable last-generated ledger for the weekly failed-build digest; the cadence anchor advances in the same transaction as the digest inbox writes, so replays cannot duplicate a delivered window (0057)';
COMMENT ON COLUMN weekly_failed_build_digest_state.window_start IS
  'start of the last generated digest window; NULL with last_generated_at until the first digest for this template commits (0057)';
COMMENT ON COLUMN weekly_failed_build_digest_state.last_generated_at IS
  'end of the last generated digest window and the weekly cadence anchor; NULL means never generated and makes the template due on the next leader tick (0057)';
COMMENT ON COLUMN weekly_failed_build_digest_state.generated_by IS
  'replica node id of the leader term that wrote the last digest; observability only, the row lock is the race gate (0057, cf. 0039 coordination_leaders)';
COMMENT ON COLUMN weekly_failed_build_digest_state.fencing_token IS
  'leader fencing token of the term that advanced the anchor; monotonic across the deployment, never consulted for correctness (0057)';

INSERT INTO notification_templates
    (id, name, title_template, body_template, group_name, methods,
     enabled_by_default)
VALUES
    ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'weekly-failed-build-digest',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true)
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;
