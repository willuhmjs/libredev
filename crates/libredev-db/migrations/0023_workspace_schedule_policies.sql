-- Workspace scheduling policies: template required-stop/autostart windows and
-- per-user quiet-hours/default-workspace-schedule settings.
--
-- Bitmaps use Monday as bit 0 through Sunday as bit 6. A zero autostop
-- requirement bitmap disables required stops; a zero autostart block bitmap
-- allows every day.

ALTER TABLE templates
  ADD COLUMN autostop_requirement_days_of_week smallint NOT NULL DEFAULT 0,
  ADD COLUMN autostop_requirement_weeks bigint NOT NULL DEFAULT 0,
  ADD COLUMN autostart_block_days_of_week smallint NOT NULL DEFAULT 0;

COMMENT ON COLUMN templates.autostop_requirement_days_of_week IS
  'Bitmap of weekdays on which a workspace must stop during its owner quiet-hours window; zero disables required stops.';
COMMENT ON COLUMN templates.autostop_requirement_weeks IS
  'Required-stop cadence in weeks, counted from the first Monday of 2023; zero or one means weekly.';
COMMENT ON COLUMN templates.autostart_block_days_of_week IS
  'Bitmap of weekdays on which automatic starts are blocked; zero allows every day.';

ALTER TABLE users
  ADD COLUMN quiet_hours_schedule text NOT NULL DEFAULT '';

COMMENT ON COLUMN users.quiet_hours_schedule IS
  'Daily cron schedule (with optional CRON_TZ prefix) marking the start of the user quiet-hours window; empty inherits the deployment default.';

-- User defaults are JSON documents rather than a fixed column set so the
-- schedule can evolve without changing workspace rows. The key is deliberately
-- stable for clients and migrations.
CREATE TABLE user_configs (
  user_id    uuid NOT NULL,
  key        text NOT NULL,
  value      text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);

COMMENT ON TABLE user_configs IS
  'Per-user control-plane settings. default_workspace_schedule stores the autostart/TTL defaults applied to newly created workspaces.';
