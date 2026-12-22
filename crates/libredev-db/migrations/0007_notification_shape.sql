-- 0007_notification_shape.sql
-- Notification schema conform, per the register disposition in
-- libredev-specs/schema-inventory-36.md decision D9 and section 6
-- ("notification column renames (template_id, attempts, not_before) + template
-- model", deferred to the notify lane). Canonical shape: spec 01
-- "Domain: notifications"; wire vocabulary: spec 16; delivery/queue semantics:
-- spec 14. Forward-only, no foreign keys, no triggers (baseline conventions,
-- inventory 36 D8).
--
-- Dispositions:
--   notification_messages: rename template_id to notification_template_id and
--     attempts to attempt_count (spec 01 smallint); fold the 0002 not_before
--     delivery gate into the canonical next_retry_at column that 0004 added.
--     Due-time semantics are preserved: a row is due when next_retry_at IS
--     NULL or has elapsed; a row carrying both gates keeps the later one.
--     Rebuild the due index on (status, next_retry_at) per spec 14.
--   notification_templates: single row per template keyed by a unique name,
--     methods text[] (canonical vocabulary smtp|webhook|inbox|slack per
--     spec 16), body_template, and enabled_by_default (spec 01). Existing
--     per-method rows collapse into one row per name keeping the lowest id;
--     a template whose only legacy method was the 'any' deployment-default
--     wildcard takes the spec default {inbox}. description_template, the
--     timestamps, and deleted_at remain shipped superset columns.
--   inbox_notifications: keep the 0004 shape (actions/targets included) and
--     close the remaining spec gap: rename body to the spec column name
--     content (the alias 0004 recorded for this lane) and add the spec
--     template_name identifier. message_id and archived_at stay EXTRA links.

-- ---------------------------------------------------------------------------
-- 1. notification_templates -> name + methods[] + body_template (spec 01)
-- ---------------------------------------------------------------------------

ALTER TABLE notification_templates ADD COLUMN methods text[];

UPDATE notification_templates t
   SET methods = m.merged
  FROM (
        SELECT template_key,
               COALESCE(
                   array_agg(DISTINCT method ORDER BY method)
                       FILTER (WHERE method <> 'any'),
                   ARRAY['inbox']::text[]
               ) AS merged
          FROM notification_templates
         GROUP BY template_key
       ) m
 WHERE t.template_key = m.template_key;

-- Collapse the per-method rows to one row per name, keeping the lowest id.
DELETE FROM notification_templates t
 USING (
        SELECT id,
               row_number() OVER (PARTITION BY template_key ORDER BY id) AS rn
          FROM notification_templates
       ) r
 WHERE r.id = t.id AND r.rn > 1;

ALTER TABLE notification_templates
  ALTER COLUMN methods SET NOT NULL,
  ADD CONSTRAINT notification_templates_methods_canonical
    CHECK (
      methods <@ ARRAY['smtp', 'webhook', 'inbox', 'slack']::text[]
      AND cardinality(methods) = cardinality(array_remove(methods, NULL))
    );

ALTER TABLE notification_templates RENAME COLUMN template_key TO name;
ALTER TABLE notification_templates RENAME COLUMN body TO body_template;

DROP INDEX notification_templates_key_method_idx;
CREATE UNIQUE INDEX notification_templates_name_key
    ON notification_templates (name) WHERE deleted_at IS NULL;

ALTER TABLE notification_templates DROP COLUMN method;

ALTER TABLE notification_templates
  ADD COLUMN enabled_by_default boolean NOT NULL DEFAULT true;

COMMENT ON TABLE notification_templates IS
  'Notification content templates, one row per unique name, delivered over the methods[] set (spec 01); custom rows keep owner scope at the app layer.';
COMMENT ON COLUMN notification_templates.methods IS
  'Canonical delivery methods (smtp, webhook, inbox, slack; spec 16). Enqueue inserts one notification_messages row per method (spec 14).';

-- ---------------------------------------------------------------------------
-- 2. notification_messages renames (inventory 36 D9 deferred renames)
-- ---------------------------------------------------------------------------

ALTER TABLE notification_messages RENAME COLUMN template_id TO notification_template_id;
ALTER TABLE notification_messages RENAME COLUMN attempts TO attempt_count;
ALTER TABLE notification_messages ALTER COLUMN attempt_count TYPE smallint;

-- not_before (0002 delivery gate) folds into the canonical next_retry_at
-- (0004, spec 01 style per spec 26 DB3). GREATEST keeps the later gate and
-- ignores the NULL side, so pending rows stay due exactly when they were.
UPDATE notification_messages
   SET next_retry_at = GREATEST(next_retry_at, not_before);

DROP INDEX notification_messages_due_idx;
ALTER TABLE notification_messages DROP COLUMN not_before;

CREATE INDEX notification_messages_due_idx
    ON notification_messages (status, next_retry_at)
    WHERE status IN ('pending', 'temporary_failure') AND deleted_at IS NULL;

COMMENT ON COLUMN notification_messages.next_retry_at IS
  'Delivery gate: due when NULL or elapsed (spec 14 queue query). Carries the folded not_before gate and the retry backoff (retry_interval * 2^min(attempt_count, 4)).';

-- Superseded by status_reason plus the canonical status codes (inventory 36
-- D9); kept as shipped history columns, not written by the notify store.
COMMENT ON COLUMN notification_messages.error IS
  'Superseded by status_reason (spec 01); retained for pre-conform rows.';
COMMENT ON COLUMN notification_messages.sent_at IS
  'Superseded by status sent plus updated_at (spec 01); retained for pre-conform rows.';
COMMENT ON COLUMN notification_messages.delivered_at IS
  'Superseded by the canonical status codes (spec 01); retained for pre-conform rows.';

-- ---------------------------------------------------------------------------
-- 3. inbox_notifications spec gap (inventory 36 D9 alias + missing column)
-- ---------------------------------------------------------------------------

ALTER TABLE inbox_notifications RENAME COLUMN body TO content;

ALTER TABLE inbox_notifications
  ADD COLUMN template_name text NOT NULL DEFAULT '';

UPDATE inbox_notifications i
   SET template_name = t.name
  FROM notification_messages m
  JOIN notification_templates t ON t.id = m.notification_template_id
 WHERE m.id = i.message_id;

COMMENT ON COLUMN inbox_notifications.template_name IS
  'Spec 01 template identifier for inbox filtering; the notification_templates.name public identifier (spec 14).';
