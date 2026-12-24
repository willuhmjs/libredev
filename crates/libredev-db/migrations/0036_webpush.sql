-- 0036: Web Push delivery method and subscription storage notes.
--
-- push_subscriptions already exists from migration 0004 with the canonical
-- (user_id, endpoint) ownership/upsert key. Reuse it rather than creating a
-- second subscription registry. The new method is accepted by the durable
-- notification queue; template activation is performed by the Web Push boot
-- integration only when a usable VAPID identity is available.

ALTER TABLE notification_messages DROP CONSTRAINT notification_messages_method_check;
ALTER TABLE notification_messages
  ADD CONSTRAINT notification_messages_method_check
  CHECK (method IN ('smtp', 'webhook', 'inbox', 'slack', 'webpush'));

ALTER TABLE notification_templates DROP CONSTRAINT notification_templates_methods_canonical;
ALTER TABLE notification_templates
  ADD CONSTRAINT notification_templates_methods_canonical
  CHECK (
    methods <@ ARRAY['smtp', 'webhook', 'inbox', 'slack', 'webpush']::text[]
    AND cardinality(methods) = cardinality(array_remove(methods, NULL))
  );

CREATE INDEX push_subscriptions_user_created_idx
  ON push_subscriptions (user_id, created_at, id);

COMMENT ON TABLE push_subscriptions IS
  'Owner-scoped browser Web Push subscriptions. (user_id, endpoint) is the upsert and delete boundary; auth and p256dh are browser encryption secrets.';
COMMENT ON COLUMN push_subscriptions.auth IS
  'Base64-encoded 16-byte Web Push authentication secret; never returned by the API.';
COMMENT ON COLUMN push_subscriptions.p256dh IS
  'Base64-encoded uncompressed P-256 browser public key; never returned by the API.';
COMMENT ON COLUMN notification_messages.method IS
  'Durable delivery method: smtp, webhook, inbox, slack, or webpush. Web Push rows use the same lease, retry, pause, and preference gates as other channels.';
