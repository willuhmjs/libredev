-- 0035: user template preferences and the deployment notifier pause.
--
-- The lifecycle notifications are rendered by the server, but they still have
-- notification template identities so users can opt out of each event kind.
-- Keep their ids stable: preference rows refer to these ids and inbox rows
-- retain the public name for filtering.

INSERT INTO notification_templates
    (id, name, title_template, body_template, group_name, methods,
     enabled_by_default)
VALUES
    ('11111111-1111-4111-8111-111111111111', 'workspace-created',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true),
    ('22222222-2222-4222-8222-222222222222', 'workspace-build-failed',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true),
    ('33333333-3333-4333-8333-333333333333', 'workspace-deleted',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true),
    ('44444444-4444-4444-8444-444444444444', 'test-notification',
     'Test notification', 'This is a test notification for {{ user.username }}.',
     'Notifications', ARRAY['inbox', 'smtp', 'webhook']::text[], true),
    ('55555555-5555-4555-8555-555555555555', 'custom-notification',
     '{{ labels.custom_title }}', '{{ labels.custom_message }}',
     'Notifications', ARRAY['inbox', 'smtp', 'webhook']::text[], true)
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;

-- The settings table predates notifications. The notifier store writes the
-- boolean under `notifier_paused` and also maintains the Coder-compatible
-- JSON value under `notifications_settings`; absence means not paused.
COMMENT ON TABLE settings IS
  'Site and deployment settings key-value store, including notification delivery preferences and the notifier_paused flag.';
