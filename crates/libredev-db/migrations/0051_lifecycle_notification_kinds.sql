-- Lifecycle-notification kinds activated by the schedule/automation lane:
-- the autostop reminder, template-deprecation fan-out, scheduler-driven
-- automatic version upgrades, and sweeper-driven dormancy. Stable ids keep
-- preference rows alive across future template edits (same posture as 0037).
INSERT INTO notification_templates
    (id, name, title_template, body_template, group_name, methods,
     enabled_by_default)
VALUES
    ('77777777-7777-4777-8777-777777777777', 'autostop-reminder',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true),
    ('88888888-8888-4888-8888-888888888888', 'template-deprecated',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true),
    ('99999999-9999-4999-8999-999999999999', 'workspace-auto-upgraded',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true),
    ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'workspace-dormant-automatic',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true)
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;
