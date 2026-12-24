-- Manual workspace dormancy has its own owner-notification identity.
-- Keep the id stable so preference rows survive future template edits.
INSERT INTO notification_templates
    (id, name, title_template, body_template, group_name, methods,
     enabled_by_default)
VALUES
    ('66666666-6666-4666-8666-666666666666', 'workspace-dormant',
     '{{ labels.title }}', '{{ labels.body }}', 'Workspace Events', ARRAY['inbox']::text[], true)
ON CONFLICT (name) WHERE deleted_at IS NULL DO NOTHING;
