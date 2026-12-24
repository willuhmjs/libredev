-- 0053_idpsync_settings.sql - versioned runtime IdP-sync documents
--
-- Runtime IdP-sync administration stores one JSON document per
-- (organization_id, kind). The nil UUID is the deployment/site sentinel; a
-- real organization UUID identifies an organization-scoped row. The document
-- carries its own schema version (currently {"v":1}), while `revision` is the
-- optimistic-concurrency token used by the store's compare-and-swap writes.
-- No rows are backfilled: absence means the existing static configuration is
-- still the compatibility fallback.
--
-- Repository conventions: no foreign keys, triggers, or functions. The
-- primary key is the only index; all reads and writes key on it directly.
-- This file is forward-only in the migration runner. The manual Down mirror
-- used by the migration tests is:
--
--   DROP TABLE IF EXISTS idpsync_settings;
--   DELETE FROM schema_migrations WHERE version = '0053_idpsync_settings';

CREATE TABLE idpsync_settings (
    organization_id uuid NOT NULL,
    kind            text NOT NULL,
    document        jsonb NOT NULL,
    revision        bigint NOT NULL DEFAULT 1,
    updated_by      uuid NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, kind),
    CONSTRAINT idpsync_settings_kind CHECK (
        kind IN ('organization_sync', 'group_sync', 'role_sync')
    ),
    CONSTRAINT idpsync_settings_revision_positive CHECK (revision >= 1),
    CONSTRAINT idpsync_settings_document_object CHECK (
        jsonb_typeof(document) = 'object'
    )
);

COMMENT ON TABLE idpsync_settings IS
    'versioned runtime IdP-sync documents; nil organization_id is deployment scope';
COMMENT ON COLUMN idpsync_settings.organization_id IS
    'nil UUID for deployment/site rows, otherwise the organization UUID';
COMMENT ON COLUMN idpsync_settings.kind IS
    'organization_sync, group_sync, or role_sync';
COMMENT ON COLUMN idpsync_settings.document IS
    'typed JSON object with an explicit schema version, currently v = 1';
COMMENT ON COLUMN idpsync_settings.revision IS
    'optimistic-concurrency revision; starts at 1 and increases on each write';
