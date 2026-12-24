-- Migration 0019: durable, sensitive-aware workspace build inputs.
--
-- Rich parameter values and classic variable values are effective build state,
-- not request-only data.  Sensitive values use the same self-describing
-- ldv1.<key_version>.<base64> envelope encoding as workspace secrets.  The
-- key_version mirror is zero for ordinary values and must match the envelope
-- for sensitive values; the build store refuses to open a mismatched row.

ALTER TABLE workspace_build_parameters
    ADD COLUMN IF NOT EXISTS sensitive boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS key_version integer NOT NULL DEFAULT 0;

COMMENT ON TABLE workspace_build_parameters IS
    'Durable effective rich parameter values per build. Mutable values carry forward; ephemeral values are current-build context only and are never inserted.';

COMMENT ON COLUMN workspace_build_parameters.sensitive IS
    'Whether value is sensitive according to the immutable template-version schema; sensitive values are envelope-encrypted and redacted outside the provisioning path.';
COMMENT ON COLUMN workspace_build_parameters.key_version IS
    'Envelope keyring version mirror for sensitive value ciphertext; zero denotes an ordinary value. Sensitive rows with zero or a mismatched mirror are unreadable by construction.';

-- Rows written before 0019 have no trustworthy sensitivity bit.  Preserve a
-- schema-declared sensitive classification, but deliberately leave its key
-- version at zero: the migration has no deployment root key and must not
-- pretend that plaintext is ciphertext.  The resolver refuses to open such a
-- row until an explicit override replaces it with a newly sealed value.
UPDATE workspace_build_parameters p
   SET sensitive = true
  FROM workspace_builds b, template_version_parameters tvp
 WHERE p.workspace_build_id = b.id
   AND tvp.template_version_id = b.template_version_id
   AND tvp.name = p.name
   AND (
       (tvp.schema -> 'x-libredev' ->> 'sensitive')::boolean = true
       OR (tvp.schema ->> 'sensitive')::boolean = true
   );

-- Ephemeral inputs are current-build provisioning context only.  Remove any
-- rows written by pre-0019 code so they cannot become inherited state or be
-- exposed by the redacted build-parameter read projection.  New writes must
-- omit them before insertion; the resolver marks them for that purpose.
DELETE FROM workspace_build_parameters p
 USING workspace_builds b, template_version_parameters tvp
 WHERE p.workspace_build_id = b.id
   AND tvp.template_version_id = b.template_version_id
   AND tvp.name = p.name
   AND (
       COALESCE((tvp.schema -> 'x-libredev' ->> 'ephemeral')::boolean, false)
       OR COALESCE((tvp.schema ->> 'ephemeral')::boolean, false)
   );

CREATE TABLE IF NOT EXISTS workspace_build_variables (
    workspace_build_id uuid NOT NULL,
    name               text NOT NULL,
    value              text NOT NULL,
    sensitive          boolean NOT NULL DEFAULT false,
    key_version        integer NOT NULL DEFAULT 0,
    PRIMARY KEY (workspace_build_id, name)
);

COMMENT ON TABLE workspace_build_variables IS
    'Durable effective classic template variables captured for each workspace build so same-version restarts retain their inputs without returning secrets through the API. Ephemeral variables are omitted.';
COMMENT ON COLUMN workspace_build_variables.value IS
    'Ordinary values are text; sensitive values are ldv1 envelope ciphertext bound to the build and variable name.';
COMMENT ON COLUMN workspace_build_variables.key_version IS
    'Envelope keyring version mirror for sensitive value ciphertext; zero denotes an ordinary value.';

-- Down (explicit operator rollback, not run by the migration runner):
-- Ephemeral rows removed above are intentionally not restored on rollback.
-- DROP TABLE IF EXISTS workspace_build_variables;
-- ALTER TABLE workspace_build_parameters DROP COLUMN IF EXISTS key_version;
-- ALTER TABLE workspace_build_parameters DROP COLUMN IF EXISTS sensitive;
