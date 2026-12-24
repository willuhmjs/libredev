-- Normalize the reserved provisioner scope/owner tags and backfill existing
-- rows. Application enqueue and handshake paths enforce the same invariants.
-- Missing scope retains the legacy organization meaning. A present invalid
-- scope is never broadened into a claimable organization job.

ALTER TABLE provisioner_jobs
  ALTER COLUMN tags SET DEFAULT '{"scope":"organization","owner":""}'::jsonb;
ALTER TABLE provisioners
  ALTER COLUMN tags SET DEFAULT '{"scope":"organization","owner":""}'::jsonb;

-- Organization jobs always have an empty owner. This also repairs a stale or
-- spoofed owner on rows explicitly marked as organization-scoped.
UPDATE provisioner_jobs
SET tags = jsonb_set(
  jsonb_set(tags, '{scope}', '"organization"'::jsonb, true),
  '{owner}', to_jsonb(''::text), true
)
WHERE jsonb_typeof(tags) = 'object'
  AND (
    NOT (tags ? 'scope')
    OR (
      jsonb_typeof(tags->'scope') = 'string'
      AND tags->>'scope' = 'organization'
    )
  );

-- Workspace builds belong to the workspace owner, not necessarily to the
-- user who pressed stop/delete. Imports and dry runs use their actor as the
-- initiator and therefore use initiator_id as the trusted user identity.
WITH owners AS (
  SELECT j.id, COALESCE(w.owner_id, j.initiator_id) AS owner_id
  FROM provisioner_jobs j
  LEFT JOIN workspace_builds wb ON wb.job_id = j.id
  LEFT JOIN workspaces w ON w.id = wb.workspace_id
  WHERE jsonb_typeof(j.tags) = 'object'
    AND j.tags ? 'scope'
    AND jsonb_typeof(j.tags->'scope') = 'string'
    AND j.tags->>'scope' = 'user'
)
UPDATE provisioner_jobs j
SET tags = jsonb_set(
  jsonb_set(j.tags, '{scope}', '"user"'::jsonb, true),
  '{owner}', to_jsonb(o.owner_id::text), true
)
FROM owners o
WHERE j.id = o.id
  AND o.owner_id <> '00000000-0000-0000-0000-000000000000'::uuid;

-- Any remaining user-scoped row has no trustworthy non-nil owner, and any
-- other malformed row has an invalid scope or non-object tag document. Make
-- incomplete rows terminal before normalizing their tags so they can never
-- become claimable through the repair. Completed rows retain their terminal
-- status and are only normalized for consistent reads. The owners CTE is
-- repeated here so successfully repaired user rows are not quarantined again.
WITH owners AS (
  SELECT j.id, COALESCE(w.owner_id, j.initiator_id) AS owner_id
  FROM provisioner_jobs j
  LEFT JOIN workspace_builds wb ON wb.job_id = j.id
  LEFT JOIN workspaces w ON w.id = wb.workspace_id
)
UPDATE provisioner_jobs j
SET tags = jsonb_set(
      jsonb_set(j.tags, '{scope}', '"organization"'::jsonb, true),
      '{owner}', to_jsonb(''::text), true
    ),
    completed_at = COALESCE(j.completed_at, now()),
    error = CASE
      WHEN j.completed_at IS NULL THEN 'invalid or unowned provisioner job scope'::text
      ELSE j.error
    END,
    error_code = CASE WHEN j.completed_at IS NULL THEN ''::text ELSE j.error_code END,
    updated_at = now()
WHERE jsonb_typeof(j.tags) <> 'object'
  OR (
    j.tags ? 'scope'
    AND (
      jsonb_typeof(j.tags->'scope') <> 'string'
      OR j.tags->>'scope' NOT IN ('organization', 'user')
    )
  )
  OR (
    j.tags ? 'scope'
    AND jsonb_typeof(j.tags->'scope') = 'string'
    AND j.tags->>'scope' = 'user'
    AND NOT EXISTS (
      SELECT 1 FROM owners o
      WHERE o.id = j.id
        AND o.owner_id <> '00000000-0000-0000-0000-000000000000'::uuid
    )
  );

-- Session keys are the only daemon identity that can authoritatively supply
-- a user UUID. Valid session handshakes are forced to user scope, just as in
-- the handshake implementation. The UUID cast is guarded by the regex CASE.
WITH session_owners AS (
  SELECT p.id,
    CASE
      WHEN p.key_id LIKE 'session:%'
        AND substring(p.key_id from 9) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      THEN NULLIF(substring(p.key_id from 9)::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
    END AS user_id
  FROM provisioners p
)
UPDATE provisioners p
SET tags = jsonb_set(
  jsonb_set(p.tags, '{scope}', '"user"'::jsonb, true),
  '{owner}', to_jsonb(so.user_id::text), true
)
FROM session_owners so
WHERE p.id = so.id
  AND so.user_id IS NOT NULL
  AND jsonb_typeof(p.tags) = 'object'
  AND (
    NOT (p.tags ? 'scope')
    OR (
      jsonb_typeof(p.tags->'scope') = 'string'
      AND p.tags->>'scope' IN ('organization', 'user')
    )
  );

-- Non-session organization daemons get owner="". PSK/scoped-key user daemons
-- have no authenticated user identity and are quarantined offline rather than
-- trusting a caller-supplied owner. Malformed session rows are quarantined too.
UPDATE provisioners
SET tags = jsonb_set(
  jsonb_set(tags, '{scope}', '"organization"'::jsonb, true),
  '{owner}', to_jsonb(''::text), true
)
WHERE jsonb_typeof(tags) = 'object'
  AND key_id NOT LIKE 'session:%'
  AND (
    NOT (tags ? 'scope')
    OR (
      jsonb_typeof(tags->'scope') = 'string'
      AND tags->>'scope' = 'organization'
    )
  );

WITH session_owners AS (
  SELECT p.id,
    CASE
      WHEN p.key_id LIKE 'session:%'
        AND substring(p.key_id from 9) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      THEN NULLIF(substring(p.key_id from 9)::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
    END AS user_id
  FROM provisioners p
)
UPDATE provisioners p
SET tags = jsonb_set(
      jsonb_set(p.tags, '{scope}', '"organization"'::jsonb, true),
      '{owner}', to_jsonb(''::text), true
    ),
    status = 'offline',
    updated_at = now()
WHERE jsonb_typeof(p.tags) <> 'object'
  OR (
    p.key_id LIKE 'session:%'
    AND (
      NOT EXISTS (
        SELECT 1 FROM session_owners so
        WHERE so.id = p.id AND so.user_id IS NOT NULL
      )
      OR p.tags->>'scope' IS DISTINCT FROM 'user'
      OR p.tags->>'owner' IS DISTINCT FROM (
        SELECT so.user_id::text FROM session_owners so WHERE so.id = p.id
      )
    )
  )
  OR (
    p.key_id NOT LIKE 'session:%'
    AND (
      p.tags->>'scope' IS DISTINCT FROM 'organization'
      OR p.tags->>'owner' IS DISTINCT FROM ''
    )
  );

COMMENT ON COLUMN provisioner_jobs.tags IS
  'Reserved scope/owner tags are normalized by enqueue and claim paths. Legacy missing reserved keys default to organization/empty owner; malformed rows are not claimable.';
COMMENT ON COLUMN provisioners.tags IS
  'Reserved scope/owner tags are normalized by daemon handshake and claim paths. Session owners come from the authenticated session key UUID.';
