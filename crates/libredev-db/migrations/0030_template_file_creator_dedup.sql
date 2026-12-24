-- 0030_template_file_creator_dedup.sql
--
-- Template uploads are private to their creator.  The old (hash, kind) primary
-- key made identical bytes globally shared, so it could not represent two
-- creators uploading the same content.  Keep the existing surrogate id column,
-- make it the primary key, and enforce uniqueness per creator instead.
--
-- The cleanup below is deliberately conservative.  Normal rows from the
-- shipped schema need no changes.  Legacy rows with missing identity fields
-- are backfilled, identical logical duplicates are merged with their file
-- links remapped, and ambiguous duplicate content is rejected instead of being
-- silently discarded.  The migration runner wraps this file in one transaction.

LOCK TABLE files IN ACCESS EXCLUSIVE MODE;
LOCK TABLE template_versions IN ACCESS EXCLUSIVE MODE;
LOCK TABLE provisioner_jobs IN ACCESS EXCLUSIVE MODE;

-- Drop the global key before repairing nullable legacy fields.  If any later
-- check fails, the runner rolls back this statement and the entire cleanup.
ALTER TABLE files DROP CONSTRAINT IF EXISTS files_pkey;

-- These columns are NOT NULL in the shipped schema.  The updates make the
-- migration safe for older/hand-built schemas too.  Nil is reserved for the
-- actual provisioner-system writer; an unknown legacy creator must not inherit
-- that identity.  Fresh non-user owner ids fail closed for both user and
-- provisioner reads instead of assigning unknown uploads to the system.
UPDATE files SET id = uuidv7() WHERE id IS NULL;
UPDATE files SET created_by = uuidv7() WHERE created_by IS NULL;
UPDATE files SET kind = 0 WHERE kind IS NULL;

-- A duplicate id used to make id lookups ambiguous.  Repair only groups whose
-- bytes agree; if two different payloads share an id, there is no safe way to
-- choose which file links should retain that id, so abort the transaction.
DO $$
BEGIN
    IF EXISTS (
        SELECT id
        FROM files
        GROUP BY id
        HAVING count(DISTINCT hash) > 1 OR count(DISTINCT data) > 1
    ) THEN
        RAISE EXCEPTION 'files contains duplicate ids with conflicting content; resolve them before applying 0030';
    END IF;
END
$$;

-- Keep one id per duplicate-id group and give the other rows fresh ids.  Existing
-- links continue to name the retained row; the new ids are for the previously
-- ambiguous duplicate rows.  The content check above makes this deterministic
-- without inventing a mapping for conflicting payloads.
WITH ranked AS (
    SELECT ctid,
           row_number() OVER (
               PARTITION BY id
               ORDER BY created_at, hash, kind, ctid
           ) AS rn
    FROM files
)
UPDATE files AS f
   SET id = uuidv7()
  FROM ranked AS r
 WHERE f.ctid = r.ctid
   AND r.rn > 1;

-- A legacy schema without the old primary key could contain the same logical
-- file more than once.  Merge only byte-identical rows.  Different payloads
-- with the same (hash, kind, creator) are corruption, not something to dedup.
DO $$
BEGIN
    IF EXISTS (
        SELECT hash, kind, created_by
        FROM files
        GROUP BY hash, kind, created_by
        HAVING count(DISTINCT data) > 1
    ) THEN
        RAISE EXCEPTION 'files contains conflicting payloads for a creator/hash/kind key; resolve them before applying 0030';
    END IF;
END
$$;

CREATE TEMP TABLE files_creator_dedup_map (
    old_id uuid PRIMARY KEY,
    keep_id uuid NOT NULL
);

WITH ranked AS (
    SELECT id,
           row_number() OVER (
               PARTITION BY hash, kind, created_by
               ORDER BY created_at, id, ctid
           ) AS rn,
           first_value(id) OVER (
               PARTITION BY hash, kind, created_by
               ORDER BY created_at, id, ctid
           ) AS keep_id
    FROM files
)
INSERT INTO files_creator_dedup_map (old_id, keep_id)
SELECT id, keep_id
  FROM ranked
 WHERE rn > 1;

-- Preserve all known logical file links when merging duplicate rows.
UPDATE template_versions AS tv
   SET source_file_id = m.keep_id
  FROM files_creator_dedup_map AS m
 WHERE tv.source_file_id = m.old_id;

UPDATE template_versions AS tv
   SET module_cache_file_id = m.keep_id
  FROM files_creator_dedup_map AS m
 WHERE tv.module_cache_file_id = m.old_id;

UPDATE provisioner_jobs AS pj
   SET state_file_id = m.keep_id
  FROM files_creator_dedup_map AS m
 WHERE pj.state_file_id = m.old_id;

DELETE FROM files AS f
 USING files_creator_dedup_map AS m
 WHERE f.id = m.old_id;

DROP TABLE files_creator_dedup_map;

-- Replace the deployment-wide natural key with the surrogate identity and the
-- creator-scoped uniqueness required by both template and provisioner writers.
ALTER TABLE files ADD CONSTRAINT files_pkey PRIMARY KEY (id);
ALTER TABLE files
    ADD CONSTRAINT files_hash_kind_created_by_key UNIQUE (hash, kind, created_by);

ALTER TABLE files ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE files ALTER COLUMN id SET NOT NULL;
ALTER TABLE files ALTER COLUMN created_by SET NOT NULL;
ALTER TABLE files ALTER COLUMN kind SET NOT NULL;

COMMENT ON TABLE files IS
  'Content-addressed byte store. File ids are primary keys; duplicate content is deduplicated per (hash, kind, created_by), so creators never share an upload row.';
COMMENT ON COLUMN files.id IS
  'Stable surrogate file identifier and primary key since migration 0030.';
COMMENT ON COLUMN files.hash IS
  'Lowercase sha256 hex of data; content identity within a creator/kind namespace.';
COMMENT ON COLUMN files.created_by IS
  'Uploader whose private file namespace owns this row; nil denotes provisioner-system files.';
