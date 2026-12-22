-- 0006_blobs_to_files.sql
-- Inventory 36 D2 disposition (libredev-specs/schema-inventory-36.md): spec 22 naming keeps
-- files for the content-addressed store, so the blobs table is renamed to files. The dead
-- 0002 files duplicate (hash/storage/media_type/content/size) has no consumer and is not
-- the spec shape; it is dropped first because it occupies the target name. The documented
-- (hash, kind) primary key from the spec-01 0003-delta section is carried over unchanged.
-- Forward-only, no foreign keys, no triggers, matching the standing conventions.

-- The duplicate store table from 0002; the drop removes its files_pkey constraint and
-- files_hash_idx index with the table.
DROP TABLE files;

ALTER TABLE blobs RENAME TO files;

-- Postgres keeps dependent object names across a table rename: the (hash, kind) primary
-- key index from 0003 still carries the old table name. blobs owns no other index,
-- constraint, or sequence.
ALTER INDEX blobs_pkey RENAME TO files_pkey;

-- Comments travel with the renamed table; restate the two that name the store's role so
-- the schema documents the canonical name and the cross-reference in provisioner_jobs
-- points at a table that exists.
COMMENT ON TABLE files IS
  'Content-addressed byte store (template files, plan and state payloads); duplicate uploads dedupe on (hash, kind). Canonical name files per spec 22 (inventory 36, D2); renamed from blobs.';
COMMENT ON COLUMN provisioner_jobs.state_file_id IS
  'files.id for plan and state payloads.';
