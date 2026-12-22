-- 0005_golden_path_templates.sql
-- R2.1 golden-path schema step for the template/file control plane (lane S1).
-- Numbering follows the inventory 36 decision D16 reissue recorded in STATUS
-- ("0005 stays reserved for R2.1 golden path"): this file carries the golden
-- path's template-domain schema delta. Forward-only, no foreign keys, no
-- triggers, explicit updated_at maintenance (baseline conventions, inventory
-- 36 D8).
--
-- Delta vs the baseline (spec 04 "libredev design / Schema"):
--   template_versions keeps the uploaded source tar and the daemon module
--   cache as content-addressed `files` rows attached to the version through
--   source_file_id and module_cache_file_id. The baseline template_versions
--   row pointed only at the import job: the archive bytes were copied into
--   provisioner_jobs.template_source_archive (0003) for claim, and the
--   uploaded `files` row itself had no link from the version. Adding the two
--   version columns makes the durable link explicit so re-imports, downloads,
--   and GC decisions read it from the version instead of the transient job.
--   Both columns stay nullable: rows written before the control-plane files
--   API exists cannot be backfilled, and the templates handlers enforce
--   presence for every version they create.

ALTER TABLE template_versions
  ADD COLUMN source_file_id uuid,
  ADD COLUMN module_cache_file_id uuid;

COMMENT ON COLUMN template_versions.source_file_id IS
  'files.id of the uploaded source tar for this version (spec 04 template_version.source_file_id). The same bytes are copied into provisioner_jobs.template_source_archive for daemon claim; this column is the durable content-addressed link and the source for re-imports.';
COMMENT ON COLUMN template_versions.module_cache_file_id IS
  'files.id (kind = module archive) of the cached .terraform/modules tar published by the daemon when the import completes (spec 04 module_cache_file_id). NULL until an import produces one.';
COMMENT ON COLUMN template_versions.import_job_id IS
  'provisioner_jobs.id that produced this version (job_type template_version_import).';
