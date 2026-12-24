-- 0038: Build timing stages are provisioner-defined text.
--
-- The baseline restricted stages to init/plan/graph/apply, but the Terraform
-- bridge also reports `show` (and external provisioners may add stages). The
-- build projector replaces a job's timing set transactionally, so no new
-- uniqueness constraint is needed for replay idempotency.

ALTER TABLE provisioner_job_timings
  DROP CONSTRAINT IF EXISTS provisioner_job_timings_stage_check;

COMMENT ON COLUMN provisioner_job_timings.stage IS
  'Provisioner stage name (init, plan, show, apply, graph, or an external provisioner stage).';
