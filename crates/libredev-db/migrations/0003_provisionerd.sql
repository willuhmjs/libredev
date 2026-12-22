-- Provisioner daemon persistence added after the baseline.
--
-- The v1 conventions remain in force: no foreign keys or triggers, explicit
-- updated_at maintenance, organization-scoped daemon and job rows, and
-- content-addressed files kept deployment-wide like the baseline blobs table.

ALTER TABLE provisioner_jobs
  ADD COLUMN initiator_kind text NOT NULL DEFAULT 'human'
    CONSTRAINT provisioner_jobs_initiator_kind_check
    CHECK (initiator_kind IN ('human', 'automation')),
  ADD COLUMN initiator_name text NOT NULL DEFAULT '',
  ADD COLUMN queue_seq bigint GENERATED ALWAYS AS IDENTITY,
  ADD COLUMN template_source_archive bytea NOT NULL DEFAULT '',
  ADD COLUMN payload bytea NOT NULL DEFAULT '',
  ADD COLUMN lease_ttl_ms bigint NOT NULL DEFAULT 90000
    CONSTRAINT provisioner_jobs_lease_ttl_check CHECK (lease_ttl_ms > 0),
  ADD COLUMN log_bytes bigint NOT NULL DEFAULT 0
    CONSTRAINT provisioner_jobs_log_bytes_check CHECK (log_bytes >= 0),
  ADD COLUMN logs_overflowed boolean NOT NULL DEFAULT false,
  ADD COLUMN template_variables bytea NOT NULL DEFAULT '',
  ADD COLUMN readme bytea NOT NULL DEFAULT '',
  ADD COLUMN workspace_tags jsonb NOT NULL DEFAULT '{}'
    CONSTRAINT provisioner_jobs_workspace_tags_check CHECK (jsonb_typeof(workspace_tags) = 'object'),
  ADD COLUMN resolved_values bytea NOT NULL DEFAULT '',
  ADD COLUMN resolved_values_set boolean NOT NULL DEFAULT false,
  ADD COLUMN terminal_payload bytea NOT NULL DEFAULT '';

ALTER TABLE provisioner_jobs
  ADD CONSTRAINT provisioner_jobs_queue_seq_key UNIQUE (queue_seq);

COMMENT ON COLUMN provisioner_jobs.initiator_kind IS
  'Human jobs claim before automation jobs; created_at and queue_seq break ties in FIFO order.';
COMMENT ON COLUMN provisioner_jobs.initiator_name IS
  'Display name copied onto AcquiredJob. initiator_id remains the baseline owner identity.';
COMMENT ON COLUMN provisioner_jobs.payload IS
  'Length-delimited prost payload selected by job_type; input retains the baseline JSON metadata envelope.';
COMMENT ON COLUMN provisioner_jobs.template_variables IS
  'Concatenated length-delimited prost TemplateVariable messages from the schema exchange.';
COMMENT ON COLUMN provisioner_jobs.resolved_values IS
  'Concatenated length-delimited prost VariableValue messages. Sensitive values are redacted before JobSignal responses.';
COMMENT ON COLUMN provisioner_jobs.resolved_values_set IS
  'Distinguishes an explicit empty value submission from a schema-first exchange awaiting values.';
COMMENT ON COLUMN provisioner_jobs.terminal_payload IS
  'Prost-encoded CompletedJob or FailedJob for terminal-state consumers.';

ALTER TABLE provisioners
  ADD COLUMN key_id text NOT NULL DEFAULT '',
  ADD COLUMN status text NOT NULL DEFAULT 'offline'
    CONSTRAINT provisioners_status_check CHECK (status IN ('offline', 'idle', 'busy')),
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

COMMENT ON COLUMN provisioners.key_id IS
  'Authenticated key binding. Scoped keys contain provisioner_keys.id; PSK and session keys use their namespaced identity.';
COMMENT ON COLUMN provisioners.status IS
  'Last reported daemon availability. The stale sweep marks expired heartbeats offline.';

ALTER TABLE provisioner_job_logs
  ADD COLUMN source text NOT NULL DEFAULT 'unspecified'
    CONSTRAINT provisioner_job_logs_source_check
    CHECK (source IN ('unspecified', 'provisioner_daemon', 'provisioner')),
  ADD COLUMN stage text NOT NULL DEFAULT '',
  ADD COLUMN created_at_ms bigint NOT NULL DEFAULT 0;

COMMENT ON COLUMN provisioner_job_logs.created_at_ms IS
  'Original daemon timestamp. created_at remains the control-plane insertion timestamp.';

-- The baseline blob store is deployment-wide and content-addressed. Adding
-- kind to its natural key preserves identical bytes uploaded for different
-- file kinds without duplicating the data model in a second file table.
ALTER TABLE blobs ADD COLUMN kind integer NOT NULL DEFAULT 0;
ALTER TABLE blobs DROP CONSTRAINT blobs_pkey;
ALTER TABLE blobs ADD CONSTRAINT blobs_pkey PRIMARY KEY (hash, kind);
COMMENT ON COLUMN blobs.kind IS
  'Provisioner FileKind numeric value. Zero denotes baseline non-provisioner blobs.';

CREATE INDEX provisioner_jobs_claim
  ON provisioner_jobs (organization_id, provisioner, initiator_kind, created_at, queue_seq)
  WHERE started_at IS NULL AND completed_at IS NULL;
CREATE INDEX provisioner_jobs_lease_reaper
  ON provisioner_jobs (lease_expires_at)
  WHERE started_at IS NOT NULL AND completed_at IS NULL;
CREATE INDEX provisioners_stale
  ON provisioners (last_seen_at)
  WHERE status <> 'offline';
