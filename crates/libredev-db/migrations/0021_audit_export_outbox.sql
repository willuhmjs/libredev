-- Migration 0021: durable audit export outbox.
--
-- Mutating handlers insert the audit row and its outbox entry on the same
-- transaction, so a committed mutation can never lose its export event even
-- if the process dies before any exporter runs. The dispatcher deletes rows
-- on successful fan-out, re-leases them with exponential backoff on failure,
-- and quarantines them as `dead` once the attempt budget is exhausted;
-- delivery is at-least-once and consumers deduplicate on the event `id`.
-- `payload` is the exact exporter wire JSON (already secret-scrubbed); the
-- join columns restore the internal fields that the wire form skips.

CREATE TABLE IF NOT EXISTS audit_export_outbox (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    audit_id         uuid NOT NULL,
    occurred_at      timestamptz NOT NULL,
    user_id          uuid,
    organization_id  uuid,
    is_agent         boolean NOT NULL DEFAULT false,
    payload          jsonb NOT NULL,
    state            text NOT NULL DEFAULT 'pending'
                     CHECK (state IN ('pending', 'dead')),
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL DEFAULT now(),
    last_error       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE audit_export_outbox IS
  'Transactional export queue for audit_logs rows. Ordered by id (insertion order); pending rows are claimed with a bounded lease, dead rows await operator review or requeue.';
COMMENT ON COLUMN audit_export_outbox.payload IS
  'Exporter wire JSON captured at commit time. Contains no secret values (diff and additional_fields are scrubbed before insertion).';
COMMENT ON COLUMN audit_export_outbox.attempts IS
  'Claims consumed so far; a claim counts as one dispatch attempt even when the dispatcher dies before exporting.';

-- Claim ordering is (next_attempt_at, id) so due rows keep their insertion
-- order; the partial index keeps the hot pending queue small.
CREATE INDEX IF NOT EXISTS audit_export_outbox_pending_idx
    ON audit_export_outbox (next_attempt_at, id)
    WHERE state = 'pending';

-- Quarantine reviews walk dead rows oldest first.
CREATE INDEX IF NOT EXISTS audit_export_outbox_dead_idx
    ON audit_export_outbox (created_at, id)
    WHERE state = 'dead';

-- Down (explicit operator rollback, not run by the migration runner):
-- DROP TABLE IF EXISTS audit_export_outbox;
