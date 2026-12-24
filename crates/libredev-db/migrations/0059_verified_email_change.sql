-- 0059_verified_email_change.sql - durable, single-use email-change challenges.
--
-- Prefix claim: a read-only audit immediately before this file found 58
-- migration files with contiguous prefixes 0001-0058 and no duplicates, so
-- 0059 is the next free prefix. This verified-email-change lane claims 0059
-- on 2026-12-23. Steward handoff: Gate 64's agent-expiry lane must re-audit
-- the directory after this claim; if it observes 0059 occupied, it must take
-- the next actually free contiguous prefix and record that mapping. Do not
-- rename this file to adjudicate a later collision.
--
-- The existing one_time_keys reason CHECK and password-reset hydration make
-- that table unsafe for this workflow: an email-change hash could otherwise
-- be mistaken for a password-recovery OTP. This additive table keeps the two
-- challenge domains separate. Only a SHA-256 digest of the full-entropy
-- challenge is stored; plaintext challenge material is never persisted.
--
-- Repository conventions: no foreign keys, triggers, or functions; the runner
-- wraps each file in one transaction. This file is forward-only in the runner.
-- The manual Down mirror used by migration tests is:
--
--   DROP INDEX IF EXISTS email_change_challenges_one_live;
--   DROP INDEX IF EXISTS email_change_challenges_user;
--   DROP TABLE IF EXISTS email_change_challenges;
--   DELETE FROM schema_migrations WHERE version = '0059_verified_email_change';

CREATE TABLE IF NOT EXISTS email_change_challenges (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id           uuid NOT NULL,
    initiated_by      uuid NOT NULL,
    old_email         text NOT NULL,
    new_email         text NOT NULL,
    hashed_challenge  text NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz NOT NULL,
    used_at           timestamptz,
    last_sent_at      timestamptz NOT NULL DEFAULT now(),
    send_count        integer NOT NULL DEFAULT 1
        CONSTRAINT email_change_challenges_send_count
        CHECK (send_count BETWEEN 1 AND 3),
    CONSTRAINT email_change_challenges_expiry
        CHECK (expires_at > created_at)
);

-- A target has at most one unused challenge. Starting a new attempt or
-- resending supersedes/rotates the old row under the target user-row lock;
-- the partial unique index is a second line of defense against races.
CREATE UNIQUE INDEX IF NOT EXISTS email_change_challenges_one_live
    ON email_change_challenges (user_id)
    WHERE used_at IS NULL;

CREATE INDEX IF NOT EXISTS email_change_challenges_user
    ON email_change_challenges (user_id, created_at)
    WHERE used_at IS NULL;

COMMENT ON TABLE email_change_challenges IS
    'Pending verified-email-change challenges. hashed_challenge is a domain-separated SHA-256 digest, never plaintext challenge material (0059).';
COMMENT ON COLUMN email_change_challenges.hashed_challenge IS
    'SHA-256 over the challenge id, target user id, normalized new address, and full-entropy plaintext challenge; never log or return the plaintext.';
COMMENT ON COLUMN email_change_challenges.send_count IS
    'Total delivery attempts represented by this row, including the initial send; capped at three.';
