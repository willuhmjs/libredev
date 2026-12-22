-- Migration 0013: machine-checked secret inventory, key-version column mirror (GAP-S).
--
-- Spec 18 item 12 requires every at-rest-encrypted secret blob to carry its
-- envelope key version in a queryable column (the *_key_id registry pattern
-- of the reference implementation). secrets/atrest.rs shipped the envelope
-- with the version riding only inside the stored blob (its module doc
-- recorded the mirror as "deferred"); this migration lands the normalized
-- columns it named and the read/write paths switch to mirroring them.
--
-- Scope is exactly the two tables whose value columns are envelope-encrypted:
-- vault_secrets.encrypted_value (0002) and workspace_secrets.value (0004).
-- Hashed-at-rest columns (hashed_secret, *_hash families) carry no key
-- version to mirror: verification is one-way and the peppered-HMAC sequence
-- rides inside the stored hash (spec 35 section 3.1).
--
-- Conventions: additive and defaulted only (ADD COLUMN IF NOT EXISTS +
-- backfill UPDATE); no foreign keys, no triggers, no functions (validate.sh).

-- ============================================================================
-- vault_secrets: key_version mirror for encrypted_value
-- ============================================================================
-- encode_vault_blob (atrest.rs) prefixes every blob with the big-endian u32
-- key version, so every legacy row's version is recoverable from the blob
-- itself; the backfill parses those four bytes. Rows whose prefix is
-- malformed or exceeds the integer range keep 0, which is intentionally
-- unreadable: the envelope keyring has no version 0, the read path demands
-- column and blob agree, and open() fails closed rather than trusting a
-- blob whose mirror was never established.
ALTER TABLE vault_secrets
    ADD COLUMN IF NOT EXISTS key_version integer NOT NULL DEFAULT 0;

UPDATE vault_secrets
   SET key_version = (
       (get_byte(encrypted_value, 0)::bigint << 24)
     | (get_byte(encrypted_value, 1)::bigint << 16)
     | (get_byte(encrypted_value, 2)::bigint << 8)
     |  get_byte(encrypted_value, 3)::bigint
   )::integer
 WHERE octet_length(encrypted_value) >= 4
   AND get_byte(encrypted_value, 0) < 128;

COMMENT ON COLUMN vault_secrets.key_version IS
    'Envelope keyring version that sealed encrypted_value (spec 18 item 12 column mirror); 0013 backfilled it from each blob''s own 4-byte big-endian version prefix. A metadata-only query can list rows by key version without touching ciphertext, and the read path refuses to open a row where the column and the blob prefix disagree (0 is unreadable by construction).';

-- ============================================================================
-- workspace_secrets: key_version mirror for value
-- ============================================================================
-- encode_workspace_text (atrest.rs) stores `ldv1.<key_version>.<base64>`, so
-- the version is the second dot-segment of every legacy row. Cleared rows
-- (value IS NULL) keep the version of their last sealed value as the audit
-- trail; they never reach the open path.
ALTER TABLE workspace_secrets
    ADD COLUMN IF NOT EXISTS key_version integer NOT NULL DEFAULT 0;

UPDATE workspace_secrets
   SET key_version = split_part(value, '.', 2)::integer
 WHERE value LIKE 'ldv1.%'
   AND split_part(value, '.', 2) ~ '^[0-9]{1,9}$';

COMMENT ON COLUMN workspace_secrets.key_version IS
    'Envelope keyring version that sealed value (spec 18 item 12 column mirror); 0013 backfilled it from the middle segment of each stored ldv1.<version>.<base64> text blob. The read path refuses to open a row where the column and the text encoding disagree (0 is unreadable by construction); cleared rows keep their last sealed version as audit trail.';
