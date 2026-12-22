-- Migration 0015: envelope key-version mirror for the durable TOTP seed (R6-A).
--
-- Spec 18 item 12 requires every at-rest-encrypted secret blob to carry its
-- envelope key version in a queryable column, the pattern 0013 landed for
-- vault_secrets.encrypted_value and workspace_secrets.value. The remaining
-- envelope-encrypted column in the schema is user_security.totp_secret, whose
-- 0001 comment ("Envelope-encrypted TOTP seed ... Encryption via
-- encryption_keys") the durable MfaStore now honors: writes seal the seed
-- through the envelope keyring and store the self-describing
-- `ldv1.<key_version>.<base64>` text, and this migration adds the mirror
-- column those writes fill.
--
-- Two differences from 0013 are dictated by this column's history:
--
-- 1. The column is nullable with NO DEFAULT and NO backfill. Unlike the 0013
--    tables, pre-0015 rows were never envelope-sealed: the shipped in-memory
--    wiring let enrollments persist plaintext base32 seeds (or leave the
--    0001 `''` default). Base32 carries no version prefix, so a backfill
--    would have to fabricate a version; NULL instead records the truth:
--    this row's seed is not sealed under any keyring version.
-- 2. Read paths enforce the mirror exactly the way 0013 does, with NULL as
--    the plaintext marker: a `ldv1.`-prefixed seed requires a non-NULL mirror
--    that agrees with the blob's own version, and a plaintext (or empty) seed
--    requires the mirror to be NULL. Any disagreement fails closed; rows are
--    re-sealed on the next enrollment, which stamps the mirror.
--
-- Conventions: additive only (ADD COLUMN IF NOT EXISTS); no foreign keys, no
-- triggers, no functions (validate.sh), forward-only.

ALTER TABLE user_security
    ADD COLUMN IF NOT EXISTS totp_key_version integer;

COMMENT ON COLUMN user_security.totp_key_version IS
    'Envelope keyring version that sealed totp_secret (spec 18 item 12 column mirror, 0015 following the 0013 precedent). NULL means the stored seed predates envelope sealing (plaintext base32 or the 0001 empty default); the durable store writes the mirror only alongside a ldv1.<version>.<base64> seed and refuses to read rows where the mirror and the blob prefix disagree. Cleared factors (totp_secret back to the empty string) reset the mirror to NULL.';

COMMENT ON COLUMN user_security.totp_secret IS
    'Envelope-encrypted TOTP seed as self-describing ldv1.<key_version>.<base64> text (spec 18 section 4); empty string means not enrolled. Rows written before 0015 may still hold plaintext base32 seeds and keep working until the next enrollment re-seals them; the keyring version of sealed rows is mirrored in totp_key_version.';

-- ---------------------------------------------------------------------------
-- Down. This repo's runner applies on-disk migrations forward-only; the exact
-- rollback is mirrored below for a manual revert, executed as one transaction:
--
--   ALTER TABLE user_security DROP COLUMN IF EXISTS totp_key_version;
--
-- Dropping the mirror returns reads to the pre-0015 posture (plaintext
-- passthrough); sealed ldv1 rows become unreadable without the keyring, which
-- is spec 18's intended leak-resistance, not data loss.
