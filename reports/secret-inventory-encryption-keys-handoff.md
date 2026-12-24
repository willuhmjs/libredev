# Handoff: strengthen the secret-inventory gate for `encryption_keys.secret`

Filed by: token-key rotation security lane
(`reports/token-key-rotation-security.md`).
Target: `crates/libredev-server/tests/security_secret_inventory.rs` —
owned by the inventory lane (spec 18 item 12, GAP-S). The rotation lane
must not edit that test, so the enhancement is specified here.
Date: 2026-12-23.

## Why

The gate classifies

```rust
InventoryEntry {
    table: "encryption_keys",
    column: "secret",
    classification: Classification::EnvelopeEncrypted,
    rationale: "'secret is itself wrapped by the deployment root key and \
                NULL after rotation retires it' (0001 comment); ...",
}
```

purely from the migration-0001 DDL comment. As of this lane that
classification became load-bearing *behavior*:
`authn::rotation::store` now actually writes
`env1.<key_version>.<base64url(AEAD)>` under the deployment envelope
keyring, keeps the plain 32-byte base64url form only for boot seeds and
assemblies without a keyring, and clears the column to `NULL` on
retirement. A DDL-comment rationale cannot detect the classification
drifting away from the persisted bytes — exactly the failure mode
spec 18 item 12 exists to prevent.

## What to add

The test file already runs against real Postgres (`test_pg` /
`migrated_db` helpers) and already constructs a `Keyring` (`keyring_v1`),
so this is a new runtime assertion, not new infrastructure:

1. Seed the token-hash ring (`PgAuthStore::seed_token_hash_ring`) on a
   migrated database, then drive one rotation through the published lane
   surface:
   `RotationService::new(pool, None).with_envelope_keyring(keyring)
   .with_audit(recorder)` and `rotate(keep_old, |_| event)`
   (see `tests/token_rotation.rs` for the exact shapes; the recorder is
   `AuditRecorder::new(Arc::new(SqlAuditStore::new(pool))).without_exporters()`).
2. Read the actual `encryption_keys.secret` column bytes and assert the
   persisted shape matches the `EnvelopeEncrypted` classification:
   the new signing row matches `env1.<version>.<canonical-b64url>` (the
   in-crate re-export of `ring_sync::load_into_shared` can double as the
   authenticated reader), the rotated-out legacy row has been re-wrapped
   (`rewrapped == [1]`), and a forced `retire(1, ...)` leaves
   `secret IS NULL`.
3. Keep the existing allowlist gate untouched; the point is to bind the
   one `EnvelopeEncrypted` rationale for this column to observed bytes
   instead of a comment quote. Optionally tighten the rationale string to
   cite the `env1.` format and the rotation lane as the writer.

## Notes

- Do not use `PgAuthStore::load_token_hash_ring` to verify wrapped rows —
  it is the legacy plain-format loader by design and fails closed on
  `env1.` text; use `libredev_server::authn::rotation::load_into_shared`.
- The mutation requires an audit recorder (the service refuses
  `NotWired`); an `AuditRecorder` without exporters is sufficient.
- `tests/token_rotation.rs` deliberately owns the deep byte-level
  lifecycle assertions; this gate only needs enough runtime evidence to
  keep its classification honest.
