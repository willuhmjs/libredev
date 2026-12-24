# Template file authorization and creator-scoped storage lane

## Owned changes

- `crates/libredev-server/src/templates/handlers.rs`
- `crates/libredev-server/src/templates/store.rs`
- `crates/libredev-server/tests/templates_files.rs`
- `crates/libredev-db/migrations/0030_template_file_creator_dedup.sql`
- `crates/libredev-db/tests/template_file_creator_dedup.rs`
- `crates/libredev-db/Cargo.toml` (test-only `uuid` dev-dependency)

The existing Template Builder route merge and widened helpers in `handlers.rs` were preserved. No generated OpenAPI files, Template Builder implementation, external_auth, or unrelated feature files were edited. Other lanes' migration names were not renumbered.

## File authorization

Import and stored-source paths authorize a file before reading its bytes. Access is allowed by file-read authority (including the creator owner floor) or by update authority on any live template version using that file; denial is existence-hiding `404`.

## Durable migration: 0030_template_file_creator_dedup.sql

The migration locks `files`, `template_versions`, and `provisioner_jobs`, drops the old global key inside the migration transaction, performs conservative legacy cleanup, and then installs these exact constraints:

```sql
ALTER TABLE files ADD CONSTRAINT files_pkey PRIMARY KEY (id);
ALTER TABLE files
    ADD CONSTRAINT files_hash_kind_created_by_key UNIQUE (hash, kind, created_by);
ALTER TABLE files ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE files ALTER COLUMN id SET NOT NULL;
ALTER TABLE files ALTER COLUMN created_by SET NOT NULL;
ALTER TABLE files ALTER COLUMN kind SET NOT NULL;
```

The old key is dropped at the start with:

```sql
ALTER TABLE files DROP CONSTRAINT IF EXISTS files_pkey;
```

Legacy behavior is explicit:

- Null `id` values are backfilled with `uuidv7()`.
- Null `created_by` values receive fresh non-user owner ids. Nil remains reserved for actual provisioner-system files, so unknown legacy uploads cannot become daemon-readable system rows.
- Null `kind` values become the baseline kind `0`.
- Duplicate IDs with different payloads abort the transaction instead of guessing which file links should survive.
- Byte-identical duplicate `(hash, kind, created_by)` rows are merged to a canonical row. `template_versions.source_file_id`, `template_versions.module_cache_file_id`, and `provisioner_jobs.state_file_id` are remapped before the duplicate is deleted.
- Conflicting payloads for one creator/hash/kind key abort rather than silently losing data.
- Normal shipped rows already satisfy the new keys and are otherwise unchanged.

The complete cleanup SQL is in `crates/libredev-db/migrations/0030_template_file_creator_dedup.sql`.

## Template store conflict/readback behavior

`SqlTemplateStore::put_file` retains the race-safe sequence:

```sql
INSERT INTO files (hash, created_by, mimetype, data, kind)
VALUES ($1, $2, $3, $4, 0)
ON CONFLICT DO NOTHING
RETURNING id, $1::text AS hash, mimetype, octet_length(data)::bigint AS size, created_by;
```

If no row is inserted, it reads back only the row matching all of `(hash, kind = 0, created_by)`. Thus:

- same creator + same content/kind returns that creator's existing row with `inserted = false`;
- different creators insert distinct rows after `0030`, and the readback can never return another creator's row;
- before the migration is applied, the legacy global key makes a different creator's identical upload return a conflict rather than leaking or reusing the other creator's row.

The in-memory store uses the equivalent `(hash, created_by)` index.

## Provisionerd coordination

The provisionerd owner landed the matching change in `crates/libredev-provisionerd/src/store/pg.rs`; this lane did not edit that file. `put_file` now uses:

```sql
ON CONFLICT (hash, kind, created_by) DO UPDATE SET
    mimetype = EXCLUDED.mimetype, data = EXCLUDED.data
```

The writer binds `created_by = uuid.Nil`, so provisioner-system rows deduplicate within the nil-creator namespace and do not collide with user rows. `get_file` also filters by that nil creator, preserving the system namespace explicitly.

## Verification

Passed:

- `cargo test -p libredev-db --test migrations --test template_file_creator_dedup -- --nocapture` — all 18 migration tests and both new creator-dedup regressions passed, including legacy backfill and link remapping.
- `cargo test -p libredev-server --test templates_files -- --nocapture` — all 12 template file tests passed.
- `cargo test -p libredev-provisionerd --test pg_store postgres_schema_values_validation_and_files_persist -- --nocapture` — passed with the owner's matching conflict target and nil-creator read filter.
- `rustfmt --edition 2024 --check` on owned Rust files.
- `git diff --check` on owned files and this report.
