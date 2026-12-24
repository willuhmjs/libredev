# Batch secret import workflows lane

## Implemented behavior

### CLI

- Added `libredev secrets import <FILE|->` with `--input-format env|json|yaml` and `--organization`.
- Infers `env` from `.env`/`*.env`, `json` from `*.json`, and `yaml` from `*.yaml`/`*.yml`. An explicit format overrides inference; stdin requires an explicit format.
- Reads at most 1 MiB + 1 byte, rejects larger input and invalid UTF-8 before making a request, and never accepts a plaintext value argument.
- Sends the unchanged document through the existing typed `libredev_client::Client::batch_import_vault_secrets` method and `BatchImportVaultSecretsRequest`. Env/JSON/YAML parsing, atomic validation, authorization, and transaction handling remain on the existing server route; no second parser or write path was added.
- Prints `Created N secret(s).` on stdout and warnings on stderr for returned rows whose `env_name` is empty. API validation, conflict, and authorization failures remain non-zero. Raw error response bodies are not formatted into CLI errors, preventing reflected plaintext from reaching logs.

### Svelte settings UI

- Added an **Import secrets** button and accessible native-dialog file picker at **@me/settings/secrets**. The picker accepts `.env`, `.json`, `.yaml`, and `.yml`; an explicit format selector handles other filenames.
- Uses the typed `importUserSecrets` API helper for `POST /api/v1/users/me/secrets/batch?organization=...` with `{format, content}`.
- Checks the 1 MiB size limit and decodes with fatal UTF-8 validation. Pending state is exposed with `aria-busy`, a loading button, and a status message.
- Server field validations are rendered individually in an alert. Success shows the created count and names of rows without environment targets, then invalidates the selected organization's `user-secrets` query.
- Submission captures the request data and immediately clears the selected `File`, decoded content, and native file-input value. The same cleanup runs after success/failure and on Cancel, Escape, backdrop dismissal, or another dialog close. In-flight reads and requests are invalidated so late results cannot restore plaintext or a stale success state.

## Files

- `crates/libredev-cli/src/cli.rs`
- `crates/libredev-cli/src/lib.rs`
- `crates/libredev-cli/tests/secrets_import.rs`
- `crates/libredev-cli/Cargo.toml` (new path dependency on the existing typed client)
- `Cargo.lock` (Cargo dependency resolution for that path dependency)
- `site/src/lib/api/secrets.ts`
- `site/src/lib/api/secrets.test.ts`
- `site/src/routes/(app)/@me/settings/secrets/+page.svelte`
- `site/src/routes/(app)/@me/settings/secrets/route.test.ts`
- `reports/batch-secret-import-workflows-lane.md`

No server batch implementation, `libredev-client/src/endpoints.rs`, OpenAPI surface, or generated SDK source was changed.

## Verification

Final focused runs:

- `cargo test --locked -p libredev-cli --test secrets_import` — **7 passed**.
- `cargo test --locked -p libredev-cli --test cli secrets` — **5 passed** (the filter also matched the existing token-redaction test).
- `cargo test --locked -p libredev-client --test route_contracts vault_` — **2 passed**.
- `pnpm exec vitest run src/lib/api/secrets.test.ts 'src/routes/(app)/@me/settings/secrets/route.test.ts'` — **2 files, 10 tests passed**.
- `pnpm exec eslint src/lib/api/secrets.ts src/lib/api/secrets.test.ts 'src/routes/(app)/@me/settings/secrets/+page.svelte' 'src/routes/(app)/@me/settings/secrets/route.test.ts'` — passed.
- `pnpm exec svelte-check --tsconfig ./tsconfig.json` — **0 errors**; 40 warnings in unrelated existing files.
- `pnpm exec prettier --check src/lib/api/secrets.ts src/lib/api/secrets.test.ts 'src/routes/(app)/@me/settings/secrets/+page.svelte' 'src/routes/(app)/@me/settings/secrets/route.test.ts'` — passed.
- `rustfmt --edition 2024 --check crates/libredev-cli/tests/secrets_import.rs` — passed.
- `git diff --check` — passed.
