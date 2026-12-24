# Initial setup status lane

## Delivered contract

- Added public, read-only `GET /api/v1/auth/setup-status` (mounted as `/auth/setup-status` in the authn router), with the existing authn `no-store` behavior.
- The response is the shared `libredev_types::auth::SetupStatus` DTO and contains only `has_first_user`, `password_enabled`, and `setup_token_required` booleans.
- `has_first_user` uses the same live, non-`is_system` account projection as first-owner provisioning. Seeded system actors do not count; ordinary non-system service accounts still do.
- `setup_token_required` is true while password setup is enabled and no real first user exists. It is a read-side description only: token validation, disabled-setup refusal, and the atomic first-owner refusal remain authoritative in `POST /bootstrap`.
- Added `libredev_client::Client::setup_status` in the new `crates/libredev-client/src/setup.rs`; `lib.rs` only registers the module. Administration CLI consumption remains a follow-up and was not changed.
- Login and create-user now query the status. Pending/error states do not assert that no admin exists; loaded states hide or replace setup links after bootstrap, honor disabled password setup, and distinguish token-required from token-not-required forms.

## First-user/store integration

`AuthStore::count_users` is documented as the non-system account projection. The in-memory store now tracks seeded system actor ids separately from `UserRecord`, preserving the existing record shape while matching the durable `deleted_at IS NULL AND NOT is_system` predicate. The direct first-user bootstrap query now uses that same live/non-system predicate. The atomic `create_first_owner` checks and process/database locking were not weakened.

## Borrow attribution and fix

The reported mutable borrow at `authn/store.rs:732` belonged to this lane's new `insert_machine_user` helper (refactored from the existing in-memory service-account insertion), not to an earlier service-accounts implementation that should be reverted. The existing user is now cloned into a local before the `if let`, ending the immutable `inner.users` borrow before `inner.system_users.insert(id)`. Non-system-user semantics are unchanged.

## Surface handoff

The route and DTO are intentionally not registered in OpenAPI or generated SDK inventories in this lane. The surface owner should perform the exact route/DTO handoff and held regeneration. No generated files, OpenAPI surface, administration CLI files, or GitHub-conversion files were edited.

## Verification

- `cargo test -p libredev-server --lib authn::` — 72 passed.
- `cargo test -p libredev-server --test authn_regression` — 14 passed, including concurrent bootstrap and atomic first-owner refusal.
- `cargo test -p libredev-types` — all tests passed.
- `cargo test -p libredev-client setup::` — setup wire-route/exact-response test passed; the full client suite also passed.
- `pnpm --dir site exec vitest run src/lib/api/queries/auth.test.ts 'src/routes/(auth)/setup-status.test.ts'` — 8 passed across 2 files.
- `cargo check -p libredev-server --lib` — passed with unrelated existing warnings.
- Owned Rust `rustfmt --check`, owned Svelte/TypeScript Prettier checks, and scoped `git diff --check` passed.
