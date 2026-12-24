# Provisioner-key PAT authorization fix

## Root causes

### Owner and credential gates

`provisioners/keys.rs::require_key_org` originally returned early for
deployment owners. That bypassed the `Authorizer` decision for create and
organization-filtered list requests, including the actor scope installed by
the request guard. A read-only or resource-restricted owner PAT could
therefore mint daemon credentials in an organization outside its credential
contract.

The same surface also needed explicit action gates because RBAC alone did not
always represent a PAT's plain scope restrictions. Collection/create checks
additionally have no provisioner-key row id, so their resource address must be
the target organization.

### Strict row addressing (follow-up)

The shared authorization contract now evaluates `Resource::scope_address()`:
a concrete row id takes precedence over the pinned organization, while an
id-less organization resource addresses the organization. The provisioner-key
row path had been evaluating every detail/list-row/delete check through
`key_org_resource(organization_id)` without `.with_id(key_id)`. Consequently a
PAT pinned to `[key_id]` was asked the organization-level question, correctly
failed closed, and received 404 instead of reading its own row.

## Implementation

Owned changes are limited to:

- `crates/libredev-server/src/provisioners/keys.rs`
- `crates/libredev-server/tests/provisioner_keys_api_pg.rs`
- this focused report

The handlers carry both `AuthContext` and `Authorizer`:

- list/detail require the `read` token scope;
- create and revoke require `libredev:all` (the token catalog has no narrower
  provisioner-key write scope);
- delete retains read visibility checks and requires the full scope for the
  mutation;
- the deployment-owner early return is removed. Every create/list/read/delete
  decision goes through target-organization `provisioner_key` RBAC;
- migration 0028 resource allow-lists are enforced locally: empty means
  unrestricted, collection/create requires the target organization id, and
  row detail/list/delete requires the concrete key id;
- unfiltered lists filter rows outside the allow-list;
- detail/delete still look up the row before scope enforcement so unknown or
  invisible keys remain existence-hiding 404s.

The exact resource addressing change is a dedicated row constructor:

```rust
fn key_row_resource(key_id: Uuid, organization_id: Uuid) -> Resource {
    key_org_resource(organization_id).with_id(key_id)
}
```

`key_decision` now evaluates detail, list-row, and delete checks with
`key_row_resource(key_id, organization_id)`, so the engine sees the concrete
key id in `scope_address()`. `require_key_org` continues to use
`key_org_resource(organization_id)` for collection/create checks. The local
row allow-list check likewise uses only `key_id`; it no longer treats an
organization id as a substitute for a row id.

An unrestricted full-scope owner PAT retains the deployment break-glass path.
No authorization model/engine/resolve, authn core, migration, generated file,
OpenAPI surface, OAuth, instance identity, or unrelated feature was edited.

## Regression coverage

`provisioner_keys_api_pg.rs` now covers:

- read-only owner PAT reads but cannot create or revoke;
- an unrelated `provisioner:daemon` scope cannot read or create;
- wrong-resource and cross-organization create/read/list denial;
- valid organization-scoped owner PAT collection operations and explicitly
  row-pinned reads;
- a key-ID-pinned PAT reads its own key (200), cannot read another key (404),
  and cannot answer an organization-level collection check (403);
- row-pinned list filtering returns only the allow-listed row;
- a full-scope key-pinned PAT deletes its own row (200), while another key
  remains an invisible 404;
- unrestricted full-scope owner PAT break-glass create/read success;
- ordinary member denial despite full token scope and allowed resources;
- valid organization-admin collection and row-pinned access only in its
  granted organization;
- organization-pinned PATs cannot read unlisted rows, and unknown keys remain
  404 with a wrong-action PAT.

The three pre-existing CRUD/validation/RBAC regression tests remain in the
same suite.

## Verification (2026-12-23)

Passed:

- `cargo test -p libredev-server --test provisioner_keys_api_pg` — **5 passed**.
- `cargo test -p libredev-server --test authorization --test authn_regression --test templates_version_resources_pg --test provisioner_routes --test provisioner_keys_auth_pg --test connection_scope_pat_pg --test service_accounts_pg --test workspace_authz_pg` —
  **48 passed** total: RBAC 7, PAT regression 14, resource routes 2, route
  contracts 3, daemon-key auth 2, connection-scope PAT 4, service accounts 3,
  workspace authorization 13.
- `rustfmt --edition 2024 --check` on both owned Rust files.
- `git diff --check` on both owned Rust paths.

Additional checks with unrelated concurrent drift:

- `cargo test -p libredev-server --lib authorization::` — **20 passed, 1
  failed**. The failure is the pre-existing shared-core assertion at
  `authorization/engine.rs:335`: an outside-organization RBAC denial returns
  `not_permitted` where that test expects `scope_denied`. The prohibited
  authorization core was not edited.
- `cargo fmt --all -- --check` — blocked by unrelated formatting drift in
  `notify/handlers.rs` and `tests/notify_pg.rs`; the owned files pass their
  direct rustfmt check.
