# Workspace Create TTL Validation — Gate 161

**Status: CODE AND TESTS WRITTEN; TESTS NOT RUN.** This is the direct/delegated
workspace-create follow-up to gate 143. It uses the existing **workspace**
scheduling TTL contract, not the 100-year template-management ceiling.

## Exact contract

The existing scheduling validator exports and uses:

- minimum positive stored TTL: **60,000 ms** (one minute);
- maximum stored TTL: **2,592,000,000 ms** (30 days);
- zero: explicit autostop disable;
- positive input: truncate down to a whole minute, then apply the minimum and
  maximum to the truncated value.

`CreateWorkspaceRequest.ttl_ms` now follows that same validation and
normalization for an explicit value. Consequently, for example, 90,000 ms is
stored as 60,000 ms. As with scheduling update, truncation precedes the ceiling
check: 2,592,000,001 ms normalizes to 2,592,000,000 ms, while
2,592,060,000 ms (30 days plus one whole minute) and `i64::MAX` are refused.
The template-management maximum of 3,153,600,000,000 ms is deliberately not
used here.

An absent or JSON-null create TTL remains `None`: it inherits the **owner's**
saved default and then the template default according to the existing create
policy. On delegated create, that owner is the path target, not the initiating
caller. Explicit zero remains `Some(0)` and therefore does not inherit.

Every refused TTL returns the scheduling update's early error contract:

- HTTP **400**;
- code **`VALIDATION_FAILED`**;
- message **`Invalid workspace scheduling document.`**;
- one field validation named **`ttl_ms`**, with detail:
  - `must not be negative`;
  - `must be at least one minute`; or
  - `must not exceed 30 days`.

For example, the excessive-TTL error has this shape (request id omitted):

```json
{
  "message": "Invalid workspace scheduling document.",
  "code": "VALIDATION_FAILED",
  "validations": [
    { "field": "ttl_ms", "detail": "must not exceed 30 days" }
  ]
}
```

## Edits

### `crates/libredev-server/src/workspaces/mod.rs`

- Added a create-specific adapter around the existing scheduling minimum and
  maximum constants. It mirrors the scheduling validator's truncation,
  details, top-level message, and field-specific error envelope while preserving
  create's different absent/null meaning.
- Kept `validate_create_request` as the public route-preflight `Result<(), _>`
  API. A private inner helper returns the normalized explicit TTL to the service.
- `WorkspaceService::create_inner`, shared by direct and delegated create,
  now validates before storage access and stores the normalized explicit TTL.
  The existing owner-default/template-inheritance match is unchanged for
  `None`.
- Did not alter scope checks, delegated target/RBAC checks, owner selection,
  build initiator selection, audit actor selection, or notification behavior.

### `crates/libredev-server/tests/delegated_workspace_create_pg.rs`

- Added real-route coverage for both `POST /workspaces` and
  `POST /users/{user}/workspaces`.
- Added a mutation-count helper covering `workspaces`, `workspace_builds`,
  `provisioner_jobs`, and `audit_logs`.

No scheduling, deadline, enqueue, template, generated, Cargo, migration, xtask,
or ledger file was edited. In particular, gate 143's initial policy-load and
enqueue fail-closed defense for legacy/out-of-band values remains intact.

## Tests written (NOT run)

### Rust unit tests in `workspaces/mod.rs`

- `create_ttl_validation_matches_scheduling_update_boundaries`
  - accepts zero, exactly one minute, and exactly 30 days;
  - verifies scheduling-style 90,000 → 60,000 ms normalization;
  - refuses negative, below-minimum, 30-days-plus-one-minute, and `i64::MAX`
    values;
  - asserts the exact top-level message, `ttl_ms` field, and detail strings.
- `create_absent_and_null_ttl_remain_inheritance`
  - proves omitted and explicit-null TTLs both produce the inheritance `None`,
    not an explicit zero.

### Real-PostgreSQL integration test

- `create_ttl_boundaries_are_shared_by_direct_and_delegated_routes`
  - exercises every boundary through both direct and delegated HTTP routes;
  - verifies zero disable, minimum, exactly 30 days, negative, below-minimum,
    just over the whole-minute ceiling, and `i64::MAX`;
  - verifies absent and null inherit each owner's saved TTL, while explicit
    zero does not;
  - verifies direct owner/initiator and delegated target-owner/root-initiator
    behavior on successful creates;
  - asserts the exact 400/`VALIDATION_FAILED`/`ttl_ms` error envelope;
  - snapshots and rechecks workspace, build, job, and audit counts after every
    refusal. Validation now occurs before the create transaction, so these are
    the no-partial-write/rollback assertions for the refused requests.

## OpenAPI / SDK validation-metadata handoff

No DTO or generated file was edited in this gate. The behavioral contract now
includes whole-minute normalization, post-truncation bounds of
60,000..=2,592,000,000 ms, explicit zero disable, and absent/null inheritance.
The current generated numeric schema does not express those rules.

The OpenAPI/docs owner should update the handwritten
`CreateWorkspaceRequest.ttl_ms` documentation and decide how to represent the
normalization and effective stored bounds. A plain schema `maximum` equal to
30 days would also reject sub-minute-over inputs that the existing scheduling
validator currently normalizes, so that would be a separate wire-contract
decision rather than a mechanical regeneration. After that decision, regenerate
`openapi.json`, `site/src/lib/api/types.gen.ts`, generated docs/inventories, and
any SDK surfaces in their owning lanes. **No OpenAPI or SDK generation was
performed here.**

## Validation not executed

No cargo, rustc, pnpm, test, build, compilation, generator, formatter,
migration, network, live-system, commit, push, or deploy command was run. Source
review and `git diff --check` only were performed; the new unit and
real-PostgreSQL tests remain to be run in a writable validation lane.
