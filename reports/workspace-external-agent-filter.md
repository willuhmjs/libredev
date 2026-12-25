# Gate 147 — workspace `has_external_agent` list filter

**Status: WRITE ONLY / VALIDATION PENDING / NOT CLEARED.** Source and focused
tests were edited, but no compiler, test, formatter, generator, migration,
network, or live-system command was run.

## Server and store contract

`GET /api/v1/workspaces` now accepts the optional `has_external_agent` query
key alongside the existing `limit`, `after`, `owner`, `name`, and `favorites`
keys.

- Omission (including an empty raw value, consistent with the existing query
  parser) adds no predicate and preserves the previous listing behavior.
- `true`/`1` and `false`/`0`, case-insensitive and trimmed, produce
  `Some(true)` and `Some(false)` respectively. Thus explicit false is not
  confused with an absent filter.
- Any other nonempty value returns the existing 400 validation envelope with
  `validations[0].field == "has_external_agent"`.
- The predicate uses the **latest build only**, meaning the highest
  `workspace_builds.build_number` for the workspace, and reads the existing
  `workspace_builds.has_external_agent` projection written from the terminal
  external-agent resource list. It does not match an external agent that only
  occurs in an older build.
- A workspace with no builds has no external-agent projection and therefore
  matches `has_external_agent=false`, not `true`.

For a present filter, `list_workspaces_batch` appends this correlated scalar
predicate, with `$n` bound to the requested Boolean:

```sql
AND COALESCE((
    SELECT b.has_external_agent
    FROM workspace_builds b
    WHERE b.workspace_id = w.id
    ORDER BY b.build_number DESC
    LIMIT 1
), false) = $n
```

The bind order remains owner, name, favorites viewer id (when enabled), the
optional external-agent Boolean, cursor name/id (when present), then limit.
The predicate is before the existing cursor predicate and before the unchanged
`ORDER BY lower(w.name), w.id`.

This is deliberately a scalar subquery, not a build/resource join: a workspace
produces at most one candidate row, so the predicate cannot multiply rows or
change the keyset ordering. The cursor remains the existing opaque
`(lower(name), id)` position. Callers must repeat the same filters on every
cursor hop, just as they must for the existing owner/name/favorites filters.
Candidate filtering still precedes the service's existing per-row RBAC
evaluation; the `read` token-scope check, owner/organization/role/ACL
evaluation, bounded 256-row authorization batches, and page limits are
unchanged. Owner, exact name, and `favorites=true` continue to narrow rather
than widen visibility; `favorites=false` retains its existing meaning of no
favorites narrowing.

No flag, migration, resource projection, or unrelated workspace list
semantics were recreated or changed.

## Rust SDK

`libredev_client::ListWorkspacesQuery` now has:

```rust
#[serde(skip_serializing_if = "Option::is_none")]
pub has_external_agent: Option<bool>,
```

`Some(true)` and `Some(false)` serialize as explicit `true` and `false` query
values; `None` omits the key. The directly related typed workspace resolver
sets the new field to `None`, preserving its bounded owner/name lookup. The
existing explicit SDK test construction was updated for the additive field.

## CLI behavior

`external-workspaces list` now sends this shape on **every** page:

```text
/api/v1/workspaces?limit=200&has_external_agent=true[&owner=...][&after=...]
```

The server therefore reduces the candidate rows before pagination on servers
that implement the new contract. The CLI deliberately retains all of the
following contract protections:

- the five-page `MAX_LIST_PAGES` ceiling and 200-row page size;
- cursor continuation with the same owner and `has_external_agent=true` filter;
- the local `latest_build.has_external_agent` / external-resource-kind check;
- `truncated` and `next_cursor` JSON fields plus a stderr warning when the cap
  stops the scan; and
- unchanged transport, authorization, and malformed-response errors.

The local check was **not** removed: an older server can ignore an unknown
query key, and a filtered result can still have a next cursor. Removing either
the scan bound or the local defense would respectively risk an unbounded crawl
or ordinary workspaces leaking into output on older servers. The warning no
longer claims that one query is exhaustive.

No filter-specific `cli/lib.rs` dispatch change is needed. The command family's
pre-existing registration handoff remains separate and untouched; see below.

## Tests written but NOT run

### Server query units

In `crates/libredev-server/src/workspaces/mod.rs`:

- `workspace_list_external_agent_filter_preserves_the_tri_state` — true, false,
  `1`/`0`, absent, and empty values.
- `workspace_list_external_agent_filter_composes_and_names_validation_errors` —
  owner `me`, name, favorites, the new flag, and the field-specific validation
  error.

### Real-PostgreSQL server/store route tests

In `crates/libredev-server/tests/external_agent_pg.rs`:

- `workspace_list_external_agent_filter_tri_state_composition_and_cursor_pages`
  — real external (`libredev_external_agent` and `coder_external_agent`) and
  ordinary projected builds; absent/true/false filters; combined owner, name,
  and favorites filters; foreign-owner narrowing; three one-row cursor pages
  with nonexternal rows interspersed; duplicate/omission checks; and invalid
  Boolean envelope.
- `workspace_list_external_agent_filter_uses_latest_build_and_existing_rbac` —
  same-org and cross-org denial, ACL read visibility, missing/read token
  scopes, a newer ordinary build superseding an older external build, a newer
  external projection, and the no-build false branch.

These tests exercise the HTTP service and its store query; they were not
executed and no PostgreSQL instance was contacted.

### SDK wire test

In `crates/libredev-client/src/endpoints.rs`:

- `workspace_list_external_agent_query_is_tri_state_on_the_wire` — wiremock
  matchers prove explicit true, explicit false, and omission on
  `GET /api/v1/workspaces`.

### CLI tests

In `crates/libredev-cli/src/external_workspaces.rs`, the focused list tests now
pin the new query key on initial and continuation requests:

- `list_page_path_always_includes_the_external_agent_filter` (including
  owner/cursor form encoding);
- `list_adopts_server_filter_on_every_page_and_retains_local_defense`;
- `list_reports_honest_truncation_at_the_page_ceiling`;
- `list_passes_filter_owner_and_after_into_the_keyset_query`;
- `list_surfaces_authorization_denials_verbatim`; and
- `empty_listing_nudges_without_inventing_rows`.

They also retain coverage for local external-row detection, the five-page cap,
cursor output, owner/cursor encoding, empty output, and honest errors. None was
run.

## OWED surface row — not edited here

| Operation | Owed source-surface row | Required wire documentation |
| --- | --- | --- |
| `GET /workspaces` | Add `q("has_external_agent")` to the existing operation's `query` array in `crates/xtask/src/surface.rs`, after `q("favorites")`. | Optional query value; server accepts trimmed case-insensitive `true`/`false` and `1`/`0`; omission is unfiltered. The existing raw-string query-surface idiom therefore represents it like the neighboring optional query strings. Regenerate the OpenAPI snapshot through the surface owner. |

`crates/xtask/src/surface.rs`, `openapi.json`, generated SDK files, and all
other generated/surface files were deliberately **not edited**. No OpenAPI or
SDK generation was run.

## Validation and integration handoffs

The integrating validation lane still needs to run, at minimum:

```text
cargo test -p libredev-server --lib workspaces::tests::workspace_list_external_agent_filter
cargo test -p libredev-server --test external_agent_pg workspace_list_external_agent_filter
cargo test -p libredev-client --lib endpoints::tests::workspace_list_external_agent_query_is_tri_state_on_the_wire
cargo test -p libredev-client --test client pagination_params_are_sent
cargo test -p libredev-cli --lib external_workspaces::tests
cargo check -p libredev-server --tests
cargo check -p libredev-client --tests
cargo check -p libredev-cli --tests
```

It also owes formatting/lint review and the surface-row/OpenAPI regeneration
above. These commands are handoffs only; none was executed for this gate.

The external-workspaces module was already intentionally unregistered. Its
existing integration lane (not this filter) still owns exactly the three glue
edits documented in `reports/external-workspaces-cli.md`:

1. `crates/libredev-cli/src/lib.rs`: `mod external_workspaces;`;
2. `crates/libredev-cli/src/cli.rs`: the
   `ExternalWorkspaces(Box<crate::external_workspaces::ExternalWorkspacesArgs>)`
   command variant; and
3. `crates/libredev-cli/src/lib.rs` dispatch:
   `Command::ExternalWorkspaces(args) => external_workspaces::run(args.action, &cp, &ctx, out, err).await`.

Until that separate registration lands, the CLI source and its inline tests are
not reachable from the crate root. `cli/lib.rs`, `cli.rs`, generated files,
Cargo files, migrations, scheduling files, build projection files, ledgers, and
feature/continuation documents were not edited by this gate.

## Files changed for this filter

- `crates/libredev-server/src/workspaces/mod.rs`
- `crates/libredev-server/src/workspaces/store.rs`
- `crates/libredev-server/tests/external_agent_pg.rs` (focused tests)
- `crates/libredev-client/src/endpoints.rs`
- `crates/libredev-client/src/workspace_resolution.rs` (only the additive
  `has_external_agent: None` construction update; pre-existing work preserved)
- `crates/libredev-client/tests/client.rs` (focused construction update)
- `crates/libredev-cli/src/external_workspaces.rs`
- `reports/workspace-external-agent-filter.md` (this report)
