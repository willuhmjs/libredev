# Organization-member single read

Date: 2026-12-23

## Scope and implementation

This lane adds `GET /organizations/{organization}/members/{user}` on the
existing member path. It reuses the server-local `OrganizationMemberResponse`
and the existing id-or-name resolvers for both path segments. The response is
the same `{joined_at, roles, user}` projection used by the collection; the
collection handler now calls the same projection helper, without changing its
query or authorization semantics.

The new store method fetches one row with both `organization_id` and `user_id`
predicates and joins only live users. The handler evaluates both:

- `read` on the organization resource; and
- `read` on the concrete `organization_member` resource containing the target
  user id and organization id.

Both decisions go through `Authorizer`, so the credential's scope and resource
allow-list are intersected with RBAC. A resource-pinned credential therefore
needs to address the organization for the organization check and the target
member user id for the concrete member check. Unknown organizations/users,
memberships in another organization, non-members, and organization/member or
PAT denials all use the same existence-hiding 404. The handler does not call
the collection endpoint or download the collection as a fallback.

The typed Rust client method is `Client::organization_member(organization,
user)`. The CLI adds `organizations members show ORGANIZATION USER` and
`organizations members update-roles ORGANIZATION USER [--role ROLE ...]`.
The update command replaces the complete role set and then reads the concrete
member back, printing the stored projection rather than the PUT receipt. Omitting
`--role` clears the set. Existing organization add/remove/list and group member
commands retain their previous behavior.

The existing organization Members page now has a **View** action and a
member-detail dialog backed by the single-member query. It displays the joined
user data, joined-at value, and organization roles, with loading, error,
not-found, and empty states. Member-detail caches are organization/user keyed
and are invalidated after role updates. No separate Svelte route was added.

## Files changed

- `crates/libredev-server/src/users/mod.rs`
- `crates/libredev-server/src/users/orgs_handlers.rs`
- `crates/libredev-server/src/users/store.rs`
- `crates/libredev-server/tests/orgs_groups.rs`
- `crates/libredev-client/src/endpoints.rs`
- `crates/libredev-client/tests/route_contracts.rs`
- `crates/libredev-cli/src/cli.rs`
- `crates/libredev-cli/src/lib.rs`
- `crates/libredev-cli/tests/administration.rs`
- `site/src/lib/api/organizations.ts`
- `site/src/lib/api/organizations.test.ts`
- `site/src/lib/api/queries/organizations.ts`
- `site/src/lib/api/queries/organizations.test.ts`
- `site/src/routes/(app)/organizations/+page.svelte`
- `site/src/routes/(app)/organizations/route.test.ts`
- `reports/organization-member-read.md` (this file)

## Tests written (not executed)

- Server OG-10/OG-11: id/name resolution, joined user payload, role
  read-after-write, unknown/foreign/unauthorized 404 uniformity, organization
  plus concrete-member RBAC, and PAT scope/resource ceilings.
- Rust client route contract: typed single-member decoding and exact path.
- CLI mock-server contracts: direct show output with no collection lookup and
  PUT-then-GET role-update output with exactly the expected requests.
- Site API/query contracts and source-level UI contracts: encoded direct read,
  organization/user cache isolation, direct query path, and dialog states and
  invalidation.

No build, compile, test, lint, formatter, live-system, deployment, or generated
file command was run. Validation is still required, including:

- `cargo test -p libredev-server --test orgs_groups`
- `cargo test -p libredev-client --test route_contracts`
- `cargo test -p libredev-cli --test administration`
- the site Vitest suites for `organizations`, organization queries, and the
  organization route, followed by Svelte checking/formatting
- a live-server smoke test of the mounted route and its 404/RBAC behavior

## Exact new-operation handoff for the surface owner

The mounted router change is operation-additive on an existing path:

- path count delta: **+0**
- operation count delta: **+1** (`GET` on
  `/organizations/{organization}/members/{user}`)
- migrations: **none**
- shared DTO registration: **none in this lane**. The server continues to use
  its existing server-local `OrganizationMemberResponse`; the Rust client uses
  the already-existing `types::OrganizationMember`. No OpenAPI schema or
  inventory registration was changed.

The surface owner should verify the final router diff and update the exact
`crates/xtask/src/surface.rs` operation row and any generated OpenAPI/inventory
artifacts only as part of the consolidated surface delta. This lane deliberately
did not edit `crates/xtask/src/surface.rs`, `openapi.json`, generated SDK files,
authorization core, collection-list semantics, or unrelated UI/CLI files.
