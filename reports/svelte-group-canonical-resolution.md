# Svelte group canonical resolution

## Intent and reference behavior

The group detail and settings routes previously used `find()` across both
`name` and `display_name`. That made list order and non-unique display names
able to select the wrong row, after which settings could mutate that row's ID.

This lane implements the frontend correction independently, using the behavioral
reference in Coder's organization-and-canonical-name group lookup and its
case-insensitive SQL lookup. It also respects the reference display-name
migration's contract: display names are human-friendly aliases and are not
required to be unique. Canonical group names remain unique per organization;
the frontend nevertheless fails closed if an inconsistent scoped result contains
more than one case-insensitive match. The Coder enterprise license file was
treated as a usage restriction; only the requested high-level lookup behavior
was consulted, and no enterprise source or license notices were copied or modified.

No server, CLI/client, template, migration, generated type, OpenAPI, or
authorization-core files are changed by this lane.

## Implementation

- `site/src/lib/group-admin.ts`
  - Added `resolveGroupName`, which requires an organization ID and exactly one
    case-insensitive canonical `name` match. It never reads `display_name`.
  - Added explicit `found`, `not-found`, and `ambiguous` resolution outcomes.
  - Added `groupMutationTarget`, which returns a row only for a verified found
    resolution and optionally rejects a stale expected organization/group ID.
  - Added `withGroupOrganization`, which carries `?organization=` on links,
    preserves existing query/hash values, and replaces a stale organization
    value during organization switching.
- `site/src/routes/(app)/groups/[name]/+page.svelte`
  - Replaced first-match name/display-name lookup with the strict resolver.
  - Group settings and member-management links retain the resolved group's
    organization ID.
  - Added accessible loading, not-found, and ambiguous states; ambiguous results
    never select a row. While an organization slug is being canonicalized, the
    group query is disabled and a loading state is shown instead of a false
    not-found result.
- `site/src/routes/(app)/groups/[name]/settings/+page.svelte`
  - Uses the same strict resolver and verified group ID for identity, quota,
    membership, and delete mutations.
  - Revalidates the expected row immediately before membership replacement,
    including after the asynchronous user lookup, and pins/revalidates the
    delete confirmation target across navigation or organization switches.
  - Preserves organization identity on back links, rename navigation, and delete
    navigation.
  - Added accessible not-found and ambiguous states with mutation controls
    absent/disabled.
- `site/src/routes/(app)/groups/+page.svelte` and
  `site/src/routes/(app)/groups/new/+page.svelte`
  - Carry the active organization into group creation and preserve the created
    row's organization on the post-create detail redirect; cancel navigation
    retains the selected organization too.
- `site/src/lib/api/directories.test.ts`
  - Added direct ID-route coverage for identity, membership, and delete calls;
    the production API and server routes were not changed.

The existing group list/detail/member query keys already include organization
identity (and detail/member keys also include group ID), so no shared query-key
change was needed. Display-name values remain available for display and any
search UI may use them as aliases; they are not route identifiers and no alias
fallback was added.

## Tests added (not executed in this write-only lane)

- `site/src/lib/group-admin.test.ts`
  - Duplicate display names and display-name/canonical-name collisions.
  - Case-insensitive canonical matching and case-variant duplicate ambiguity.
  - Same canonical name in two organizations and organization switching.
  - Missing organization/name handling.
  - Verified ID retention and stale-target rejection.
  - No identity, quota, membership, or delete mutation callback for an ambiguous
    resolution.
  - Organization query preservation, encoding, and stale-override replacement.
- `site/src/routes/(app)/groups/[name]/route.test.ts`
  - Source contracts for strict resolution, organization-aware links, and
    accessible missing/ambiguous states.
- `site/src/routes/(app)/groups/[name]/settings/route.test.ts`
  - Source contracts for strict resolution, verified-target guards on every
    mutation, organization-preserving navigation, and accessible states.
- `site/src/routes/(app)/groups/route.test.ts`
  - Source contracts for organization-preserving create, cancel, and post-create
    detail navigation.

## Shared-module handoff

`site/src/lib/group-admin.ts` is the shared pure helper module consumed by both
owned pages. It has no `$app` imports and can be unit-tested without a Svelte
component runtime. Other group lanes should reuse `resolveGroupName` and
`groupMutationTarget` rather than introducing another name/display-name lookup.
`site/src/lib/api/queries/directories.ts` was not changed; its existing
organization-scoped keys are the cache handoff contract.

## Required later validation

Compilation and tests were intentionally **not** run in this write-only lane.
Before merging, run:

- `pnpm -C site check`
- `pnpm -C site test`
- `pnpm -C site lint`
- `pnpm -C site format` (or `pnpm -C site format --check` for a non-writing check)
- the focused group navigation/mutation contract tests, including
  `src/lib/group-admin.test.ts`, `src/lib/api/directories.test.ts`, and the three
  group route test files listed above.

In particular, exercise alias collisions, case variants, two organizations with
the same canonical name, organization switching, deep-link preservation, and
confirm that missing/ambiguous resolution emits no identity, quota, membership,
or delete request.
