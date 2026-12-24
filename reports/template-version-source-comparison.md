# Template version source comparison

## Implementation

- Added the typed client module `crates/libredev-client/src/template_version_compare.rs` and registered it from `crates/libredev-client/src/lib.rs`.
  - `previous_template_version` returns `Option<TemplateVersion>` for the immediate predecessor.
  - The async client method loads the current version through its owning-template route and selects from that template's version list.
  - `compare_template_version_sources` reads exactly the previous and current retained-source replies through the existing nested `/templates/{template_id}/versions/{version_id}/source` endpoint. No new `/previous` route or OpenAPI surface was added.
  - The comparison reply's `Debug` output includes ids and file counts but redacts source contents.
- Predecessor selection filters out rows from other templates and sorts by `created_at`, then `name`, ascending. This mirrors the actual PostgreSQL query at `crates/libredev-server/src/templates/store.rs:1441-1451` (`ORDER BY v.created_at, v.name`), rather than relying on the older newest-first documentation. The first version, an unknown current version, and a cross-template current version have no predecessor.
- The site implementation uses the same client-side ordering in `site/src/lib/template-version-compare.ts`. The version page defaults to the immediate predecessor and offers a selector for all earlier versions. Both sides are fetched independently with `templateVersionSourceQueryOptions`, keyed by template and version id.
- Added the reusable accessible comparison component `site/src/lib/components/template-version-compare.svelte` and wired it into:
  - `site/src/routes/(app)/templates/[name]/versions/[num]/+page.svelte` as a Compare source tab.
  - `site/src/routes/(app)/templates/[name]/versions/[num]/edit/+page.svelte` using the edit page's current-source query.
- The component includes loading, first-version/no-predecessor, general error, and 401/403 permission states. Its diff uses a captioned table, previous/current line numbers, column headers, and screen-reader change labels in addition to visual markers.
- Source display redacts likely sensitive assignments and complete private-key blocks on each side of the diff. This is display-only defense in depth; the retained-source endpoint remains the manage-permission authorization boundary.
- Existing `TemplateCleanupPanel` behavior and the other version-page details, resources, logs, dry-run, archive, and edit additions were preserved. No unrelated version cleanup logic was changed.

## Tests written (not executed)

- `crates/libredev-client/src/template_version_compare.rs`: first version, created-at/name ordering ties, cross-template isolation, exact previous/current source paths, and debug redaction.
- `site/src/lib/template-version-compare.test.ts`: first version, ordering ties, cross-template isolation, sensitive assignments, private-key headers and bodies, and line-numbered diff data.
- `site/src/lib/components/template-version-compare.test.ts`: accessible diff presentation, redaction, loading, no-predecessor, error, and permission states.
- `site/src/lib/api/templates.test.ts`: exact nested previous/current source requests.
- `site/src/lib/api/queries/templates.test.ts`: independent previous/current query keys, exact requests, and disabled states.
- `site/src/routes/(app)/templates/[name]/versions/[num]/route.test.ts`: comparison tab wiring, edit-page reuse, and preservation of the cleanup panel and resources tab.

## Files changed in this continuation

- `crates/libredev-client/src/template_version_compare.rs` — made the selected predecessor clone explicitly owned.
- `site/src/lib/template-version-compare.ts` — redacted complete private-key blocks independently for previous and current display lines.
- `site/src/lib/template-version-compare.test.ts` — added private-key body redaction coverage.
- `site/src/lib/api/queries/templates.test.ts` — added exact source-query and disabled-state coverage.
- `reports/template-version-source-comparison.md` — this report.

The other implementation files listed above were already present in the shared working tree and were audited/preserved rather than wholesale rewritten.

## Validation still required

No build, compile, test, formatting, or other validation command was run because this pass was write-only. Before merging, run the targeted Rust client tests, the site Vitest tests, Svelte/TypeScript checking, and formatting checks. In particular, verify the new private-key redaction test and the query contract tests; they have not been executed.
