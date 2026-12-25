# Users directory terminal cursor

## Cursor contract

`GET /users` returns `{ items, next_cursor }`. In `crates/libredev-server/src/backfill/users.rs:460-473`, the server fetches `limit + 1` rows as a has-more probe, returns at most `limit` items, and sets `next_cursor` to the last returned row's simple-hex id only when another row exists. Otherwise Rust returns `None`, serialized as JSON `null`.

The client contract is therefore:

- Replay a non-null `next_cursor` verbatim as the next request's `after` value.
- While no older page has been loaded, the first page owns the cursor.
- Once any older page exists, only the last older page owns the cursor. Its `null` cursor is terminal and must never fall back to the first page's cursor.
- A terminal page produces no further request and no **Load more** control.
- A repeated non-null cursor, including an A → B → A cycle, is a server anomaly. The route stops pagination, shows an honest alert that the directory may be incomplete, does not append the anomalous page, and hides **Load more**. It does not silently deduplicate ids or hide the anomaly.

## Edits

- `site/src/routes/(app)/users/+page.svelte`
  - Added the length-aware oldest-cursor selection used by the route, matching the provisioner-jobs terminal-cursor semantics without editing that sibling page.
  - Added a page-module pagination helper used by both the route and its route tests. It returns `terminal` without fetching when the owning cursor is null and `repeated-cursor` before an anomalous page can be appended.
  - Added repeated-cursor state, a visible `role="alert"` error, and request/control guards. Changing search or status resets older pages and the pagination error.
  - Preserved the existing retryable request-failure UX: the first page and already loaded rows remain, and **Load more** stays available after an ordinary request exception.
- `site/src/routes/(app)/users/route.test.ts`
  - Added written-but-unrun pagination regressions using the same exported page-module helpers as the route, with mocked page fetches and source wiring assertions for the request guard, control, and alert.
- `reports/users-directory-terminal-cursor.md`
  - Added this report.

No id deduplication was added: the terminal fix prevents the original duplicate append, while repeated cursors remain explicit failures rather than being concealed.

## Tests written but not run

The users route suite now contains cases for:

1. First page `cursor-a`, second page `next_cursor: null`: the next cursor is null, a third helper call returns `terminal` without another fetch, the route's control condition is pinned, and appended ids remain unique.
2. First-page-only behavior: page one's cursor is used only while `olderPages` is empty, the last older page takes over afterward, and a null first-page cursor performs no fetch.
3. A → B → A: the cycle returns `repeated-cursor`, the anomalous page is not appended, and the route's visible error plus stopped request/control wiring is pinned.
4. Normal A → B → null pagination: rows append in order without duplicates and the final cursor is terminal.

Per the gate restrictions, no project tests, Svelte/Rust checks, builds, compilation, formatters, generators, or package commands were run. Only read-only diff/status inspection and `git diff --check` were used for static review.

## Later site validation

From `site/`, run the focused route suite and Svelte/TypeScript validation when permitted:

```sh
pnpm exec vitest run 'src/routes/(app)/users/route.test.ts'
pnpm exec svelte-check --tsconfig ./tsconfig.json
```

Also manually verify in the site that a two-page directory stops after page two with no **Load more** button or repeated rows, and that ordinary three-page append behavior remains ordered. These validation steps remain pending; no success is claimed here.
