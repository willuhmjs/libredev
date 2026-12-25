# Gate 104 — Svelte live-inbox watching

## Scope and contract

Implemented the frontend consumer for the already-mounted LibreDev SSE route:

- Server route: `GET /api/v1/notifications/stream` (`/notifications/stream` relative to `/api/v1`).
- Frames use the normal SSE `message` event, an `id:` notification cursor, and JSON inbox-row data.
- The payload does **not** contain `unread_count`; the client never derives a count from frame data.
- No Rust route, Coder watch filter, WebSocket consumer, generated SDK/type, or OpenAPI surface was changed.

## Implementation

### Follower and invalidation

Added `site/src/lib/api/queries/notification-follow.ts` using the existing resilient `openEventStream` client.

- One reference-counted singleton follower is shared by callers; the authenticated `(app)` layout owns the only mount.
- `persistCursor: true` provides `Last-Event-ID` resume across reconnects and reloads.
- Every notification frame and terminal `resync` invalidates `notificationKeys.all`.
- The active unread query is explicitly refetched after family invalidation. `cancelRefetch: false` lets TanStack share the in-flight request rather than issuing a duplicate unread request.
- The last layout cleanup closes the transport. Logout also stops immediately and removes the persisted notification cursor so a later user cannot inherit it.
- Status is notification-specific, so an unrelated live workspace stream cannot make a degraded inbox stream appear live.

### REST fallback and projections

- Added a 30-second REST backup/refetch interval to the inbox first/older-page query, unread-count query, and shell inbox projection.
- The shell exposes an accessible `role="status"` notification indicator with honest `Inbox live`, reconnecting/REST-polling, and REST-polling labels.
- Inbox older pages now use `createQueries` under `notificationKeys.all`, so live and local read-state invalidation refresh them as well as the first page.
- Rows are deduplicated by id with the newest first-page projection winning; existing filters, manual Load older behavior, read mutations, and query/empty/error states remain in place.

## Tests

`site/src/lib/api/queries/notification-follow.test.ts` contains 11 focused tests:

1. Frame invalidation of `notificationKeys.all` and explicit unread refetch.
2. Real `/notifications/unread` REST refetch through `notificationsUnreadCountQueryOptions`, with duplicate-request prevention.
3. Resync invalidation and cursor-free resubscription.
4. Persisted cursor resume on the first connection.
5. Reconnect after a dropped stream with `Last-Event-ID`.
6. Exactly-one follower across multiple consumers and last-cleanup teardown.
7. Unmount cleanup/logout teardown, abort, and logout cursor clearing.
8. Unavailable-route polling status, honest labels, and REST interval contracts.
9. Layout/logout and accessible-status Svelte source contracts.
10. Pure newest-row-wins deduplication unit test.
11. Query-backed older-page source contract.

The transport tests use mocked `fetch` and in-memory `ReadableStream` SSE frames. The two Svelte wiring tests are **source contracts**, not rendered-browser tests. No real browser, cookie-authenticated session, live SSE/WebSocket server, or real polling timer was exercised; those remain browser/network proof items for a later integration run.

## Commands and results

### Requested checks

- `pnpm --dir site check` — **FAIL before type checking**. SvelteKit rejects the existing tracked file `src/routes/(auth)/external-auth/[provider]/+page.test.ts` because `+`-prefixed route files are reserved.
- `pnpm --dir site test -- src/lib/api/queries/notification-follow.test.ts` — **FAIL at the same `svelte-kit sync` manifest error; no tests ran through this script**.
- `pnpm --dir site lint` — **FAIL** on pre-existing repository lint issues: 38 errors and 3 warnings in unrelated files. No task-owned file remains in the final lint output.
- `pnpm --dir site format:check` — **FAIL** on pre-existing formatting issues in 95 unrelated files. No task-owned file is listed.

### Focused and diagnostic checks

- `pnpm --dir site exec vitest run src/lib/api/queries/notification-follow.test.ts` — **PASS**: 1 file, 11 tests.
- `pnpm --dir site exec vitest run src/lib/api/notifications.test.ts src/lib/api/stream.test.ts` — **PASS**: 2 files, 33 tests.
- `pnpm --dir site exec svelte-check --tsconfig ./tsconfig.json` — **FAIL** on the repository's existing diagnostics (95 errors and 50 warnings in 34 files). The output contains no errors in the new follower/test, layout, shell, or changed query modules; the changed inbox page has only its existing deprecated-`{@const}` warnings.
- Targeted ESLint over all seven changed source/test files — **PASS**.
- Targeted Prettier check over all seven changed source/test files — **PASS**.

The full check/test scripts are blocked by the unrelated reserved route test file; it was not modified because it belongs to another active lane.

## Files changed

- `site/src/lib/api/queries/notification-follow.ts` (new)
- `site/src/lib/api/queries/notification-follow.test.ts` (new)
- `site/src/lib/api/queries/notifications.ts`
- `site/src/lib/api/queries/directories.ts`
- `site/src/routes/(app)/+layout.svelte`
- `site/src/lib/components/app-shell.svelte`
- `site/src/routes/(app)/notifications/+page.svelte`
- `reports/svelte-live-inbox-watching.md`

No commit, push, deploy, live-system access, OpenAPI/SDK regeneration, or server/Rust client route edit was performed.
