# SSH key public query-cache projection — gate 133

Status: implemented in the write-only frontend lane. **No compilation, tests,
formatters, generators, migrations, network access, live-system access, commits,
pushes, or deploys were run.** All test and browser validation remains pending.

## Root cause

The generic API client parses a successful JSON response without knowing the
SSH-key domain contract. Previously, `getGitSshKey` returned that parsed value
directly, so TypeScript's `GitSshKey` interface did not remove a runtime
`private_key` or any other unexpected property before TanStack Query stored the
result. The successful PUT path projected its result only when the page wrote
it to the cache; the initial GET had no equivalent runtime boundary.

The generic client in `site/src/lib/api/client.ts` was not changed.

## Exact projection and cache behavior

- `site/src/lib/api/ssh-keys.ts` now owns one shared runtime projection,
  `publicGitSshKey(value: unknown)`. It accepts only a non-array object and
  constructs a new object containing exactly `user_id`, `public_key`,
  `created_at`, and `updated_at`.
- Every allowed field must be a non-empty string. Both timestamps must also be
  parseable by `Date.parse`. Missing fields, wrong types, empty values, arrays,
  null payloads, and invalid timestamps throw an `Error` naming the fixed field
  contract. The error does not include hostile field values. Malformed public
  data is rejected rather than coerced or silently repaired.
- `private_key`, similarly named private fields, and every other unknown field
  are omitted by construction, including nested unknown objects. Valid public
  strings are preserved verbatim; in particular, the authorized-key line is not
  trimmed or rewritten before display or copying.
- Both `getGitSshKey` and `regenerateGitSshKey` now await `api<unknown>` and
  return only `publicGitSshKey(value)`. Thus neither initial GET data nor a PUT
  result can reach its caller as the raw parsed response.
- The initial query still uses the unchanged key `['git-ssh-keys', 'me']` and
  `retry: false`. Its query function returns the already projected GET result,
  so TanStack stores only that public object.
- `setCurrentGitSshKeyQueryData` in `site/src/lib/api/queries/ssh-keys.ts`
  applies the same projection again at the write boundary, then calls
  `setQueryData` with the unchanged current-key query key. The settings page
  uses this helper only after successful explicit confirmation. This preserves
  defense in depth even if an untrusted value is supplied directly to the write
  helper.
- A malformed GET rejects the query without public data entering the cache. A
  malformed PUT rejects regeneration; the existing confirmation helper keeps
  the dialog open with an honest error, and the page does not perform its cache
  write or announce success.
- Valid rendering, public-key copying, dialog current-public-key display,
  regeneration consequences, and success announcements are unchanged. Cancel
  and Escape still produce zero PUTs; explicit confirmation still produces one
  PUT, with the existing pending/duplicate-submission guard. The former
  confirmation-helper projection import remains as a re-export of the shared
  API function for compatibility.

## Tests written (not executed)

- `site/src/lib/api/ssh-keys.test.ts` now supplies private, unknown, and nested
  canaries in both GET and PUT responses and checks the returned objects. It
  covers malformed payload shapes, invalid timestamps, a malformed PUT error
  that does not echo canaries, explicit-user path encoding, CSRF/PUT wiring,
  and public-key-only clipboard behavior.
- `site/src/lib/api/queries/ssh-keys.test.ts` (new) uses a real TanStack
  `QueryClient`, not a cache mock. It inspects `getQueryData`, every query key,
  and serialized full query state after hostile initial GET and PUT responses.
  It proves private/unknown/nested canaries do not enter cache, valid public
  metadata remains available and copyable from cache, the query key remains
  unchanged, the cache-write helper independently reprojects a hostile value,
  and a malformed GET fails without cached data or canary-bearing state.
- `site/src/routes/(app)/@me/settings/ssh-keys/route.test.ts` still renders the
  route with a private canary and now also pins the valid updated-metadata and
  Copy public key output. Its source contract checks that the page uses the
  projected cache-write helper rather than writing directly.
- `git-ssh-key-regeneration.test.ts` retains the zero-PUT Cancel/Escape cases,
  exactly-one-PUT confirmation, duplicate-pending, failure/retry, dialog
  accessibility, and focus-decision coverage. Its public-output case now calls
  the shared API-boundary projection.

These are tests written only; none were run, and no pass claim is made.

## Files changed

- `site/src/lib/api/ssh-keys.ts`
- `site/src/lib/api/ssh-keys.test.ts`
- `site/src/lib/api/queries/ssh-keys.ts`
- `site/src/lib/api/queries/ssh-keys.test.ts` (new)
- `site/src/routes/(app)/@me/settings/ssh-keys/+page.svelte`
- `site/src/routes/(app)/@me/settings/ssh-keys/git-ssh-key-regeneration.ts`
- `site/src/routes/(app)/@me/settings/ssh-keys/git-ssh-key-regeneration.test.ts`
- `site/src/routes/(app)/@me/settings/ssh-keys/route.test.ts`
- `reports/ssh-key-public-cache-projection.md` (new)

No generic API client, other Svelte route, Rust file, generated file, ledger,
`FEATURES_IMPLEMENTED.md`, or `continue.md` was edited.

## Required later validation

Run the focused tests and static checks in a validation lane, including:

```sh
pnpm --dir site check
pnpm --dir site test -- "src/lib/api/ssh-keys.test.ts" "src/lib/api/queries/ssh-keys.test.ts" "src/routes/(app)/@me/settings/ssh-keys"
pnpm --dir site lint
pnpm --dir site format:check
```

Also validate against the real API contract and inspect browser query-cache
contents after GET and confirmed PUT. Browser keyboard-only and screen-reader
validation remains later work: open, Cancel, Escape, Tab/Shift+Tab wrapping,
focus return, pending duplicate clicks, failed PUT retry, success/error
announcements, and verification that private or unknown material appears in
neither the DOM nor cache.
