# Provisioner key ↔ daemon association lane

## Scope and audit contract

Implemented the dashboard-only workflow from the provisioner key/PAT audit in
`reports/provisioner-key-pat-authorization.md`. The existing authorized
`GET /provisioners` and `GET /provisioners/keys` queries are joined in Svelte by
`(organization_id, key_id)`; no server route, Rust endpoint, generated type, or
OpenAPI surface was changed.

The server represents PSK and session-token daemons with a nil UUID on the
wire. The UI also recognizes namespaced `psk:`/`session:` identities defensively,
but never exposes the raw session identity.

## Exact UI behavior

### Daemon inventory (`site/src/routes/(app)/provisioners/+page.svelte`)

- Each daemon row has a **Key** column. A readable, same-organization key name
  is shown as a link to the existing keys inventory anchor.
- Nil/empty identities show **PSK/session identity (no key)**. Namespaced PSK
  and session identities show their respective non-key identity labels.
- A scoped key omitted by row-level RBAC, organization filtering, or a failed
  key query shows **Key name unavailable**; no key id or name is inferred from
  another organization.
- Initial key-name loading and failure have explicit states. Cached key names
  remain usable during a background refresh failure, with a retry alert.
- Daemon loading, error, unavailable, empty, and stale-row states remain
  handled by the existing inventory `QueryState` flow.

### Key inventory (`site/src/routes/(app)/provisioners/keys/+page.svelte`)

- Each key row shows the number and linked names of **active** visible daemons.
  Active means `idle` or `busy`; offline and unknown-status rows are not counted
  as active.
- Offline/unknown associated rows are still retained in the association and
  revocation-impact data. A key with only such rows is not called unused.
- A key with no visible associated daemon rows is labeled **Unused in visible
  inventory**. This deliberately does not claim that RBAC-hidden daemons do not
  exist. Counts, names, unused labels, and impact lists use only rows returned
  by the authorized daemon query.
- Key and daemon query loading/error/empty states remain distinct. A stale
  daemon inventory is identified as stale when a refresh fails.

### Revocation confirmation

- Revoke now opens an accessible dialog instead of a plain `window.confirm`.
- The dialog lists every visible daemon associated with the selected key,
  sorted by name/id, with its status and a link to its daemon inventory anchor.
  Offline daemons are included because they must not reconnect with the revoked
  credential.
- If the inventory has not loaded or failed without cached data, confirmation
  is disabled and a retry action is offered. If cached data exists but refresh
  failed, the dialog warns that the impact list may be incomplete.
- With no visible associations, the dialog explicitly warns that role-filtered
  daemons may still exist.
- Successful revocation invalidates both the key and daemon queries so the two
  views refresh together.

## Security and isolation

- Joins require both key id and organization id to match.
- Only key rows returned by the existing per-row-RBAC key query can supply a
  readable name. Missing rows never fall back to another organization's key.
- Daemon names and links in key rows and revocation confirmation come only from
  the existing per-row-RBAC daemon query.
- No shared server projection was necessary for this lane. A future complete
  cross-page association projection, if required, should be designed separately
  rather than expanding this UI-only change.

## Regression coverage

`site/src/lib/provisioner-associations.test.ts` covers:

- multiple keys and multiple daemons;
- unused keys and offline-only associations;
- nil, empty, PSK, session, and null identities;
- cross-organization hiding and restricted-PAT/key-list filtering;
- key-query loading/error states;
- exact revocation-impact membership, including offline rows and exclusion of
  other keys/organizations;
- stable daemon/key link anchors.

## Verification (2026-12-23)

Passed from `site/`:

- `pnpm exec vitest run src/lib/provisioner-associations.test.ts src/lib/provisioner-state.test.ts src/lib/api/provisioners.test.ts src/lib/api/directories.test.ts` — **4 files, 38 tests passed**.
- `pnpm check` — **0 errors**; 40 warnings in 18 files, all outside the owned
  files (existing deprecation warnings).
- Focused `pnpm exec eslint` on both pages and both association helper/test
  files — **passed**.
- Focused `pnpm exec prettier --check` on the same four files and this report —
  **passed**.

From the repository root:

- `git diff --check` on both owned Svelte pages — **passed**.
- `git diff --no-index --check` on the three new helper/test/report files — **no
  whitespace diagnostics** (the expected new-file diff exit status was handled).

No live systems were accessed, and no commit, push, or deployment was performed.
