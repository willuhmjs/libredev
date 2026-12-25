# Gate 164 — workspace-creation external-auth requirements

**Status: WRITE ONLY / VALIDATION PENDING / NOT CLEARED.** This lane edited only the workspace-creation external-auth workflow, its focused tests, the template-status zero-provider fallback, and this report. No cargo, rustc, pnpm, test, build, compilation, generator, formatter, migration, network, or live-system command was run. No commit, push, deploy, or OpenAPI/SDK generation was performed. Every test below is **written but not run**.

## Exact client contract

### Versioned self-only status read

`templateExternalAuthQueryOptions(versionId, enabled, refetchInterval)` in `site/src/lib/api/queries/external-auth.ts` now exposes an opt-in `number | false` refetch interval. Its existing wire and cache contract remains:

- `GET /api/v1/templateversions/{versionId}/external-auth` (the server also mounts `/api/v1/versions/{versionId}/external-auth`).
- Cache key: `['external-auth', 'template', versionId]`.
- `staleTime: 30_000`, `retry: 0`; polling is off by default.
- The key and request contain **no owner username or owner ID**. The endpoint always projects the session user's own links.

Both creation pages pass `buildVersionId`, meaning the resolved active version for an unpinned create or the exact pinned version for a pinned create. They do not key the panel from the template name, the raw picker value alone, or a different version's parameters.

### Requirement and creation readiness

The shared `workspace-creation-external-auth.svelte` panel renders required and optional rows with loading, refresh, error/retry, empty, connected, unconfigured, and reconnect states. For self-service creation:

| Resolved row state | Creation effect |
| --- | --- |
| No rows (`[]`) | Ready; this includes the new zero-provider server fallback. |
| Optional row, whether configured/authenticated or not | Does not block. |
| Required, `configured:false` | Blocks; shows the administrator/action message and no authorization link. |
| Required, `configured:true`, `authenticated:false` | Blocks; shows a descriptive Connect/Reconnect link. |
| Every required row `configured:true && authenticated:true` | Ready. |
| Status pending, refreshing, or errored | Not resolved/ready; self-service submit and automatic confirmation fail closed. |

The ordinary `/workspaces/new` submit button and submit handler both use this readiness. The per-template manual form does the same. Existing explicit form submission remains the only ordinary mutation entry point.

Automatic creation additionally requires `externalAuthResolved && externalAuthReady` in both `automaticReady` and the mutation-side `createWorkspace` guard. Callback/refetch activity clears those gates. The existing **Confirm and create** button remains mandatory; neither status loading, polling, parameter evaluation, nor an OAuth callback creates a workspace. **Review and edit instead** remains the fallback when automatic readiness cannot be resolved.

### Delegated creation boundary

Delegated mode disables the status query and renders an explanation that the target owner must connect every required provider in their own session. It never displays the caller's `authenticated` bit as the target owner's status and never adds a cross-user status parameter.

Because the target owner's links are intentionally unknowable through this self-only API:

- automatic delegated confirmation remains unavailable;
- explicit **manual** delegated submission remains on the pre-existing owner-scoped, server-checked path rather than claiming client-side target readiness.

Changing version, target owner, or self/delegated mode changes a local context key, remounts the panel, clears ready/resolved keys, and resets callback/polling state. The owner is present only in this local reset key, never in the status query.

### Authorization return, callback, and polling

Authorization anchors call the existing `authorizeRedirectUrl(requirement.id, returnPath)`. `workspaceExternalAuthReturnPath` keeps a single-slash, same-origin form path and safe organization/template/destination parameters, while removing callback markers, OAuth `code`/`state`, fragments, and credential-shaped query keys. Automatic mode remains automatic **confirmation**, not automatic mutation, after return.

`parseCallbackParams` handles the existing `linked`, `denied`, and `error` markers. A callback clears readiness and refetches the exact version once; an already in-flight initial request satisfies that refetch. Unready self-service responses use a 2,000 ms interval with at most five resolved checks (the initial response plus at most four interval refetches), then stop and offer **Check again**. Ready and delegated states do not poll. This is an attempt-bounded poller, not a claim of a network-request deadline.

## Exact server contract

`crates/libredev-server/src/external_auth/handlers.rs` changes only `template_status` and adds its private fallback/projection helpers.

1. The existing `read` scope check, UUID parsing, `authorize_template` organization/template visibility check, PAT resource-scope intersection, and no-store layer still run before either projection.
2. With a nonempty provider map, the existing `ExternalAuthService::template_status(auth.user.id, version_id)` path is unchanged.
3. With `external_auth = None` **or an explicitly empty provider map**, only this template-status route reads `external_auth_providers` from the same authorized, non-deleted template/version identity join:
   - no declared requirements returns HTTP 200 with `[]`;
   - each declared but unavailable provider returns the existing missing-provider projection: `type:"unknown"`, the requirement ID as `display_name`, empty icon and `authenticate_url`, `authenticated:false`, `configured:false`, the original `optional` value, `expires_at:null`, and the existing administrator-oriented `validate_error`.
4. Provider ID validation and malformed/missing-row error behavior remain fail closed. The fallback performs only a SELECT and returns no credential material.
5. `service()` and every non-status route are unchanged. Personal list, provider status, authorize/callback, unlink, device, and token routes retain their intentional 503 when no service exists. `boot.rs`, enqueue/provisioner enforcement, and `service.rs` were not edited.

## Files edited

- `site/src/lib/api/queries/external-auth.ts` — opt-in polling option; version-only/self-only query contract documented.
- `site/src/lib/workspace-creation.ts` — readiness, local version/owner context, bounded-poll transition, credential-name sharing, and safe return-path helpers.
- `site/src/lib/components/workspace-creation-external-auth.svelte` — new shared accessible panel, query/callback/poll lifecycle, and delegated explanation.
- `site/src/routes/(app)/workspaces/new/+page.svelte` — actual-build-version panel and self-service submit gate.
- `site/src/routes/(app)/templates/[name]/new-workspace/+page.svelte` — panel in manual and automatic-confirmation branches, automatic/mutation gates, reset wiring, and shared credential-name helper.
- `crates/libredev-server/src/external_auth/handlers.rs` — template-status-specific zero-provider fallback.
- Focused client/server tests listed below.
- `reports/workspace-creation-external-auth.md` — this report.

No generated, Cargo, migration, boot, enqueue, provisioner, ledger, feature-list, continuation, or unrelated route file was edited by this lane.

## Tests written but NOT run

### Executable pure helper and query-option Vitest coverage

`site/src/lib/workspace-creation.test.ts` adds:

- `requires both configured and authenticated for every non-optional row`
- `does not block on optional providers, including an unconfigured optional row`
- `never lends the caller authentication to a delegated target owner`
- `changes the local reset key for exact version and owner changes`
- `bounds automatic polling and stops for ready or delegated states`
- `keeps safe form identity while stripping callbacks and credential-shaped values`

`site/src/lib/api/queries/external-auth.test.ts` (new) adds:

- `keys only by the exact build version and never accepts a target owner`
- `supports disabled delegated reads and explicit bounded polling intervals`
- `fetches the exact immutable version status projection`

### Svelte source-contract coverage (not rendered interaction tests)

`site/src/lib/components/workspace-creation-external-auth.test.ts` (new) adds:

- `renders accessible loading, error, empty, row, and authorization-link states`
- `refetches after callbacks and stops bounded polling with a manual retry`
- `resets readiness by version/owner and keeps delegated status self-only`

`site/src/routes/(app)/workspaces/new/route.test.ts` (new) adds:

- `keys the shared panel by the actual build version and current owner`
- `fails self-service submit closed while preserving explicit delegated server checks`
- `keeps creation behind the existing explicit form submission`

`site/src/routes/(app)/templates/[name]/new-workspace/route.test.ts` adds:

- `gates automatic consent on resolved requirements for the actual build version`
- `resets external-auth state across version, owner, and destination identity changes`
- `keeps delegated manual creation server-checked without enabling automatic creation`

The existing explicit-consent and destination-security contracts remain in that file; no mutation effect was added.

These Svelte tests inspect the actual page/component source. They do **not** mount TanStack Query, click links, advance browser timers, announce to a screen reader, or prove compiled Svelte behavior.

### Server route/PostgreSQL coverage

`crates/libredev-server/src/external_auth/tests.rs` extends and renames the focused real-PostgreSQL test to:

- `pg_template_status_enforces_scope_and_zero_provider_fallback`

In addition to the existing PAT/resource/organization assertions, it now writes coverage for:

- zero service plus no requirements returning 200 `[]` and `no-store`;
- zero service plus required/optional missing IDs returning `configured:false`, `authenticated:false`, empty `authenticate_url`, and preserved `optional` values;
- an explicitly constructed empty provider map returning the same fallback;
- personal list, provider status, and authorize remaining 503 with no service.

It was not executed and no PostgreSQL instance or migration was contacted. Its existing test-database skip behavior remains.

## Surface and validation handoffs

1. **Svelte/browser validation:** compile and mount both pages; exercise required configured/unconfigured, authenticated/unauthenticated, optional, empty, pending, and error responses. Verify keyboard names/focus and screen-reader alerts/statuses. Switch pinned/active versions and self/delegated owners while a request is in flight to prove stale readiness cannot reopen submit.
2. **OAuth/polling validation:** complete linked, denied, and error callbacks on both routes; confirm the return preserves organization/template identity but no code/state/credential-shaped values, refetches the exact version, and still requires explicit creation consent. Use controlled time/transport to verify the five-check ceiling, retry, and hung/error behavior; the attempt bound is not a socket timeout.
3. **Delegated validation:** confirm no target-owner status request occurs, automatic confirmation stays disabled, the target-owner explanation is understandable, and manual owner-scoped creation still reaches the unchanged server enforcement without exposing one user's links to another.
4. **Server validation:** run the focused external-auth PostgreSQL test with its normal test-database provisioning, then the external-auth suite. Verify both mounted template-status aliases, restricted PAT/organization denial, zero-service and empty-map responses, and unchanged non-status 503s.
5. **Surface review:** no HTTP route or DTO shape changed, and no generated/OpenAPI/SDK file was edited. A surface owner should confirm whether the zero-provider behavioral note needs separate public documentation; this lane did not regenerate specifications or SDKs.
6. **Enforcement review:** existing provider authorization and enqueue/provisioner enforcement remain the authoritative mutation/build gates. This lane added pre-submission visibility and fail-closed self/automatic readiness, not a replacement for those checks.
