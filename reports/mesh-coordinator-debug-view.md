# Mesh coordinator debug view (gate 110)

## Status

Write-only implementation. No compiler, build, test runner, formatter, generator,
migration, commit, push, deployment, or live-system command was run. The new
server, mesh, client, and Svelte tests are written but remain unexecuted.

The Coder reference was used only for the requested behavioral boundary: the
debug tree requires a read grant and exposes a coordinator page. This lane does
not copy Coder's HTML implementation or any enterprise implementation. It uses
a LibreDev-owned JSON DTO and Svelte view, consistent with the repository's
LICENSE terms.

## Route and authorization

- Added exactly one route: `GET /api/v1/debug/coordinator`, mounted by
  `router::debug_routes()` through the new focused
  `crates/libredev-server/src/debug/coordinator.rs` module.
- The handler takes the existing `Authorizer` extractor and calls
  `require(Action::Read, Resource::new("deployment"))`. This is the same
  site-scoped deployment-read pattern used by deployment health/profile reads
  and administrator OIDC claim inspection.
- `Authorizer::from_context` attaches `auth.authorization_scope()` to the actor,
  so role grants and PAT/session credential scopes are intersected by the
  existing authorization engine. No `debug_info:read`, new resource, or new
  credential scope was introduced.
- Authentication and RBAC run before the mesh enabled/wired checks. Anonymous
  callers therefore receive the normal 401 `UNAUTHENTICATED` envelope and
  authenticated non-administrators receive the canonical 403 `FORBIDDEN`
  envelope without learning coordinator existence or availability.
- The route is read-only. It does not attach the deferred relay server, mint a
  relay token, or add any reconnecting-PTY signed-token route.

## Availability and caching

- A wired coordinator with no nodes or tunnels returns `200` with
  `{"nodes":[],"tunnels":[]}`. This is an available empty mesh.
- `mesh.enable == false` returns `503 UNAVAILABLE` with the stable message
  `Mesh coordinator is unavailable.` and detail
  `mesh coordination is disabled`.
- An enabled mesh without a connected coordinator returns the same stable 503
  message and code, with detail `the mesh coordinator is not connected`.
  Neither case is converted into an empty success.
- A route-level response layer sets `Cache-Control: no-store` on success and
  error responses, including authentication, authorization, and availability
  failures.

## Snapshot and DTO contract

`Coordinator::sanitized_snapshot()` is additive and takes one state lock. It
returns sorted node and tunnel rows without cloning or serializing `pb::Node`.
It does not mutate the coordinator state machine.

Each node contains only:

- `node_id` (UUID string);
- `status`: `live` or `lost` (the shared wire enum also has the standard
  `unknown` decode fallback for forward compatibility);
- `endpoints`: sanitized presentation strings.

Each tunnel contains only `source_node_id` and `destination_node_id`. These are
authorized coordination pairs, not a claim that bytes are actively flowing.
Session nonces, connection/resume state, node public keys, mesh addresses,
sequence numbers, relay metadata, tokens, and credentials are not projected.

Endpoint presentation is fail-closed:

- direct endpoints must be a hostname/IP and numeric port, with bracketed IPv6;
- URL endpoints are reduced to `scheme://authority`;
- userinfo, paths, queries, and fragments are discarded;
- ambiguous, oversized, control-bearing, or otherwise unsafe values become
  `[redacted]`.

The closed serde DTOs use `deny_unknown_fields`, so an unexpected nonce/key/
credential field is rejected rather than silently entering a client contract.
`CoordinatorDebugNode`'s custom `Debug` implementation records only the
endpoint count, never endpoint values.

Example successful wire body:

```json
{
  "nodes": [
    {
      "node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7",
      "status": "live",
      "endpoints": ["127.0.0.1:51820", "https://mesh.example:443"]
    }
  ],
  "tunnels": [
    {
      "source_node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7",
      "destination_node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8"
    }
  ]
}
```

## Client and browser surface

- Added `Client::coordinator_debug_snapshot()` in the existing
  `crates/libredev-client/src/deployment.rs`; no `client/lib.rs` registration
  edit was made. It calls `GET /debug/coordinator` and preserves API error
  envelopes, including 503.
- Added manually maintained browser types in
  `site/src/lib/api/coordinator.ts`; `types.gen.ts` was not edited.
- Added `site/src/lib/api/queries/coordinator.ts` with a fixed query key,
  disabled-query support, and no automatic retries so 403/503 states remain
  visible.
- Added the read-only page at
  `site/src/routes/(app)/monitoring/coordinator/+page.svelte` and linked it from
  Monitoring. It has loading, generic error, forbidden, unavailable, available
  empty, and populated states. Tables have captions, status/error regions use
  appropriate ARIA roles, and endpoint display has a second redaction pass.

## Tests written (not run)

- Mesh unit tests cover live/lost nodes, authorized pairs, deterministic
  ordering, empty snapshots, endpoint redaction, and exclusion of key material,
  nonces, tokens, credentials, paths, queries, and fragments.
- Server mounted-route tests cover anonymous 401, non-admin 403 before disabled
  existence checks, deployment-owner success, disabled 503, unwired 503, empty
  success, and `no-store` on responses.
- Rust client tests cover the exact GET path, live/lost wire decoding, 503
  envelopes, closed-field rejection, and credential-free `Debug` output.
- Svelte/API tests cover the exact browser route, query options, defensive
  endpoint redaction, accessible loading/error/empty/unavailable/forbidden
  states, populated nodes/tunnels, and the Monitoring link.

## Surface handoffs and later validation

Expected route surface delta is **+1 path / +1 GET operation**. The new DTOs
derive `ToSchema` when the `utoipa` feature is enabled, but schema registration
was deliberately not edited because this lane does not own the OpenAPI surface
or inventory. The final handler/registry/machine drift probe must confirm the
exact delta.

Surface-owner handoffs after consolidated clearance:

1. Register the coordinator operation and any desired view schemas in the
   OpenAPI source of truth; regenerate OpenAPI/SDK artifacts only through the
   owning workflow.
2. Regenerate browser SDK types if required; the manual coordinator types in
   this lane intentionally do not modify `types.gen.ts`.
3. Run the final route-contract review and handler/registry/machine drift probe.
4. Run focused `libredev-mesh`, `libredev-server`, and `libredev-client` tests.
5. Run the site `check`, `test`, `lint`, and formatting checks.

No migration is expected or was created.

## Files changed by this lane

- `crates/libredev-mesh/src/coordinator.rs`
- `crates/libredev-types/src/deployment.rs`
- `crates/libredev-server/src/debug/coordinator.rs` (new)
- `crates/libredev-server/src/debug/mod.rs`
- `crates/libredev-server/src/router.rs`
- `crates/libredev-client/src/deployment.rs`
- `site/src/lib/api/coordinator.ts` (new)
- `site/src/lib/api/coordinator.test.ts` (new)
- `site/src/lib/api/queries/coordinator.ts` (new)
- `site/src/lib/api/queries/coordinator.test.ts` (new)
- `site/src/routes/(app)/monitoring/+page.svelte`
- `site/src/routes/(app)/monitoring/route.test.ts`
- `site/src/routes/(app)/monitoring/coordinator/+page.svelte` (new)
- `site/src/routes/(app)/monitoring/coordinator/page.test.ts` (new)
- `reports/mesh-coordinator-debug-view.md` (new)

Compilation and all listed tests/checks remain required.
