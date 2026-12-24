# FE SDK export-map lane — shared-file touches

Reconciles `site/src/lib/api/types.gen.ts` regeneration with the
hand-maintained site/e2e consumers. Fixes the 92 site-check errors and the
e2e missing-export failures introduced when the snapshot generator
(`site/scripts/gen-sdk.mjs`) replaced the hand-maintained file: the pruned
`openapi.json` snapshot (spec 33: schemas reachable from mounted paths only)
never carries the DTOs behind routes `crates/xtask/src/surface.rs` documents
as `Res::Freeform`, nor server-local view payloads, but the consumers still
import their names.

## Files owned by this lane (changed)

- `site/scripts/gen-sdk.mjs` — three changes:
  1. **`allOf` merge fix.** The emitter only understood
     `allOf: [singleMember]`; utoipa emits `HealthSectionReport` as
     `[description-only member, payload member]`, which collapsed to
     `JsonValue` and produced ~38 `system/health` checker errors. Noop
     (metadata-only) members are now dropped and object members merged
     (`properties`/`required` combined) before emission.
  2. **Export compatibility map** (`EXPORT_ALIASES` + `COMPAT_SHAPES`
     tables, emitted at the end of `types.gen.ts`). 32 names:
     - Aliases to snapshot schemas: `WorkspaceAgent` = `Agent`,
       `BuildTransition` = `Transition`.
     - Snapshot-absent shapes pinned field-for-field to the delivered Rust
       sources (each entry carries its provenance comment): Group /
       CreateGroupRequest (`users/model.rs` views), Organization /
       OrganizationRef (`users/model.rs` / `organizations.rs`), UserView /
       UserRole / BootstrapResponse (`authn/handlers.rs`), LocalBuildInfo
       (`libredev-types buildinfo.rs`), Token / TokenKind / CreatedToken
       (`authn/handlers.rs TokenView/CreateTokenResponse` — Token now
       carries `allowed_resources: string[]` + fleet-only `username?`
       truthfully; `api/tokens.ts TokenRow` remains compatible),
       ProvisionerKey (`provisioners.rs`), AuditLog / AuditAction /
       AuditDiffField (`audit.rs` / `audit/event.rs`), TemplateVersionParameter
       (`templates/handlers.rs VersionParameterResponse`), InsightsSummary
       (`backfill/insights.rs`), the full MFA/passkey family
       (`mfa/handlers.rs` + `mfa/store.rs` views), ResyncHint (spec 21
       realtime frames), plus the two boundary shapes the app consumes
       (`AuthorizationCheck`/`AuthorizationResult`, translated to
       `authorization/api.rs CheckRequest`/`CheckResponse` by
       `queries/auth.ts`) and `BrandingSettings` (forward-compat
       `/settings/branding`; route not yet mounted).
  3. **Generation-time self-check.** The script now scans `site/src` and
     `e2e` for `import ... from '...types.gen'` and fails (listing the
     importers) if any imported name is not exported. This is the guard
     against the original failure mode silently returning.
- `site/src/lib/urls.ts` — `appOpenMode` structural parameter widened
  (`command?`/`url?` optional) to match the snapshot `App`, where both are
  optional-nullable (behavior unchanged; comment updated).
- `site/src/routes/(app)/provisioners/+page.svelte` — `statusClass` accepts
  `ProvisionerStatus | null | undefined` (snapshot `Provisioner.status` is
  optional).
- `site/src/routes/(app)/provisioners/jobs/[id]/+page.svelte` — `timeLabel`
  accepts `string | null | undefined` (snapshot `Job.started_at` /
  `completed_at` / `canceled_at` are optional).
- `reports/sdk-export-map-lane.md` — this report.

No consumer was deleted, no import rewritten away, and `types.gen.ts` is
only ever touched through `pnpm --dir site gen:sdk` (byte-deterministic:
reruns hash identically).

## For the API owners (DTO gaps → snapshot export map)

Every `COMPAT_SHAPES` entry exists because the snapshot prunes it. When you
register the DTO and switch the surface entry from `Res::Freeform` to
`Res::Ref(...)` + `cargo run -p xtask -- openapi --write`, delete the
matching map entry from `gen-sdk.mjs`; the self-check fails loudly if a
consumer name ends up with no provider, and the shape entry is dead weight
once the snapshot emits the schema. Highest-value promotions (registered
`libredev-types` DTOs whose routes still answer free-form):

- `GET /groups*`, `POST /organizations/{org}/groups` — the handlers serve
  `users/model.rs GroupResponse`, which drifted from `groups.rs Group`
  (members_count vs members/total_member_count, `quota_allowance_credits`);
  consider registering the response view instead of marking Freeform.
- `GET /organizations*` — `OrganizationResponse` vs registered
  `organizations.rs Organization` (extra `default_member_roles`).
- `/auth/mfa/*`, `/auth/passkey/*`, `/auth/webauthn/*` — served from
  private `mfa/handlers.rs` views (`MfaStatusView`, `CeremonyResponse`, …).
- `/bootstrap`, `/tokens*` (`UserView`, `TokenView`), `/audit/logs`
  (`AuditEvent` + `AuditListResponse.total` extra field beyond `Page`),
  `/insights/usage` (`backfill/insights.rs InsightsSummary`),
  `/provisioners/keys` (real DTO — easy `Res::Ref("ProvisionerKey")`),
  `/buildinfo` (`buildinfo.rs LocalBuildInfo` is registered but
  unreferenced), `/templates/{t}/versions/{v}/parameters`
  (`VersionParameterResponse`), `/authorization/check`.
- `/settings/branding` is not in `surface.rs` at all; the site fetches it
  tolerantly. If the branding lane mounts it, tell FE and the
  `BrandingSettings` map entry can become a snapshot schema.
- `GET /workspaces/{id}/agents`-shaped payloads: the snapshot already
  registers `Agent`; the compat `WorkspaceAgent` alias exists only because
  the site's consumer name predates the rename.

## Verification (all on 2026-12-23, dirty shared tree)

- `pnpm --dir site gen:sdk` → 95 snapshot schemas + 32 export-map names;
  rerun byte-identical (sha256 855f25b9…).
- `pnpm --dir site check` → **0 errors** (was 96), 33 pre-existing
  `{@const}` deprecation warnings untouched.
- `pnpm --dir e2e exec tsc --noEmit` → **0 errors**; no fixture-specific
  errors remain for the e2e owner (the sharing spec's `groupFixture`
  matches `GroupResponse` exactly; `wire.ts` `satisfies LocalBuildInfo`
  matches).
- Targeted vitest (urls, status, tokens, directories, app-launch,
  template-version-resources, mfa-flow, webauthn adapter): 104 passed.

## Coordination notes

- FE-lint/format session (`ses_d5e060408ffe2O8VpKqaTAgSOT`): regenerate
  BEFORE any Prettier pass over `types.gen.ts`; prettier output is not
  byte-identical to generator output, so CI determinism checks (if added)
  must compare against a freshly generated file, or prettier must ignore
  this file.
- Did not touch: route logic, `surface.rs`, `document.rs`, `openapi.json`,
  `libredev-types`, or `types.gen.ts` by hand.
