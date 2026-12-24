# External Provider Compatibility — GitHub-App Installations + Adapter Lane

Date: 2026-12-23
Status: **implemented, unvalidated** — everything in this lane is written to the
working tree only. Per the lane restriction nothing was compiled, run, or
tested; all tests below are authored but **unrun**. `cargo test`, `cargo clippy`,
`tsc`, `svelte-check`, and `vitest` validation is still required.

## Scope

One coherent lane across the stack:

1. **GitHub-App-style installation discovery** — config fields, typed DTOs, a
   bounded provider-API client behind the existing SSRF boundaries, a typed
   Rust SDK module, and Svelte installation UI.
2. **Independently written provider-kind adapters** — `bitbucket-cloud`,
   `bitbucket-server`, `azure-devops`, `azure-devops-entra` — with
   compatibility fixtures pinning the config schema posture.

No OpenAPI surface/handler/inventory changes, no authorization-core changes, no
agent-runtime credential changes, no edits to `external_auth/tests.rs`, no
commits, no live provider contact.

## What was built

### Configuration (`crates/libredev-config/src/lib.rs`)

- `ExternalAuthConfig` gains optional `app_install_url` and
  `app_installations_url` (both `#[serde(default)]`, empty = provider default).
  Semantics are documented: setting either on a kind without the
  app-installation model is a deliberate boot-time `Configuration` error, and
  both values pass the same endpoint host policy as the OAuth URLs.
- The struct doc now states the **correct** compatibility claim: the schema
  mirrors Coder's `external-auth-providers` but is *not* drop-in reuse
  (`api_base_url` vs `api_url`, `redirect_url` vs `oauth_callback`), and
  `deny_unknown_fields` stays — a Coder-only document fails loudly at the key.
- `provider_type` documents the seven accepted kinds; `api_base_url`
  documents its new runtime consumer (installation discovery derivation).

### DTOs (`crates/libredev-types/src/external_auth.rs`)

- `ExternalAuthProvider`: `app_installable`, `app_install_url`.
- New `ExternalAuthAppInstallation` (`id`, `slug`, `display_name`,
  `configured`) — account labels only, never credential material.
- `ExternalAuthStatus`: `app_installable`, `app_install_url`,
  `installations` (server-bounded to 25), `installations_truncated`,
  `installations_error`.
- All new fields are `serde(default)`; module tests pin that pre-installation
  payloads still decode to the safe empty view, and the access-token `Debug`
  redaction test now proves `expose()` output never renders.

### Provider kinds + adapters (`crates/libredev-server/src/external_auth/`)

- `provider.rs` refactor: per-kind endpoint/default policy moved into data
  (`KindProfile` + `DerivationPaths`), dispatched from `ProviderKind::profile`.
  The original GitHub/GitLab/Gitea lanes stay inline; **new kinds are
  independently written modules**:
  - `bitbucket.rs` — Bitbucket Cloud defaults (`bitbucket.org` OAuth,
    `api.bitbucket.org/2.0` REST, `repository account` scopes) and Bitbucket
    Data Center (self-managed-only: `auth_url` required, everything derived
    from its origin, validation intentionally disabled because DC has no JSON
    whoami endpoint).
  - `azure.rs` — Azure DevOps (hosted `app.vssps.visualstudio.com` OAuth2 +
    `connectionData` validation + revoke; self-managed Azure DevOps Server
    derives `/_oauth/token`, `/_apis`, drop-the-revoke-on-prem) and
    `azure-devops-entra` (Entra-issued DevOps tokens; `common` tenant default,
    tenant pinned via `auth_url` with the token URL derived as the
    `authorize`→`token` **sibling** so the tenant path survives, API base
    stays on the first-party DevOps host; fixed
    `499b84ac-…/.default` backend-app scope). `token_uses_basic_auth` records
    DevOps' HTTP-Basic client policy as data for the OAuth-transport owner.
- Kind dispatch: parse errors list all seven accepted kinds (no
  half-implemented `bitbucket`/`azure` aliases).
- Installation endpoint policy: non-installable kinds reject
  `app_install_url`/`app_installations_url`; GitHub-family gets a validated
  install landing page (`/settings/installations`, GHE-derived) and a
  runtime discovery URL. **`api_base_url` gained a real consumer**:
  `Provider::app_installations_url()` joins `api_base_url` +
  `/user/installations` (or the operator override), replacing the old
  audit-only `expect(dead_code)` field.
- Preserved invariants (pinned by tests): all endpoints through
  `parse_endpoint` (HTTPS/userinfo/fragment + `allow_private_networks`),
  GitHub revoke `CLIENT_ID` substitution cloud *and* GHE, suffix-host and
  userinfo Git-URL rejections, redirect-URL same-origin check, secret-free
  `Debug`.

### Installation client (`external_auth/installations.rs`)

- `InstallationsTransport` trait + `HttpInstallationsTransport` deliberately
  mirroring the OAuth transport posture: `validated_dial` policy check with
  the reqwest client **pinned to the validated addresses** (DNS-rebinding
  safe), redirects refused, 5 s timeout, 64 KiB streamed response cap,
  `per_page=100` only for the GitHub-family derived endpoint.
- Kind-agnostic parser: GitHub `{installations,total_count}` shape and a bare
  array fallback; entries without a usable id or account slug are skipped;
  labels are control-character-stripped and 128-char bounded; hard
  `MAX_INSTALLATIONS = 25` view cap with a truncation flag; suspension
  (`suspended_at`) projects to `configured = false`.
- Token handling: bearer header only — never in a URL; provider bodies are
  never propagated; error text is static and credential-free.
- Service seam: `ExternalAuthService::with_installations(...)` mirrors
  `with_device`; `status()` enriches only the authenticated+valid branch
  (best-effort: discovery failures degrade to `installations_error`, never
  fail the status read); `list()` is untouched, so provider fan-out per page
  load does not grow.

### Rust SDK (`crates/libredev-client/src/external_auth_installations.rs`)

- `external_auth_provider_status`, `external_auth_app_installations`,
  `external_auth_installations_report` over the existing status route (no
  `endpoints.rs`/OpenAPI growth; one `pub mod` line in `lib.rs`).
- `ExternalAuthInstallationsReport::from_status` (offline-testable projection,
  50-entry client cap, `private_repository_risk()` treats *unknown* states as
  non-risk), `safe_app_install_url` (http(s)-only, no-userinfo install link),
  RFC 3986 path-segment escaping for provider ids, legacy-payload projection
  test.

### Compatibility fixtures (`crates/libredev-config/tests/external_auth_compat.rs`)

- The accepted JSON/TOML shape parses with the new keys/kinds and inert
  defaults; secrets keep Debug/JSON redaction.
- **Pinned (correct) claim**: Coder-only `api_url`/`oauth_callback` keys are
  *rejected* naming the key — one documented rename, never a half-import —
  and typo'd keys (`app_installurls`, unknown TOML `nope`) still fail closed.

### Site

- `api/external-auth.ts`: interfaces extended; `safeAppInstallUrl` guard.
- `api/queries/external-auth.ts`: `externalAuthInstallationsQueryOptions`
  sharing the status query key, `enabled`-gated.
- New `components/external-auth-installations.svelte`: loading/error/empty/
  list/truncated states, per-account configured/needs-configuration,
  private-repository warning (gated provider + linked + no configured
  installation), install link only through the URL guard.
- Embedded in `@me/settings/external-auth` cards and the
  `(auth)/external-auth/[provider]` landing page.
- New tests (all unrun): component SSR matrix, `(auth)` page SSR states,
  `safeAppInstallUrl` unit tests. Existing `api/external-auth.test.ts` was
  deliberately left untouched; its `status()` fixture omits the new
  `app_installable` (TS excess/missing-property strictness will flag it once
  vitest/tsc run — one-line fix for whoever validates).

## Deliberate security decisions

1. The installation view is metadata-only and capped on both server (25) and
   client (50); the raw-token release path (`access_token`) is unchanged and
   never wrapped by the SDK installation module.
2. Discovery is best-effort enrichment of `status()` only; it cannot add
   provider round-trips to `list()`, cannot fail a status read, and never
   dials for non-installable kinds (pinned by a mocked-transport test).
3. All provider endpoints (OAuth, device, installation, install link) share
   one `parse_endpoint` policy; every outbound call reuses `validated_dial`
   with DNS pinning and no-redirect clients. Loopback/link-local/metadata
   endpoints (e.g. `169.254.169.254`) are refused before any socket exists.
4. Unknown config keys and unaccepted kind aliases fail loudly at boot;
   installation keys on non-gated kinds fail loudly; both errors name keys,
   never secret values.
5. Install links render only after an http(s)/no-userinfo guard, on both the
   Rust SDK and the Svelte side, as defense-in-depth over the server-side
   validation.

## Handoffs to the surface owner (this lane deliberately did not touch)

- **OpenAPI regeneration/audit**: `GET /external-auth/{provider}` responses
  gained the five status fields and the provider metadata gained two;
  handler code needed no edits (it serializes the service DTOs), but the
  generated spec/inventory must be regenerated and any schema-inventory test
  updated.
- **`external_auth/tests.rs`**: verified to contain no
  `ExternalAuthStatus`/`ExternalAuthProvider` struct literals, so it needs no
  field updates from this lane; the DTO literal constructions all live in
  `provider.rs`/`service.rs` and were updated here. Existing assertions must
  still pass unmodified once tests run (the GitHub/GitLab/Gitea behavior is
  intentionally byte-preserved); any failure there is a regression signal for
  this lane, not something to patch around in the test.
- **`site/.../api/external-auth.test.ts`**: add
  `app_installable: false` (or expected value) to its `status()` provider
  fixture.
- **OAuth transport owner**: decide whether `token_uses_basic_auth` (Azure
  DevOps hosted token endpoint) should switch the exchange lane's client
  authentication; the flag is currently recorded data with no consumer.
- **Release gating notes**: Bitbucket Data Center ships with validation
  disabled (no JSON whoami); Entra deployments must pin their tenant
  `auth_url` for production isolation; Azure DevOps hosted OAuth requires
  confidential-client Basic at the token endpoint (see flag above).

## Validation still required (nothing executed)

- `cargo test -p libredev-config -p libredev-types -p libredev-client -p libredev-server`
  (new module tests included), `cargo clippy --all-targets`, `cargo check`.
- Known watch-items for the compiler: `InstallationPage::EMPTY` const-promotion
  in `installations.rs` tests; `KindProfile` const-constructibility used in
  adapter `#[cfg(test)]`; unused-import strictness in the new test modules.
- `pnpm -C site check` / `vitest run src/lib/api src/lib/components
src/routes` (expect the existing `external-auth.test.ts` fixture fix noted
above).
