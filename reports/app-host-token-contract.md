# App host token wire contract

## Contract

`POST /api/v1/apps/host-token` accepts exactly:

```json
{ "host": "5500--main--dev--alice.apps.example.test" }
```

or, when a sign-in token is supplied:

```json
{
  "host": "5500--main--dev--alice.apps.example.test",
  "signin_token": "secret"
}
```

`host` is required. `signin_token` is optional and is omitted from the serialized request when absent. The mounted parser uses `deny_unknown_fields`, so the legacy `workspace_id`, `agent_id`, and `slug` keys are not accepted.

The exact wildcard host must come from the caller. Workspace/agent/slug coordinates do not contain the region and target-type information needed to reconstruct it, so the client does not attempt that reconstruction.

## Implementation

- `crates/libredev-types/src/apps.rs`
  - Added shared `AppHostTokenRequest` with required `host` and optional `signin_token`.
  - Serialization emits only the supported keys and omits an absent sign-in token.
  - Deserialization rejects legacy/unknown keys and a missing `host`.
  - Custom `Debug` and `Display` implementations redact a present sign-in token.
- `crates/libredev-client/src/endpoints.rs`
  - `Client::app_host_token(host, signin_token)` now serializes `AppHostTokenRequest` directly.
  - `Client::app_host_token_legacy(workspace_id, agent_id, slug)` is an explicit `Error::Unsupported` wrapper and performs no network I/O.
- `crates/libredev-client/tests/app_host_token_contract.rs`
  - Wiremock coverage pins the exact host-only and host-plus-signin bodies, optional-token omission, successful response decoding, API error-envelope decoding, and refusal of the legacy coordinates without a request.
  - The DTO unit tests in `apps.rs` pin legacy-key rejection and secret redaction in both formatting implementations.

## Files changed for this contract

- `crates/libredev-types/src/apps.rs`
- `crates/libredev-client/src/endpoints.rs`
- `crates/libredev-client/tests/app_host_token_contract.rs`
- `reports/app-host-token-contract.md`

No server handlers/routes, generated files, OpenAPI surface, Svelte files, or unrelated client sections were edited for this contract.

## Validation required

Tests and compilation were **not run** because this task is write-only. Before completion, run the focused DTO tests and the `app_host_token_contract` wiremock integration test, followed by the appropriate client/types checks. Validation remains required.
