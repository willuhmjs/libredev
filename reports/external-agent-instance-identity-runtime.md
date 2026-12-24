# External-agent instance-identity runtime

## Implemented behavior

The Terraform provider and agent now support independent AWS, Azure, and Google
instance-identity bootstrap without an out-of-band agent token.

### Terraform state and install configuration

`libredev_external_agent` accepts either form:

```hcl
resource "libredev_external_agent" "vm" {
  os          = "linux"
  arch        = "amd64"
  auth        = "aws-instance-identity"
  instance_id = "i-0123456789abcdef0"
}
```

or the explicit equivalent:

```hcl
auth = "instance-id"
identity_provider = "aws-instance-identity"
```

The accepted provider selectors are `aws-instance-identity`,
`azure-instance-identity`, and `google-instance-identity`. Provider aliases are
normalized to the existing server-compatible state marker:

- `auth = "instance-id"`
- `identity_provider = "<exact provider selector>"`
- `token = ""`

This keeps the existing server projection from misclassifying the agent as
token-authenticated. `identity_provider` is also ForceNew when changed, and
adding it to older generic `instance-id` state forces replacement. Read/upgrade
normalization migrates alias state to the same representation.

The rendered `init_script` exports `LIBREDEV_AGENT_AUTH` with the exact provider
selector (and substitutes the same value for `${AUTH_TYPE}`). A generic
`instance-id` without a provider is rejected rather than guessing a cloud.

### Agent bootstrap and refresh

`libredev-agent` accepts `LIBREDEV_AGENT_AUTH` (or `--auth`) with `token` or one
of the three provider selectors. Identity mode does not require
`LIBREDEV_AGENT_TOKEN` or `LIBREDEV_AGENT_TOKEN_FILE`. `LIBREDEV_AGENT_NAME`
(or `--agent-name`) is sent as the exchange's optional `agent_name` selector.
Google uses `LIBREDEV_AGENT_GOOGLE_SERVICE_ACCOUNT` (default `default`) and the
server's pinned `libredev` audience.

An explicitly supplied canonical token takes precedence and is used as a fixed
credential. This allows child processes to reuse the parent's exchanged token
instead of fetching another proof.

`crates/libredev-agent/src/identity.rs` implements the provider proofs and the
anonymous routes:

- AWS: IMDSv2 token, signature, and exact document bytes.
- Azure: attested IMDS document; only `signature` and optional `agent_name` are
  forwarded, because the server route rejects IMDS's extra `encoding` field.
- Google: full identity JWS with `format=full` and `audience=libredev`.

Metadata clients disable redirects, use short connect/request timeouts plus a
whole-proof timeout, bound response bodies, require the expected headers/status,
and validate Google's `Metadata-Flavor: Google` response. The default origin is
`169.254.169.254`; `LIBREDEV_AGENT_METADATA_URL` is restricted to that address or
an IP-literal loopback mirror for private mirrors and deterministic tests.
Proofs and exchanged credentials are not included in errors.

`run` exchanges and persists the returned canonical token with atomic owner-only
(`0600` on Unix) writes before constructing the authenticated `HttpAgentApi`.
`run_with_api` performs the same bootstrap before replacing the test API's
credential. Authentication failures trigger a fresh proof exchange; ordinary
reconnects reuse a valid credential rather than needlessly rotating it. Thus
expiry/401 and server rotation do not reuse a stale credential. A failed refresh
retains the durable credential, logs a provider-attributed error, and retries
with reconnect backoff; it never runs an
epoch with a credential known to have rotated. Hello-supplied rotated tokens
continue through the existing adoption/persistence path.

## Files

- `crates/terraform-provider-libredev/src/external_agent.rs`
- `crates/terraform-provider-libredev/src/schemas.rs`
- `crates/libredev-agent/src/identity.rs` (new)
- `crates/libredev-agent/src/config.rs`
- `crates/libredev-agent/src/devcontainer/bootstrap.rs`
- `crates/libredev-agent/src/lib.rs`
- `crates/libredev-agent/tests/agent_instance_identity.rs` (new)
- small `identity: None` additions in existing agent test fixtures

## Verification

Focused tests use only loopback scripted IMDS and control-plane servers:

```text
cargo test -p terraform-provider-libredev
cargo test -p libredev-agent
```

The agent suite includes `agent_instance_identity`, which covers all three
providers: initial anonymous exchange, failed-refresh retry/recovery, expired
first hello, hello-supplied rotation, subsequent authenticated requests, secure
token persistence, valid-reconnect credential reuse, initial-exchange failure
before any hello, and metadata HTTP-error/redirect/oversize/timeout failures.
No live cloud access is needed.

## Server install-surface follow-up (completed)

The two former blockers are now implemented in
`crates/libredev-server/src/workspaces/external_agent.rs` and the directly
related dashboard files:

- The authorized credentials route returns a token-free command for supported
  AWS, Azure, and Google identity agents. It reads the exact provider from
  Terraform state (including provider auth aliases) and includes the canonical
  database agent name for shared-instance disambiguation (including after
  case-insensitive route lookup). It never calls the token mint/read path
  for identity agents. Missing or unsupported providers produce a clear 400 only
  after the existing workspace/connect authorization checks; invisible and
  cross-organization callers still receive the fixed 404.
- POSIX and PowerShell installers accept either the legacy token/token-file
  environment or a supported `LIBREDEV_AGENT_AUTH`. Token authentication takes
  precedence and retains its existing behavior. Identity mode preserves the
  provider and agent name for the agent process and fails clearly on missing or unsupported
  identity configuration.
- The dashboard panel consumes the identity response, displays the declared
  provider (with non-declared options disabled), renders token-free commands for
  platform overrides, and has distinct loading, access-error, and incomplete
  configuration states. It never shows a token reveal control for identity
  responses.

### Wire/DTO handoff for the surface owner

`ExternalAgentCredentialsView` now serializes:

```text
command: string
agent_token?: string                 # present only for token authentication
identity_provider?: string           # exact AWS/Azure/Google selector for identity
```

Legacy token responses retain `command` and `agent_token`; `identity_provider`
is omitted. Identity responses omit `agent_token` entirely and include the exact
`identity_provider`. Missing/unsupported identity configuration returns HTTP
400 with a safe configuration message after authorization. No request schema
changed. The hand-written TypeScript credential type was updated, but generated
OpenAPI inventory/surface and generated SDK files were deliberately not edited.
The surface owner should update those generated artifacts through their normal
process if this additive response change is to be published.

AWS/Azure server trust material still must be configured by the deployment.
Google verification uses the server's existing JWKS path. No instance-identity
trust/JWKS implementation, migrations, OAuth, or provisioner-key file was
changed.

### Follow-up verification

- `cargo test -p libredev-server --lib workspaces::external_agent` — 9 passed,
  including execution-level POSIX identity/legacy/missing/invalid cases.
- `cargo test -p libredev-server --test external_agent_pg` — 11 passed,
  including per-provider commands, RBAC/scopes, missing-provider handling, and
  cross-organization hiding.
- Full UI Vitest suite — 119 files / 1229 tests passed; `svelte-check` — 0
  errors (34 existing warnings in unrelated files). PowerShell was unavailable,
  so its coverage is rendered-script and route assertions rather than execution.
