# CLI identity commands and the global flag surface (gate 112)

Write-only implementation pass. All code below is written; **compilation,
clippy, fmt, and the test suites have NOT been run** and remain required
before merge.

## Scope

Three findings, all client-side. **Zero new server routes, zero migrations,
zero OpenAPI changes.** Existing surfaces reused:

- `GET/PUT /api/v1/users/{user}/gitsshkey` (typed SDK
  `Client::git_ssh_public_key` / `Client::rotate_git_ssh_public_key`)
- `GET /api/v1/users/me/oidc-claims` (typed SDK `Client::oidc_claims`)
- the existing clap `GlobalArgs` fields for the three flags

The Coder CLI (`cli/publickey.go`, `cli/useroidcclaims.go`) was consulted as
behavioral reference only; this is an independent implementation
(`LICENSE.enterprise` respected — no code copied).

## Finding A — `libredev publickey` (alias `pubkey`)

Contract:

- `libredev publickey` / `libredev pubkey` prints the Git SSH **public**
  key plus registration guidance (GitHub/GitLab URLs), plain text, one
  canonical GET.
- `--reset` rotates the keypair. Because rotation invalidates the key at
  every Git service it was registered with and cannot be reverted, it is
  gated on an exact confirmation phrase **before any request leaves the
  process**:
  - at a terminal: prompt, read one line, require exactly `rotate`
    (same vocabulary as `rotate-vapid-keypair`);
  - non-interactively: `--confirm rotate`;
  - `--confirm` without `--reset` is a local shape error.
- Refusals (wrong phrase, empty line/cancellation, non-terminal without
  `--confirm`) exit 1 with **zero wire traffic** — the confirmation gate is
  evaluated before `Client::new` performs any I/O.
- After a successful rotation the command re-reads the key with the same
  plain GET used without `--reset` (Coder two-call shape), so printed text
  always comes from the server's canonical read.

Private-half non-disclosure is structural: the `GitSshPublicKey` DTO
(`libredev-types/src/account.rs`) carries `user_id`, `public_key`,
`created_at`, `updated_at` and drops unknown fields, so a server body
smuggling a `private_key` member cannot surface it through output, logs, or
errors (proved by a hostile-body integration test).

## Finding B — `libredev users oidc-claims`

Contract:

- SELF-service only: `Client::oidc_claims()` → `GET /users/me/oidc-claims`
  with this session's own credential. The deployment-admin surface
  (`/debug/users/{user}/oidc-claims`, gate 83) is deliberately unreachable
  from this verb.
- `-o table` (default): fixed `key`/`value` columns, one row per top-level
  claim, **explicitly key-sorted** (the renderer sorts rather than trusting
  `serde_json::Map` iteration order, which is wire order when
  `preserve_order` is feature-unified into the build — utoipa enables it
  workspace-wide). Scalar claims render bare, `null` renders empty, arrays
  and objects render as compact JSON.
- `-o json`: the claims object re-emitted verbatim (pretty). The wire body
  is the flattened claims object itself — no `{"claims": ...}` envelope.
- Server redaction (`[redacted]`) is displayed exactly as sent; the CLI
  never invents, un-redacts, or reorders values.
- Non-OIDC accounts: the server's 400 envelope surfaces through
  `libredev_client::Error::Api` (message verbatim); nothing is written to
  stdout.
- Credential scope: the standard stored-token isolation applies — a token
  saved for URL A is never sent to an overridden URL B; `require_token`
  fails locally with the existing explanation.

## Finding C — global flags `--force-tty`, `--verbose`, `--client-tls-ca-file`

Previously advertised by clap but refused at dispatch ("not implemented in
this build"). Now implemented; the three flags with no v1 behavior
(`--no-version-warning`, `--disable-direct-connections`, `--use-keyring`)
keep their loud refusals.

### `--force-tty` / `LIBREDEV_FORCE_TTY`

Single point of effect in `dispatch`: the resolved input stream is treated
as a terminal for **every** interactive path (all confirmations, prompts).
`publickey --reset` from a pipe with `--force-tty` reads the typed phrase
from stdin exactly like a TTY session. Environment layer parses a small
boolean table (`1/true/yes/on`, `0/false/no/off`); anything else is an
error, never a silence. The output half remains the `color_enabled(env,
stdout_terminal, force_tty)` policy function: this CLI currently emits no
ANSI anywhere, so there is no color decision to force yet — documented
rather than faked, and `--verbose` diagnostics report the policy inputs
honestly instead of a rendering state dispatch cannot observe.

### `--verbose` / `-v` (repeatable) / `LIBREDEV_VERBOSE`

- Resolution: flag count > env. `LIBREDEV_VERBOSE` accepts a count (`2`
  behaves like `-vv`) or a boolean; garbage fails locally.
- Dispatch writes a `debug:` block to the injected stderr stream: version
  and target, deployment URL, **token source only** (store / environment /
  explicit flag — the value is never shown), extra header *names*, client
  TLS policy, verbosity level, input TTY state.
- Per request, `client::remote()` logs `libredev: METHOD path` when
  verbose. Caveat: `remote()` has no injected stream in its signature, so
  these lines go to the process stderr (`eprintln!`), not the test-captured
  `err` buffer; the dispatch-level block carries the test-visible contract.
- All free diagnostic text passes through `redact_secrets`: bearer values,
  `Authorization`/`token:`-style pairs, secret-named query parameters
  (`session_token`, `access_token`, `refresh_token`, `password`, `secret`,
  `api_key`), and URL userinfo passwords become `[redacted]`.

### `--client-tls-ca-file` / `LIBREDEV_CLIENT_TLS_CA_FILE`

- One `rustls::ClientConfig` is built **once** during `Context::resolve`
  and stored as `Context::client_tls: Option<Arc<rustls::ClientConfig>>`.
  The bundle **replaces** the default trust roots (Coder parity: private-CA
  deployments verify against exactly this file).
- One policy, both transports:
  - HTTP: `HttpClient::for_context(&ctx)` preconfigures reqwest with the
    same config (`tls_backend_preconfigured`), used by every `ControlPlane`
    call for any command.
  - WebSocket: `client::ws_connector(ctx)` returns
    `tokio_tungstenite::Connector::Rustls(Arc::clone)`; all three dial
    sites (`ssh --stdio`, `port-forward --listen`, `speed test` relay) use
    `connect_async_tls_with_config` with it — identical root store, no
    second trust decision.
- Eager local parse: an unreadable, empty, or malformed bundle fails any
  command (even offline ones) before wire traffic, with credential-safe
  messages that name the path and structural defect but never echo bundle
  contents.
- Precedence: flag > `LIBREDEV_*` env > deprecated `CODER_*` alias (all
  three names added to `CLIENT_ENV_NAMES`; the alias path reuses the
  existing deprecation-notice machinery). The env names were already in
  `libredev-config`'s pass-through set, so `libredev server` startup still
  accepts them.

## Tests written (NOT run)

Unit (inline `#[cfg(test)]`):

- `lib.rs`: env-value parsers (error-not-silence), `redact_secrets`
  (query params, bearer, header pairs, userinfo, pass-through), full
  `verbose_diagnostics` output contains no token value.
- `client.rs`: PEM bundle parsing (multi-cert bundle), failure modes
  (missing/empty/malformed — messages never echo contents), `ws_connector`
  mirrors the resolved policy (None vs `Connector::Rustls`),
  `HttpClient::for_context` builds for both policies. CAs minted with
  `rcgen` (dev-dependency added, Cargo.lock updated), mirroring the
  notify/mesh TLS suites.
- `publickey.rs`: phrase gate (wrong/cancel/exact), non-terminal refusal
  without rendering a prompt, terminal prompt read.
- `user_oidc_claims.rs`: table sort/scalar/composite/null/header shape
  (unsorted input order proves the sort), empty-claims header.

Integration (`tests/`):

- `tests/cli.rs::unsupported_inputs_are_never_silently_ignored` updated:
  the three retained refusals still refuse; the three implemented flags now
  run commands normally and never hit the refusal path.
- `tests/gate112_cli_identity.rs` (new): alias/reset/confirm parsing;
  public-only output under both command names with a hostile `private_key`
  body; non-terminal `--reset` (even with a piped phrase) → zero PUT;
  wrong-phrase and cancellation → zero traffic; typed-phrase rotation
  performs exactly `PUT` then `GET`; `--confirm` variants; `--force-tty`
  (flag and env) prompts from a pipe; claims table/JSON/empty/non-OIDC-400
  /stored-token-scope; verbose flag/-vv/env/legacy-alias with no token
  leak; bad env values fail locally; CA file by flag/env with precedence,
  missing-file and malformed-PEM local failures (zero GETs counted),
  contents never echoed; retained refusals still refuse.

## Handoffs / follow-ups

1. **Compile + lint + fmt + `cargo test -p libredev-cli`** (and workspace
   build): this lane was write-only. Expected touch-points if anything
   drifted: reqwest 0.13 `tls_backend_preconfigured` and tokio-tungstenite
   0.30 `connect_async_tls_with_config` signatures (both verified against
   the vendored sources earlier), and the `rcgen` dev-dependency added to
   `crates/libredev-cli/Cargo.toml` + `Cargo.lock`.
2. **SDK custom-CA gap**: `libredev_client::Client` builds its own reqwest
   client with no TLS seam, so typed-client commands (`whoami`,
   `publickey`, `users oidc-claims`, prebuilds, …) still use default roots
   under `--client-tls-ca-file`. Follow-up: add a
   `Client::with_transport(base, token, Option<reqwest::Client>)` (or
   tls-config) constructor to `libredev-client` and thread
   `Context::client_tls` through the typed-client arms.
3. **ANSI/color wiring**: once any renderer emits color, route it through
   `color_enabled(env, stdout_is_terminal, force_tty)`; `--force-tty`'s
   output half is currently a no-op because no ANSI exists.
4. Optional: thread the injected `err` stream into `client::remote()` (or
   a transport-level observer) so per-request verbose lines become
   stream-injected rather than process stderr.
