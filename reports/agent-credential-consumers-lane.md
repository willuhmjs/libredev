# Agent credential consumers lane

## Status

**Implementation is present, but surface clearance is BLOCKED, not ready.** The agent crate and crypto suite pass. The final shared-tree server checks are currently stopped before test execution by unrelated, concurrently edited server files (the latest captured failure is in `crates/libredev-server/src/health.rs`; earlier attempts also failed in `coder_agents/`). The requested `notify_pg template_deprecation` test is blocked by the same server compilation failure (and an earlier attempt also found pre-existing `.execute(pool)` errors in `tests/notify_pg.rs`). No health, coder-agent, lifecycle/notification, generated, OpenAPI, CLI, or general-user SDK files were edited to work around those failures.

## Visibility and module-path fixes confirmed in the final tree

- `AgentCredentialRequest` in `crates/libredev-server/src/external_auth/handlers.rs` is now `pub(crate)`, matching the re-exported `agent_credential` handler used by `agents/handlers.rs`. This fixes the earlier private-type error at the agent route boundary.
- `crates/libredev-agent/src/lib.rs` imports `PathBuf` with `use std::path::{Path, PathBuf};`, fixing the earlier E0425/E0433 errors.
- The route middleware re-export is also valid: `no_store` in `external_auth/handlers.rs` is `pub(crate)`, and `external_auth/mod.rs` re-exports it for the agent route's cache-policy layer.
- The new focused test module is at `crates/libredev-server/src/external_auth/tests/agent_credential_tests.rs`, the path Rust expects for a submodule declared by `external_auth/tests.rs`.

## Mounted agent routes and agent methods

- `POST /api/v1/agent/external-auth/{provider_id}` — agent-token authenticated, JSON body `{"url":"https://…"}`. The body has `deny_unknown_fields`; owner, workspace, build, agent, and organization selectors are not accepted. The route has the existing no-store/no-cache/no-referrer middleware.
- `GET /api/v1/agent/gitsshkey` — the existing bound-agent private-key route, now consumed by `AgentApi::git_ssh_key`.
- `POST /api/v1/agent/hello` now advertises the `git-ssh` capability in `hello.features`; older servers/mocks without that capability are not probed.
- `AgentApi::external_auth(provider_id, git_url)` sends the Git URL in a POST JSON body, never a query string, and returns `ExternalAuthResponse`.
- `AgentApi::git_ssh_key()` calls the existing agent route and returns `GitSshKeyResponse`.
- Runtime helpers are `retrieve_external_auth`, `retrieve_git_ssh_key`, `retrieve_git_ssh_identity`, `TemporaryIdentity`, `GitSshIdentity`, and `git_ssh_command` in `crates/libredev-agent/src/credentials.rs`.

## DTOs, redaction, and host policy

- `ExternalAuthResponse` (agent) and `AgentExternalAuthResponse` (server) carry `provider_id`, `authenticated`, optional `access_token`, optional `login_url`, optional `expires_at`, and `optional`. Their Debug implementations redact both credential fields. Linked responses contain a token; unlinked responses contain only the sanitized local path `/api/v1/external-auth/{provider_id}/authorize`.
- `GitSshKeyResponse` contains the wire-required public/private halves, but Debug redacts `private_key`. The existing server `AgentGitSshKey` Debug redaction remains in place.
- Credential HTTP errors use generic messages and do not include response bodies or reqwest URLs. Tokens and private keys are not placed in URLs, browser code, or the general user SDK.
- The OAuth handler derives owner and build exclusively from `AuthenticatedAgent`. Its SQL repeats the agent → resource → exact build → workspace → owner → organization chain and reads requirements from that build's immutable template version. It never uses a caller-supplied owner ID or the latest template version.
- The provider must be declared by that exact build. The existing `ExternalAuthService::access_token` path performs provider and Git-origin/regex validation before link lookup. Missing, expired, or unusable links produce the sanitized local login path; invalid hosts do not produce credentials or a login bypass.
- User-session external-auth routes still use `AuthContext`; agent tokens are refused there. The deferred Terraform external-auth data source was not changed.

## Runtime identity lifetime

- SSH retrieval is best-effort and capability-gated. An explicit `GIT_SSH_COMMAND` wins, and an existing identity file is returned without being read, overwritten, or removed.
- New temporary identities use `create_new` and mode `0600` on Unix. Cleanup is inode-checked so a replaced path is not deleted. Drop/close and handled termination signals remove the temporary file.
- The guard lives through start/stop scripts and is dropped on errors, redial, and signal shutdown. A redial with a temporary identity explicitly discards the PTY so it cannot retain a deleted path. An already-signaled shutdown also drops a just-created guard.

## Verification

Latest results on the shared tree:

- `cargo check -p libredev-agent` — **passed**.
- `cargo test -p libredev-agent` — **passed**: 129 lib tests plus all integration targets and doc-tests.
- `cargo test -p libredev-crypto` — **passed**: 33 unit + 7 envelope-property + 5 redaction + 9 token-property tests, plus doc-tests.
- `git diff --check` on the owned Rust paths — **passed**.
- `cargo check -p libredev-server --lib` — **blocked/failing before completion** by unrelated concurrently edited server errors. The latest captured log has 13 errors in `health.rs` and related imports, none in the agent-credential files after the visibility fixes; earlier attempts failed in `coder_agents/`.
- `cargo test -p libredev-server --lib external_auth::tests` — **blocked by the same server compilation errors**. Before those concurrent edits, the focused run passed 13 tests, including the new build/owner/host/isolation test and redaction canary.
- `cargo test -p libredev-server --test git_ssh_pg` — **blocked by the same server compilation errors**. Its focused run passed 2 tests before those edits.
- `cargo test -p libredev-server --test notify_pg template_deprecation` — **not run to completion**; compilation is blocked by the current server errors. An earlier attempt also reported `.execute(pool)` errors at `tests/notify_pg.rs:1872`, `:1884`, and `:1885`.

## Handoffs

- The administration lane retains CLI `lib.rs`/`cli.rs` and `libredev-client/src/endpoints.rs`; no CLI or general Rust-user-SDK methods were added here.
- Generated files and OpenAPI surface/inventory were deliberately not edited. The surface owner must classify/register the new agent POST route and regenerate the public surface through its normal process if required.
- The relevant server/lifecycle owners must settle the current shared-tree compilation blockers and rerun `notify_pg template_deprecation` before this lane can be marked ready for surface clearance.
