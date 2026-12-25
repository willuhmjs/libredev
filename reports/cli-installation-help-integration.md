# Gate 115 — CLI installation help/version integration

Status: **write-only implementation; not compiled, executed, generated, committed, pushed, deployed, or published**. Compilation and tests remain required.

## Scope and inspected contract

Gate 114's actual public surface was inspected as:

- `GET /install` — deployment-local installation page (client route).
- `GET /api/v1/cli-install` — public, credential-free origin/release/artifact metadata.
- `GET /install.sh` — processed installer source, or an honest unavailable response.
- `GET /cli/{*path}` — only manifest-approved binaries and SHA-256 sidecars.

The release contract has six platforms (`linux`, `macos`, and `windows`, each with `x86_64` and `aarch64`), version/commit manifests, and SHA-256 sidecars. This lane adds no server route, migration, OpenAPI operation, generated type, SDK change, or installation workflow. It consumes only the existing metadata route; it does not download or execute `/install.sh` or a `/cli` artifact.

## Exact CLI changes

### `libredev version`

- Default invocation remains offline and does not require a deployment URL or token.
- Local identity now comes from `libredev_common::buildinfo::BuildInfo::current()`, rather than only `CARGO_PKG_VERSION`/`std::env::consts`.
- Text output retains the existing `libredev v...` prefix and now includes a stamped commit when available. JSON includes `commit` and retains `version`, `os`, and `arch`.
- The new opt-in `--install` flag reads `GET /api/v1/cli-install` and renders installation discovery information. Without `--install`, no installation request is made.
- `--install` uses the existing context resolution precedence: `--url` > `LIBREDEV_URL` > session URL. It does not add an `access-url` client flag or duplicate any global/server registration.
- The metadata request is public and credential-free: session tokens, stored-token refusals, extra headers, header-command output, and proxy headers are removed from a cloned context before the request. Consequently hostile `Host`/`Forwarded` values are not used to invent an origin.
- The origin is accepted only from the validated public metadata projection. It must be an HTTP(S) origin without userinfo, path, query, or fragment. Gate 114 remains the owner of canonical `access_url` and trusted-proxy origin derivation; this CLI does not independently trust request headers.
- Available metadata is rendered with the canonical `/install` page, artifact version/commit, approved artifact paths/download URLs, and SHA-256 values. Artifact paths are checked against the exact version/commit/platform/file grammar, including the Windows `.exe` mapping and all six platform keys.
- Local/deployment version skew is reported explicitly rather than hidden. An artifact whose path/version/commit does not match its manifest metadata is refused. Unavailable metadata (including `version-mismatch`, `checksum-mismatch`, missing artifacts, or missing origin) produces a handled error (exit 1), with no download URL or install command.
- Verification guidance downloads the artifact and sidecar separately, requires SHA-256 agreement with both sidecar and manifest before execution, and requires the downloaded binary's `libredev version` to match version/commit before installation. It explicitly says not to pipe or execute `install.sh`; no unverified script execution is recommended. There is no independent script checksum in gate 114's contract, so this lane does not invent one.
- JSON `--install` output contains only the closed local/version and validated installation projections. Unknown response members are discarded, preventing credentials, tokens, private paths, and private keys from being re-emitted.

### `libredev update`

- Uses the same build identity rendering, including a stamped commit.
- Retains the handled refusal and exit-code idiom, but now directs users to the deployment's `/install` page for checked installation instructions instead of an unspecified update channel.

### Flags and command tree

- Added only the command-local `version --install` boolean. No static `Arg` was added to the inventory-driven server flag registration.
- Existing gate-112 global flags and intentional refusals, gate-85 operator commands, gate-94 groups/aliases, gate-112 `publickey`/`pubkey` and `users oidc-claims`, and hidden `migrate`/`healthcheck`/`ssh` behavior were left unchanged.
- Gate-113 SSH help and its handoff were not edited. Gate-118 verbose/injected-stream work was not edited.

## Focused tests written (NOT run)

Inline tests in `crates/libredev-cli/src/lib.rs` cover:

- `version --help` content and a single `--install` registration, plus `Cli::command_tree().debug_assert()` for duplicate-ID/debug-assert safety.
- Preservation of gate-85/94/112 command names, aliases, global flags, inventory-driven server flags, and hidden verbs.
- All six platform mappings, install-page aliases, traversal/unsafe-origin rejection, artifact/manifest version mismatch refusal, explicit version skew, and closed JSON projection without secret/private-path members.
- Canonical origin output rather than hostile `Host`/`Forwarded` values; credential/header-free metadata requests; `--url` over `LIBREDEV_URL`, and environment URL use when the flag is absent.
- Checksum-before-execution and version/commit instructions, local build identity without installation metadata, and honest artifact-unavailable exit 1 with no URLs or secrets.

## Files changed by this gate

- `crates/libredev-cli/src/cli.rs`
- `crates/libredev-cli/src/lib.rs`
- `reports/cli-installation-help-integration.md`

Pre-existing edits in the shared owned files were preserved. No other files were edited by this lane.

## Validation and handoffs

No cargo/rustc build, test, clippy, formatter, generator, migration, OpenAPI/SDK regeneration, commit, push, deployment, publication, or live-system access occurred. A whitespace-only `git diff --check` was run and reported no errors; it is not a substitute for compilation or tests.

Required later validation:

1. `cargo check -p libredev-cli --all-targets`
2. `cargo test -p libredev-cli`
3. `cargo clippy -p libredev-cli --all-targets`
4. `cargo fmt --all -- --check`
5. Focused `libredev --help`, `libredev version --help`, `libredev version`, `libredev version --install`, and version-skew/unavailable smokes against an authorized local fixture.

Expected final surface is CLI-only with zero new server route, migration, or OpenAPI schema change. Gate 114's actual four paths/four GET operations remain a separate surface-owner handoff. Joint gate-112/114 review of final CLI help/version exposure and gate-113's reviewed SSH-help link remain open. The gate-114 installer/page security review should also confirm the decision not to execute `install.sh` without an independent script checksum; no such checksum was fabricated here.
