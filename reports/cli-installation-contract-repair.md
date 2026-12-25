# Gate 132 — CLI installer-contract repair

Status: **WRITE-ONLY implementation; not compiled, executed, formatted, generated, committed, pushed, published, or deployed**. All tests described below were written but **not run**. Other concurrent worktree changes were left untouched. Read-only diff inspection and `git diff --check` completed cleanly; that is not compilation, test, or format validation.

## Exact contract choice

This lane chose **verified manual binary installation**, not authenticated installer-script execution.

- The Svelte Unix instructions no longer download or execute `/install.sh`. They download only the selected binary and its `.sha256` sidecar, independently compute the binary hash, require sidecar + metadata-manifest + actual hashes to agree, require the exact release identity, and only then copy the binary into `${HOME}/.local/bin`.
- No script-digest field was added to the public metadata and no claim of script authentication or artifact signing was invented.
- The CLI guidance in `crates/libredev-cli/src/lib.rs` still explicitly says **“do not pipe or execute install.sh”**. It was not weakened.
- The existing `/install.sh` route remains for compatibility, but the install page explicitly tells users not to download or execute it. If an operator independently uses that processed script, it now receives all six manifest digests and performs the same client-side three-way hash and exact-identity checks. Server-side verification is not treated as a substitute for these client checks.

## Repairs implemented

### Server release and script contract

`crates/libredev-server/src/embedded.rs` now:

- Requires exactly the six published platform keys: Linux, macOS, and Windows on `x86_64` and `aarch64`.
- Requires every artifact path to equal `cli/{version}/{commit}/{platform}/{filename}`, with `libredev.exe` only for Windows and `libredev` elsewhere. This matches `.github/workflows/publish-image.yml` and the CLI validator; the workflow itself was not edited.
- Rejects missing, unknown, and duplicate platform keys, wrong version/commit/platform/filename paths, missing platform path segments, extra segments, traversal, unsafe release components (including exactly `.`), invalid hashes, missing files, and symlinks. Duplicate JSON platform keys are rejected during deserialization rather than silently keeping the last value.
- Renders six `__LIBREDEV_SHA256_<PLATFORM>__` assignments into `install.sh` from the verified release manifest. Missing, invalid, or unresolved digest markers fail closed with an honest unavailable response.
- Leaves canonical `access_url`, trusted-proxy forwarding, hostile-header refusal, credential-free metadata, immutable artifact responses, and unavailable-reason behavior unchanged.

### CLI contract

`crates/libredev-cli/src/lib.rs` retains the existing platform-aware exact artifact URL validation and installation prohibitions. The shared release-component rule now also rejects exactly `.`. Focused tests cover inconsistent availability/reason/artifacts, wrong commit/platform, hostile absolute URLs, dot traversal, valid unavailable metadata, and the exact `local_version_line` formats:

```text
libredev v1.2.3 (abc123)
libredev v1.2.3
```

No loadtest dispatch or verbose identity code was edited.

### Svelte metadata and instructions

`site/src/routes/install/install.ts` now aligns the browser parser with the CLI contract:

- Available metadata requires a canonical origin, commit, no reason, and at least one artifact. Unavailable metadata requires a public reason and no artifacts.
- Origins are limited to normalized HTTP(S) origins with a host and no userinfo, path, query, or fragment. Missing optional fields and the default empty artifact list follow the CLI's Serde behavior.
- Version/commit components use the same closed grammar and traversal refusal as the CLI.
- Metadata OS/architecture aliases are case-sensitive like the CLI, while browser detection remains case-insensitive. Canonical platform keys must be unique.
- Every artifact URL must exactly equal `/cli/{version}/{commit}/{platform}/{filename}`. This rejects wrong identities/platforms/filenames, absolute and protocol-relative URLs, credentials, queries, fragments, encoded or literal traversal, backslashes, and extra path segments.
- SHA-256 values are validated and normalized; unknown response fields remain discarded.

The Unix command generator and PowerShell generator also recheck canonical origin, release identity, platform, exact artifact URL, and digest shape before rendering commands. The install page retains its labeled, keyboard-accessible platform controls and scrollable command regions, explicitly prohibits installer-script execution, and documents the exact one-line identity.

### Unix shell and PowerShell verification

`site/static/install.sh` and the generated Unix manual commands now require all three hash values to agree before execution. Sidecars must contain exactly one record. The temporary binary is made executable only after hash verification. Its complete stdout+stderr is compared byte-for-byte with one newline-terminated `libredev v{version} ({commit})` record using `cmp`, so missing, additional, or mismatched output refuses installation.

`windowsInstallCommand` now requires exactly one sidecar line and a 64-hex digest, compares sidecar + manifest + actual hashes case-sensitively, and captures version output as an array. It requires exit code zero, exactly one output line, and a case-sensitive exact match to `libredev v{version} ({commit})` before `Copy-Item`. Missing or extra output therefore refuses installation.

## Public-surface record and handoffs (not edited)

Four external HTTP paths exist. No route was added or removed by this repair.

| Path | Current owner | Required surface-owner disposition after consolidated clearance |
| --- | --- | --- |
| `GET /install` | Svelte client route in `site/src/routes/install/` | Record as an explicitly excluded frontend page, not an OpenAPI operation or schema. |
| `GET /install.sh` | `embedded.rs::cli_install::routes` | Include in an explicit `Mount::Excluded` disposition for `embedded.rs::routes`: processed root script/text surface outside `/api/v1`, not an OpenAPI JSON operation. |
| `GET /cli/{*path}` | `embedded.rs::cli_install::routes` | Include in the same explicit excluded root/artifact disposition: manifest-approved binary and sidecar bytes outside `/api/v1`, not general static files or OpenAPI JSON operations. |
| `GET /api/v1/cli-install` | `router.rs` under `/api/v1` | Add a reviewed xtask operation row and reviewed response schema rows for the metadata and artifact projections, then regenerate the OpenAPI snapshot/SDK types through the authorized surface process. |

Confirmed current drift: `embedded.rs::routes` is absent from `crates/libredev-server/tests/openapi_inventory.rs` `MANIFEST`; `/api/v1/cli-install` has no operation/schema rows in `crates/xtask/src/surface.rs`; and generated `openapi.json` lacks that metadata operation. Root/frontend paths require explicit exclusions rather than generated JSON operations. This lane intentionally edited **none** of those inventory, xtask, shared-schema, generated OpenAPI, or generated SDK files. The metadata JSON shape did not change in this repair; only standalone script rendering gained digest assignments.

The surface owner must review the exact exclusion wording and schema registration location, then run the handler/registry/machine drift probes. Root/script/artifact exclusions must not be “fixed” by advertising binary or shell responses as JSON API operations.

## Tests written (NOT run)

- **Server (`embedded.rs`):** valid staged six-platform metadata availability and URLs; every exact platform filename; wrong version/commit/platform/filename; missing platform path segment; extra segments; traversal; missing/unknown/duplicate platforms; dot components; digest injection into the script; missing digest-marker refusal; existing checksum/version/origin/hostile-header behavior.
- **CLI (`lib.rs`):** inconsistent availability/reason/artifact combinations, wrong commit/platform, hostile URL, dot traversal, valid unavailable metadata, and exact local identity with and without a commit. Existing tests retain the prohibition on piping or executing `install.sh`.
- **Svelte (`install.test.ts`):** required wrong-version, inconsistent-availability, wrong-platform, traversal, and hostile-URL cases; wrong commit/filename; duplicate platforms; case-variant aliases; optional unavailable fields; origin normalization; closed public projection; manual Unix hash/identity-before-copy ordering; PowerShell three-way hash and exact-one-line identity ordering; unavailable/mismatched command suppression.
- **Static/script source review:** all six digest markers, sidecar+manifest+actual checks before execution, byte-exact identity comparison, no substring identity check, no credential exfiltration/eval/download pipeline, and the existing full-CI/immutable-SHA-tag/latest-promotion workflow invariants.

## Files changed by this lane

- `crates/libredev-server/src/embedded.rs`
- `crates/libredev-cli/src/lib.rs` (installation validation/tests only)
- `site/src/routes/install/+page.svelte`
- `site/src/routes/install/install.ts`
- `site/src/routes/install/install.test.ts`
- `site/static/install.sh`
- `reports/cli-installation-contract-repair.md` (new)

No workflow, Cargo manifest, `Cargo.lock`, package manifest, generated file, migration, ledger, feature list, continuation file, or actual release artifact was edited.

## Required later validation

1. Run Rust compilation and focused tests, then the full owning-crate suites and Clippy: `cargo check -p libredev-server --all-targets`, focused `embedded::cli_install::tests`, `cargo check -p libredev-cli --all-targets`, focused installation/identity tests, and the complete server/CLI test suites. Run `cargo fmt --all -- --check` only in the later validation lane.
2. Run `pnpm --dir site check`, the focused install Vitest file and then the full site tests, `pnpm --dir site lint`, and `pnpm --dir site format:check`. Apply formatting only in an authorized formatting lane and re-review the resulting diff.
3. Later run `sh -n site/static/install.sh` and ShellCheck if available. Review/parse the generated PowerShell with the authorized PowerShell tooling. Use authorized local fixtures to exercise all six staged paths, sidecar/manifest/actual mismatches, malformed sidecars, redirect refusal, missing/extra/mismatched identity output, and verification-before-execution/copy ordering. Do not use live systems for these fixtures.
4. Recheck canonical origin/trusted-proxy/hostile-header behavior, honest unavailable responses, credential-free requests/metadata, accessible install UI, immutable SHA tags, and verification-before-latest-promotion invariants.
5. After consolidated surface-owner clearance, add the explicit root/artifact exclusions and reviewed metadata operation/schema rows, regenerate authorized OpenAPI/SDK outputs, and run inventory/xtask/handler-registry/machine drift probes.
6. Only after all validation and separate authorization should the release workflow be considered. No publication, latest-tag promotion, or deployment is approved by this report.

## Remaining decision

The installer-contract choice is resolved: **manual verified binary installation; no installer-script execution recommendation**. The remaining decisions belong to the surface owner: final `MANIFEST` exclusion wording, metadata operation/schema registration, and authorized generated-output regeneration. No installer security prohibition is left open by this lane.
