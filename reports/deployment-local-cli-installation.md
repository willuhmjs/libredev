# Gate 114 — deployment-local CLI installation

Status: **write-only implementation; not compiled, executed, published, or deployed**. The Coder installation behavior was used only as a behavioral reference. The implementation is independent LibreDev Rust/Svelte work; `LICENSE.enterprise` was respected and no Enterprise source or release keys were copied or invented.

## Routes and user experience

| Route | Owner / behavior |
| --- | --- |
| `GET /install` | New public SvelteKit page at `site/src/routes/install/+page.svelte`. It is a client route, not an OpenAPI operation. It shows platform choices, canonical origin/version, honest unavailable state, and verification steps. |
| `GET /api/v1/cli-install` | New public, credential-free JSON metadata handler. It returns only origin, build version/commit, availability/reason, and verified artifact projections. It returns `available: false` and an empty artifact list when the origin, bundle, manifest, files, version, or checksum is not usable. |
| `GET /install.sh` | New processed static-source installer route. It returns `503` with an unavailable message instead of a script containing fabricated download URLs. A successful response contains only the canonical origin and release identity substituted into the three marked assignments. |
| `GET /cli/{*path}` | New manifest-approved artifact route. Only the exact binary paths and their `.sha256` sidecars named by the current release manifest are served. Other paths, including `cli/manifest.json`, are refused rather than exposed as general static files. |
| Account menu → `Install CLI` | `site/src/lib/components/app-shell.svelte` links to `/install` using the existing dropdown's native `role="menuitem"` anchor, so it remains keyboard navigable. |

The install and `/cli` namespaces are explicitly excluded from the SPA HTML fallback. A missing artifact therefore cannot receive `index.html` when a client sends an `Accept` header containing `text/html`. Existing static files and deep links outside those reserved namespaces retain their previous behavior.

## Artifact publication gate

`.github/workflows/publish-image.yml` now has this dependency chain:

```text
ci (existing complete reusable CI workflow)
  -> cli-artifacts (six post-CI platform builds)
  -> publish (stage artifacts + build three immutable images)
  -> verify (read back all three immutable image tags)
  -> promote (only then move the three latest tags)
```

- `cli-artifacts` has `needs: ci`; `publish` has `needs: [ci, cli-artifacts]`. There is no artifact publication step in pull-request CI.
- The matrix covers `linux-x86_64`, `linux-aarch64`, `macos-x86_64`, `macos-aarch64`, `windows-x86_64`, and `windows-aarch64`.
- Each matrix job builds `libredev-cli`, checks the binary's reported version and Git commit, and packages a binary plus `SHA256SUMS` as a workflow artifact.
- The publish job downloads those post-CI artifacts, verifies their checksums, and stages generated files under `site/static/cli/<version>/<commit>/<platform>/`. It writes a credential-free `site/static/cli/manifest.json` containing URL-relative paths and hashes. These generated files are **not committed in this gate** and do not exist in the source bundle yet.
- The existing Dockerfile site-build stage copies `site/`; no Dockerfile or workspace-image base-image pin was changed. The three existing image build steps and their immutable `sha-<git sha>`, `provisionerd-sha-<git sha>`, and `workspace-sha-<git sha>` tags are preserved.
- `cancel-in-progress: false` remains in force. The separate `verify` job checks all three immutable registry manifests before the `promote` job pulls/tags/pushes any `latest` tag. All immutable images are pulled before any mutable tag is pushed.
- No workflow was run, no artifact was uploaded, no image was published, and no deployment was performed.

No release-signing key or detached-signature infrastructure for CLI artifacts exists in this repository. The implementation therefore uses SHA-256 sidecars and manifest hash verification only; it does not invent a signing key, secret, or claim of signature authenticity. Transport/canonical-origin checks and immutable version/commit paths remain necessary.

## Origin, version, and artifact integrity

- A configured canonical `access_url` always wins. Userinfo, query, fragment, and path are not copied into the public origin.
- Without `access_url`, an origin is available only when the direct TCP peer matches `trusted_proxies` and a single valid forwarded host/protocol pair is present. Direct `Host` is never used to invent public installation metadata. Untrusted and ambiguous/mixed forwarding headers are refused.
- The release manifest version must equal `BuildInfo::current().version`. If the running build has a stamped commit, it must exactly equal the manifest commit. An unstamped development build uses the commit from its embedded release bundle; a version mismatch still makes the installation unavailable.
- Manifest paths are closed to the expected version/commit/platform/file grammar. Symlinks, traversal, absolute paths, unknown platforms, missing files, and checksum mismatches are refused. Public errors contain static reason strings, never filesystem paths or configuration values.
- The shell installer downloads the binary and checksum separately without redirect following or a download-and-execute pipeline, verifies SHA-256 before executing the downloaded binary, and checks its version/commit before replacing its platform destination (`${HOME}/.local/bin` on Unix or `LOCALAPPDATA\\libredev` on Windows).
- Windows x86_64/aarch64 uses explicit PowerShell instructions on `/install`: download with redirection disabled, compare the sidecar and manifest hashes, execute only the temporary binary after hash verification, check version/commit, and only then copy to `%LOCALAPPDATA%\\libredev`. The same checked script also supports MSYS/Cygwin-style Windows shells and uses `LOCALAPPDATA`; native Windows users are directed to the PowerShell path rather than being told to run an unverified binary.
- Security-header, canonicalization, CSRF, rate-limit, and embedded static-file middleware ordering was not changed. Public metadata contains no tokens, deployment secrets, userinfo, or private paths.

## Tests written (not executed)

- `crates/libredev-server/src/embedded.rs`: canonical access-URL injection and secret stripping; hostile Host/Forwarded handling; trusted-proxy forwarding; script origin/version/commit injection; missing artifacts; checksum mismatch; release version mismatch; template quoting; and install-namespace fallback refusal.
- `site/src/routes/install/install.test.ts`: Linux/macOS/Windows architecture mapping and detection; metadata projection; unavailable command suppression; Unix no-pipe safety; Windows hash/version-before-install ordering; script credential safety; full-CI gate/no-cancellation/immutable-tag/verification-order checks; and staged checksummed artifact checks.
- `site/src/lib/components/app-shell.test.ts`: the account-menu install link and its keyboard-navigable anchor contract.

## Handoffs

- **SSH help / gate 113:** `site/src/routes/(app)/@me/settings/ssh-keys/+page.svelte` was not edited. Gate 113 retains ownership of that page and any SSH-help link. After consolidated clearance, gate 113 may add a precise link to `/install` or installation-related SSH guidance; gate 114 intentionally leaves that concurrent edit as a handoff.
- **Gate 115:** remains queued and was not dispatched. After gates 112 and 114 file final reports and release their files, one directed lane may integrate installation-related CLI help/version/flag exposure without duplicating this workflow.
- **Surface owner:** no `types.gen.ts`, OpenAPI JSON/inventory, generated SDK, authorization core, migration SQL, or other generated artifact was edited. The final handler/registry/machine drift probe must decide the exact public-surface delta after consolidated clearance. The anticipated additions are the two server operations above plus the artifact wildcard and the client `/install` route; no migration is expected.

## Files changed by this gate

- `.github/workflows/ci.yml`
- `.github/workflows/publish-image.yml`
- `crates/libredev-server/src/embedded.rs`
- `crates/libredev-server/src/router.rs`
- `site/src/routes/install/+page.svelte`
- `site/src/routes/install/+page.ts`
- `site/src/routes/install/install.ts`
- `site/src/routes/install/install.test.ts`
- `site/src/lib/components/app-shell.svelte`
- `site/src/lib/components/app-shell.test.ts`
- `site/static/install.sh`
- `reports/deployment-local-cli-installation.md`

Pre-existing edits in shared owned files were preserved. Gate-112 CLI/client files and gate-113 SSH-keys files were not modified by this gate.

## Required later validation

Compilation and tests remain required. In particular:

1. Run focused `libredev-server` unit/route tests and the final handler/registry/machine drift probe after surface-owner clearance.
2. Review `.github/workflows/publish-image.yml` without running publication; verify matrix runner/target availability, artifact staging, image verification, and promotion ordering.
3. Run `pnpm --dir site check`, `pnpm --dir site test`, `pnpm --dir site lint`, and the site format check/format as appropriate.
4. Perform an install-script security review and later shell syntax/security checks, including checksum mismatch, hostile headers, missing sidecars, version skew, Windows PowerShell review, and confirmation that no credentials or external download source are used.
5. Only after those checks and consolidated clearance, run the authorized release workflow separately. Publication and deployment remain explicitly outside this gate.
