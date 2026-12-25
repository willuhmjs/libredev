# RDS support-bundle and diagnostics handoff

Status: **write-only implementation; compilation and tests remain required.**

This lane implements the separate gate-88/gate-95 diagnostics handoff identified
by gate 98. It does not change the CLI registration/help surface, server routes,
migrations, generated files, OpenAPI schemas, authorization core, or client
registration.

## Files changed in this handoff

- `crates/libredev-cli/src/support_bundle.rs`
  - Added the closed `SupportBundleMetadata` projection.
  - Added the full-archive `server.json` and `manifest.json` projections and an
    honest collection issue when runtime metadata is unavailable or cannot be
    attached.
  - Added inline mock-metadata, unknown-metadata, ZIP/manifest, redaction, and
    bounds tests. Existing experiment, denial, and best-effort tests remain in
    this file.
- `crates/libredev-cli/src/diagnostics.rs`
  - Added the same closed projection to netcheck JSON and an additive table
    row.
  - Added inline mock-metadata JSON/table and unavailable-metadata tests.
- `reports/rds-support-bundle-diagnostics.md` (this report).

No separate test or fixture file was changed. The pre-existing uncommitted
changes in `support_bundle.rs` were preserved; this handoff did not revert or
rewrite them.

## Projection and safety boundary

The projection accepts only `libredev_db::SupportBundleMetadata` and projects
only the authentication mode string and refresh-window seconds when the mode is
one of the closed values `password` or `awsiamrds`. An available projection has
the additive shape:

```json
{
  "status": "available",
  "authentication_mode": "awsiamrds",
  "refresh_before_seconds": 30
}
```

Missing, malformed, or unknown mode metadata produces an explicit
`status: "unavailable"` projection with a note and no authentication-mode,
refresh-window, or password value. Unknown mode text is not echoed, so a public
metadata field cannot accidentally turn into a token-bearing URL. No
`RdsToken`, `ConnectionCredentials::AwsIamRds`, signer, request, factory, token,
or credential object is serialized. The existing recursive whole-entry and
whole-manifest redactor remains a second layer.

The full archive places the projection at `server.postgres_authentication` in
the existing `server.json` entry and at `manifest.postgres_authentication` in
the existing manifest. Netcheck JSON uses the same additive field, and table
output adds a `postgres_authentication` row. No signer/request/factory/token
fields or log statements were added.

## Unavailable metadata and server-route handoff

The current CLI `Context`/`ControlPlane` has no runtime PostgreSQL connector or
credential-free `SupportBundleMetadata` source. Consequently, the production
`support_bundle::run` and `diagnostics::netcheck` wrappers deliberately pass
`None`; they report unavailable metadata rather than inventing a password mode
or a refresh default. The internal `run_with_metadata` and
`netcheck_with_metadata` seams exist for the closed mock projections and tests,
not as a new public CLI or server API.

No new server route was implemented. A future production available-metadata
integration must be supplied by the owner of the server composition/control-
plane boundary as a credential-free `SupportBundleMetadata` value, with an
explicit reviewed transport choice. Local CLI configuration is not a substitute
for runtime connector metadata. The legacy no-argument JSON renderer in
`operations.rs` was outside this lane's ownership and was not changed; if that
path must also carry the projection, it needs a separate reviewed edit by its
owner. The full ZIP path and netcheck diagnostics now have the honest
unavailable state described above.

## Preserved behavior and tests written (not executed)

The changes are additive and retain the existing experiment support entries,
recursive redaction, entry/total archive bounds, denied-read behavior (no ZIP or
summary), and non-denial best-effort collection behavior with honest issues.

New or extended inline tests cover:

- closed JSON projection and rejection of credential-shaped mode text;
- full ZIP `server.json` and manifest projections with mock mode + refresh
  seconds only;
- unchanged experiment entries, redaction, and archive bounds;
- honest unavailable metadata without synthetic password/refresh defaults;
- netcheck JSON and table projections and unavailable behavior;
- absence of runtime token/request/signer/factory/URL/credential fields in the
  new projections, denied-read error text, and metadata `Debug` output;
- denied reads producing neither a ZIP nor a summary, including with mock
  metadata present.

Existing denied-read and non-denial best-effort tests remain in place for the
required regression pass.

## Validation still required (not run here)

```text
cargo test -p libredev-cli support_bundle
cargo test -p libredev-cli diagnostics
cargo test -p libredev-cli
cargo check -p libredev-cli --all-targets
cargo clippy -p libredev-cli --all-targets
cargo fmt --all -- --check
```

Also perform focused bundle-content/redaction inspection of `server.json`,
`manifest.json`, netcheck JSON/table output, and denied/best-effort cases.

No compilation, tests, formatting, generators, migrations, deploys, commits, or
pushes occurred in this lane. Checkpoint `8f01e5a` was already pushed earlier;
this work remains uncommitted. The expected surface is CLI/support-bundle
content only, with no new server route, migration, or OpenAPI schema change.
Final actual diff review and the joint gate-88/gate-95/gate-98 review remain
open.
