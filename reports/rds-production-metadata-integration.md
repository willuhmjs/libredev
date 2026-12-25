# RDS production metadata integration (gate 100)

Status: **write-only implementation; compilation and tests remain required.**
Nothing in this handoff was compiled, tested, committed, or pushed.

Gate 99 left three CLI projection points permanently wired to `None`
(`run`, `netcheck`, and the legacy no-argument `support` renderer) because the
CLI has no runtime PostgreSQL connector. This gate closes that gap from the
server side: the boot composition boundary publishes credential-free
`libredev_db::SupportBundleMetadata` over the existing authenticated
deployment-config route, and the CLI production paths resolve it from there.
Local CLI configuration is never consulted or substituted for runtime
connector metadata.

## Transport decision

The metadata rides on the **existing authenticated
`GET /api/v1/deployment/config`** handler (`crates/libredev-server/src/meta.rs`,
`deployment_config_view`):

- It is already scope-gated (`read`) and RBAC-gated on the `deployment_config`
  resource, satisfying the "authenticated transport" requirement.
- Its response is a secret-safe allow-list; `postgres.url` remains fully
  redacted, so adding two closed, credential-free entries does not widen the
  exposure surface of a route that support tooling already reads.
- `/api/v1/buildinfo` was rejected as the carrier: its handler has **no
  authentication**, so it cannot host runtime connector metadata under this
  gate's rules.

No new public route was created, no route registration changed, and no route
handoff is needed. `xtask surface.rs` records the path, not the option list,
so the additive options require no generated-surface change.

## Server-side changes

- `crates/libredev-server/src/lib.rs`
  - New `AppState.postgres_authentication:
    Option<libredev_db::SupportBundleMetadata>` field, initialized to `None`
    in `with_options` (so state-only fixtures carry no metadata and consumers
    honestly report `unavailable`).
- `crates/libredev-server/src/boot.rs`
  - New pure `postgres_support_metadata(&Deployment) ->
    Option<SupportBundleMetadata>`: applies the same closed
    `PostgresAuthMode::from_str` mapping `connect_pool` uses to select the
  runtime pool path (unset mode means the `password` default), and reads the
    refresh window through the public `CredentialConnector::password()
    .support_bundle_metadata()` seam so the projected window cannot drift
    from the connector default constructed by the gate-95 pool lane.
    Returns `None` (invents nothing, echoes nothing) when `postgres.url` is
    unset or the mode string is outside the closed set — boot already refuses
    to serve such a config, so a booted assembly always projects exactly the
    mode its runtime took.
  - `assemble_with` installs the projection into state next to the
    `csp_additions` composition step.
- `crates/libredev-server/src/meta.rs`
  - `deployment_config_view` gains two additive safe options, emitted only
    when metadata is present **and** the mode is `password` or `awsiamrds`:
    `postgres.authentication_mode` (string) and
    `postgres.refresh_before_seconds` (integer). They flow into both
    `options` and the derived `config` map. Any other mode value is omitted
    entirely — unknown mode text is never echoed because it could be
    credential-shaped.

## CLI changes

- `crates/libredev-cli/src/operations.rs` (owned by this gate)
  - New internal resolver `postgres_authentication_metadata(cp, ctx)`: one
    bounded, timed GET of `/api/v1/deployment/config` and a closed parse of
    `config["postgres.authentication_mode"]` (exact strings only) and
    `config["postgres.refresh_before_seconds"]` (unsigned integer only).
    Every failure path — no deployment URL, transport error or authorization
    denial, non-JSON or empty body, malformed or unknown metadata — answers
    `None` **without retaining or echoing any response text**. Errors are
    deliberately never embedded in the support document: a raw probe error
    under `server` would let `find_authorization_denial` newly fatalize
    archives for RBAC-denied readers, changing gate-99 denial semantics.
  - The legacy no-argument `support()` renderer now always sets
    `server.postgres_authentication` through
    `support_bundle::postgres_authentication_projection`, giving the JSON
    document the identical closed shape and the identical
    `unavailable` + note semantics as the archive and netcheck. The
    gate-84 experiment entries and existing probe entries are untouched.
    The `-o table` rendering of the legacy document is unchanged (the
    additive field is JSON-only).
- `crates/libredev-cli/src/support_bundle.rs` (gate-99 file — **ownership
  exception**, see below)
  - `run` resolves metadata via the resolver and passes it to the existing
    `run_with_metadata` seam; the seam itself, the projection, the redaction,
    bounds, and denial lanes are unchanged. `run_with_metadata` remains an
    internal test seam, not a public API.
- `crates/libredev-cli/src/diagnostics.rs` (gate-99 file — **ownership
  exception**)
  - `netcheck` resolves metadata the same way and calls the existing
    `netcheck_with_metadata` seam. An unavailable metadata projection is
    never fatal, unlike the requested diagnostics reads (existing behavior).

### Ownership exception (explicit)

The gate requirement that the production wrappers stop passing `None`
cannot be satisfied without editing the two gate-99 files. The edits there
were kept minimal and mechanical: each wrapper body resolves metadata and
forwards it to the untouched seam, plus new inline tests. The gate-84
experiment entries, recursive redaction, archive bounds, and the
denied-read no-ZIP/no-summary behavior are unchanged and are covered by the
pre-existing tests plus new ones proving they survive the wiring. If the
review rejects the exception, reverting the two wrapper edits restores the
gate-99 state with no other file depending on them (the resolver and server
surface keep their value for the legacy renderer).

## Honest semantics preserved end to end

- Available shape:
  `{"status":"available","authentication_mode":"awsiamrds","refresh_before_seconds":30}`
  (values are the actual connector window, never a hardcoded default).
- Unavailable shape stays the gate-99 constant note; no synthetic
  `password` mode or default window is ever invented.
- Unknown/malformed mode text is refused without being echoed at every layer
  (boot projection, deployment-config view, CLI resolver).
- Nothing serializes `RdsToken`, signer, request, factory, credentials, or
  token-bearing URLs; `postgres.url` stays redacted next to the new options.
- A deployment-config denial (legitimate for RBAC-gated readers) keeps the
  honest `unavailable` projection on the legacy document and netcheck; for
  full archives the pre-existing fatal lane is untouched because
  `collect_deployment` already reads the same route — the resolver neither
  adds nor removes a denial surface there.

## Tests written (not compiled, not run)

Server (`boot.rs`): closed-mode matrix (unset/password/awsiamrds) against the
connector's actual window including equality with `aws_iam_pool_setup`'s own
projection; absent-URL and unknown-mode `None` without echo.
`meta.rs`: awsiamrds and password projection through `options` and `config`,
absent-metadata omission, hostile-mode full-response no-echo.
CLI (`operations.rs`): resolver closed parse with exact requested path, a
malformed/unknown/missing-field matrix answering `None`, denial without
echo, no probe without a URL; `support()` document parity with the gate-99
projection, per-mode values with the actual window, denied/hostile stays
`unavailable` without echo, offline stays `unavailable` without probing.
`support_bundle.rs`: production wrapper puts server-resolved metadata into
`server.json` + `manifest.json` with seam parity, no availability issue, and
surviving experiment entries; a denied read keeps the existing fatal
no-ZIP/no-summary lane; hostile metadata projects `unavailable` without
echo. `diagnostics.rs`: netcheck JSON/table carry server-resolved values;
denied and hostile probes stay non-fatal, honest, and unechoed.

## Verification state and notes

- **Nothing was compiled or executed**: no `cargo check/test`, no CLI runs,
  no generators, no migrations. Formatting only: the six edited files parse
  under `rustfmt --edition 2024` (lib.rs verified with module declarations
  stubbed, see next bullet).
- `crates/libredev-server/src/connection_policy.rs` (untracked, another
  lane's in-progress work, still mid-edit at the time of writing) currently
  has parse errors around its `ApiError::from(...forbidden(...))` calls. It
  is **not** a gate-100 file; compilation of `libredev-server` will fail on
  it until that lane lands, independent of this handoff.
- The gate-99 files were rewritten by a parallel lane between planning and
  editing; all gate-100 edits were re-applied and verified against the
  current revisions (wrapper shape, harness helpers, and denial-lane
  behavior all match the code that exists now). The previously suspected
  by-value `Some(metadata)` test-call defect does **not** exist in the
  current `diagnostics.rs` tests; no fix was needed.
- No commits or pushes were made. All work is uncommitted on top of the
  pushed checkpoint `8f01e5a`; the joint gate-88/95/98/99 review remains
  open and this report should be read alongside
  `reports/rds-support-bundle-diagnostics.md`.
