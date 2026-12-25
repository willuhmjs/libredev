# OIDC issuer-migration analysis and guided recovery

Date: 2026-12-24
Lane: write-only implementation; no build, test, deployment, or live-system access

## Security decision

When a deployment's identity provider changes its issuer URL (realm rename,
host move, `http` → `https` upgrade), every `user_identities` row keyed on
`(method, issuer, external_id)` silently stops matching what the new
provider asserts, and OIDC sign-in breaks for the whole affected
population. This lane implements the operator workflow around that event:
issuer-grouped affected-population analysis (DRY-RUN default), a
confirmation-gated guided recovery that re-keys **only same-subject**
identity rows, and honest routing of everyone else to the existing verified
conversion flow.

The workflow is informed by the behavioral owner repair flow in
`/home/will/git/coder` (`server_fix_oidc_links`, `coderd/authlink`), but it
is **not** a port and copies no representation from it
(`LICENSE.enterprise`). In particular Coder's `linked_id` reset is
deliberately *not* modeled: resetting links is the silent identity reset
this lane refuses. The repository remains under `AGPL-3.0-only`
(`LICENSE`).

Hard refusals, enforced in code and tested:

* **No email-based linking.** The relink path moves a row keyed on the
  provider subject (`sub`) only, never an email match (consistent with the
  `user_identities` DDL comment in `0001_baseline_core.sql`).
* **No cross-issuer identity merging.** If a source issuer's subject is
  already linked to a *different* account under the target issuer, the
  entire plan is refused (`SubjectCollision`), at plan time and again under
  the transaction; the accounts are reported for manual review.
* **No automatic recovery without subject-continuity evidence.**
  `assess_subject_continuity` accepts exactly two evidence classes derived
  from both providers' discovery documents — an identical `jwks_uri`
  (same provider instance, renamed URL) or an identical explicit
  `sector_identifier_uri` anchoring pairwise subjects — and otherwise
  returns `Unverified`, which refuses the write and names the verified
  conversion endpoint instead. Absence of proof is never a pass.
* **No silent writes.** Dry-run is the default; the write path requires an
  explicit `--confirm-issuer <target>` that must match the target issuer
  exactly (modulo canonical spelling). The planner refuses before producing
  a plan without it.
* **No account takeover, no session revocation.** A same-subject relink
  does not change who a user is: `api_keys` (sessions/PATs) are untouched
  by design (`sessions_revoked` is a visible, tested `0`). Routed users
  keep their password sessions so they can reach the conversion flow.
* **Credential non-disclosure.** The identity projection selects no
  `oauth_*`, `claims`, or secret column; no type carries token material;
  every URL that reaches an error or report goes through `redact_url`
  (userinfo/query/fragment stripped), so `https://user:pass@idp/…` is both
  refused and echoed harmlessly.

## Shape and ownership

| File | Role |
| --- | --- |
| `crates/libredev-server/src/oidc/issuer_migration.rs` | NEW. The whole domain workflow: issuer URL policy, discovery (+SSRF), continuity assessment, analysis, planner, `MigrationStore` trait, `PgIssuerMigrationStore` (production) and `InMemoryIssuerMigrationStore` (tests), audit event builders, operator renderers, 25 unit tests. |
| `crates/libredev-server/src/oidc/mod.rs` | EDITED. One line added: `pub mod issuer_migration;` (directly-related oidc module, as scoped). |
| `crates/libredev-cli/src/oidc_migration.rs` | NEW. **UNREGISTERED** operator command: `parse_invocation`, injectable-seam `run`, database binding `execute` + `resolve_operator`, 7 unit tests. Compiles without `cli.rs`/`lib.rs` changes. |
| `crates/libredev-server/tests/oidc_issuer_migration_pg.rs` | NEW. PostgreSQL acceptance suite (5 tests, skips without `TestPg`, same `*_pg` idiom as `oidc_reconcile_pg.rs`). |
| `reports/oidc-issuer-migration-recovery.md` | This report. |

No migration, no HTTP route, no OpenAPI/inventory/client/Svelte change.
`crates/libredev-cli/src/lib.rs`, `crates/libredev-cli/src/cli.rs`, the
gate-75/76–79 files, `boot.rs`, `libredev-config`, `net.rs`, and the
authorization core were **not** edited. The server crate already exports
`pub mod oidc;` (`lib.rs:64`), so no server `lib.rs` change is needed.

## Domain workflow (`oidc::issuer_migration`)

1. **Offline issuer URL policy** — `validate_issuer_url`: HTTPS only
   (opt-in `--allow-insecure-http` for vetted private issuers), real host,
   no userinfo/query/fragment. `normalize_issuer` equates spelling
   variants (scheme case, trailing slash) for honest grouping.
2. **Discovery** — `discover_issuer` fetches
   `…/.well-known/openid-configuration` behind the `DiscoveryFetcher`
   seam. The production `PinnedDiscoveryFetcher` reuses
   `crate::net::validated_dial` (resolve-once-then-pin DNS-rebinding
   guard, same posture as `oidc/provider.rs`), `Policy::none()` redirects,
   10 s timeout, 256 KiB cap. Private ranges follow the provider-dial
   posture (the issuer is admin config; always-blocked ranges refuse
   regardless). Tests script the seam — no test dials a provider, and the
   dial-guard test uses IP literals only so even DNS is out of the
   picture. The parsed document must assert the requested issuer and offer
   `public`/`pairwise` subject types; credential-carrying endpoints
   refuse.
3. **Analysis (DRY-RUN default)** — `MigrationStore::list_identity_links`
   projects live OIDC links (username, status, `can_verify_conversion`,
   issuer, subject — no secrets) plus an orphan-row count; `analyze`
   groups per normalized issuer and classifies STALE/CURRENT/UNKNOWN
   against the configured `oidc.issuer`; `render_analysis` prints the
   affected population with per-account notes (no subject / suspended /
   "verified conversion needs an owner").
4. **Planning** — `plan_recovery(snapshot, request)` is pure and refuses
   (no plan, no write) unless: distinct normalized issuers; target equals
   the deployment's configured issuer; the source issuer actually appears
   in the snapshot; the operator's literal confirmation matches; and
   continuity evidence is not `Unverified`. Eligible rows become
   `RelinkRow`s (identity id + verbatim stored issuer + subject as the
   apply guards). Everything else is *routed*, never written: subject-less
   rows → `VerifiedConversion` (self-serviceable, password proof) or
   `ConversionNeedsOwner` (passwordless/suspended accounts — honest about
   needing an owner break-glass); multi-subject accounts and target-side
   collisions → `ManualReview`. A same-account subject already at the
   target is an idempotent skip (`already_current_accounts`).
5. **Apply (PostgreSQL)** — one transaction per run:
   `pg_advisory_xact_lock` (own key, mirroring the first-user idiom),
   re-verify the actor's site-`owner` role inside the tx (same predicate
   as `users/store.rs::has_site_owner_role`), then per row: re-guard
   `(id, method, issuer, external_id, user_id)` exactly (drift ⇒
   `StalePlan`), probe the target side for the subject across **all
   observed issuer spellings** with a conservative `lower`+slash-trim
   comparison (collision ⇒ `SubjectCollision`; over-matching fails safe),
   then `UPDATE … SET issuer = <canonical target>, oauth_access_token = '',
   oauth_refresh_token = '', oauth_expiry = NULL` — stale-issuer provider
   tokens cannot refresh at the new issuer, and the next OIDC login
   re-establishes them. Per-user audit (`write` on `user` with the exact
   `oidc_issuer` diff) plus one batch summary row (resource type
   `oidc_issuer_migration`, resolved by name — no lookup-table migration)
   go through `AuditRecorder::record_tx`, so mutation and trail commit or
   roll back together. Any error anywhere returns without commit: zero
   partial migrations, zero orphan audit rows.
6. **Sessions** — by design untouched: no `api_keys` statement exists in
   the module; `RelinkOutcome.sessions_revoked` is the tested assertion.

## Operator CLI (unregistered command)

```text
libredev server oidc-migration --from <OLD> --to <NEW> --as <OWNER>
# then, after reviewing the dry-run report:
libredev server oidc-migration --from <OLD> --to <NEW> --as <OWNER> \
    --confirm-issuer <NEW> [--allow-insecure-http]
```

`run` takes injected seams (`MigrationStore`, `DiscoveryFetcher`) so the
whole operator experience — dry-run preview banner, honest "a confirmed
run would refuse: …" surfacing, apply report — is unit tested with no
database and no network. `execute` is the thin production binding:
`resolve_operator` (live user + site owner, fail-fast; the tx re-verifies
anyway), `PgIssuerMigrationStore` over `SqlAuditStore` (exporters off —
the durable `audit_logs` rows are the CLI's obligation, webhook fan-out
stays the server process's business), `PinnedDiscoveryFetcher`, and the
deployment's configured issuer from `oidc.issuer`. The command connects
directly to the database (like `server migrate`); there is intentionally
no new HTTP route, so this is a break-glass operator action, and the
in-transaction owner re-check is the durable authority.

The dry-run preview internally builds the plan with a *synthetic*
confirmation to render "what a confirmed run would do"; that plan value is
discarded — only a plan built from the operator's literal
`--confirm-issuer` string reaches `apply_relink`.

## Handoffs (integration lane — exactly what to add)

The command is intentionally NOT wired into the CLI entry points (lane
boundary). Two additive registrations finish it:

1. `crates/libredev-cli/src/lib.rs` — module list (lines 8–26): add
   `pub mod oidc_migration;` (suggested spot: after `pub mod migrate;`,
   line 15).
2. `crates/libredev-cli/src/cli.rs` — inside `pub enum ServerCommand`
   (lines 336–361), add a variant carrying the raw tail, e.g.
   ```rust
   /// Analyze / repair OIDC identity links after an issuer migration
   OidcMigration {
       /// Flags for the migration workflow (see `parse_invocation`):
       /// --from/--to/--as/--confirm-issuer/--allow-insecure-http
       #[arg(last = true)]
       args: Vec<String>,
   },
   ```
   (`last = true` keeps the hand-rolled parser authoritative; alternatively
   mirror the five flags as clap options and construct `Invocation`
   directly.)
3. `crates/libredev-cli/src/lib.rs` — in the `server()` dispatch (existing
   arms at lines 4431–4483), add an arm modeled on `ServerCommand::Migrate`
   (line 4468):
   ```rust
   Some(ServerCommand::OidcMigration { args: raw }) => {
       let config = server_config_loader(&args, env).load()?;
       let pool = libredev_server::boot::connect_pool(&config).await?;
       let configured = config.oidc.as_ref().map(|o| o.issuer.clone());
       let invocation = oidc_migration::parse_invocation(&raw)?;
       let report = oidc_migration::execute(&pool, &invocation, configured).await?;
       // print `report`; nonzero exit on Err(CliError) per the file's
       // existing Env/exit-code idiom.
   }
   ```
   `connect_pool` is `pub` at `boot.rs:1155` (call-only, unedited). If
   `config.oidc` is `None`, `execute` still runs analysis (`UNKNOWN`
   groups) but every recovery attempt refuses — that posture is deliberate.

## Tests written but NOT executed

Server unit tests (`oidc::issuer_migration::tests`) — planned, not run:
issuer acceptance/refusal incl. credential smuggling and redaction,
normalization, wellknown joining, dial-guard refusals (loopback/metadata/
unspecified/IPv6 loopback even opted-in; private gated on opt-in),
document validation (mismatched `issuer`, userinfo endpoints, missing
subject types, http endpoints), continuity (same-jwks pass, shared-sector
pass, public-only and sector-drift refuse), analysis grouping/edges,
rendering/serialization credential-free assertions, planning refusals
(dry-run default, mismatch, unverified, off-config target, noop, nothing
stale), edge routing (`VerifiedConversion`/`ConversionNeedsOwner`/
`ManualReview`, idempotent skip), in-memory apply (move+token clear+
sessions kept, audit-failure rollback, per-user+batch events, unauthorized
actor, post-plan drift, collision at a variant spelling), event-shape
credential-free checks.

CLI unit tests (`oidc_migration::tests`) — planned, not run: parse rules
(required/unknown/duplicate/value-eating flags), dry-run preview writes
nothing, confirmed run applies and reports "no sessions revoked",
unverified-continuity refusal names `oidc/convert`, confirmation mismatch
and off-config target refuse without writes, dry run surfaces preview
refusals honestly.

PostgreSQL acceptance (`tests/oidc_issuer_migration_pg.rs`) — planned, not
run: happy path (trailing-slash source grouped and canonicalized, tokens
cleared, subject unchanged, session row alive, one batch + N per-user
audit rows with correct summary JSON and no token text), non-owner refusal
with zero writes, post-plan collision aborting the whole transaction
(clean row and its tokens untouched, zero audit), post-plan drift
(`StalePlan`, full rollback), snapshot honesty over the real schema
(orphans counted, soft-deleted users excluded, subject-less and
passwordless accounts reported).

Expected follow-ups the runner may hit: import ordering under
`rustfmt`, the exact `CliError` → exit-code mapping when the dispatch arm
lands, and `TestPg` availability for the `_pg` suite (skips otherwise).

## Validation (for the runner; none executed in this lane)

```bash
cargo fmt --all -- --check
cargo clippy -p libredev-server -p libredev-cli --all-targets -- -D warnings
cargo test -p libredev-server oidc::issuer_migration
cargo test -p libredev-cli oidc_migration
cargo test -p libredev-server --test oidc_issuer_migration_pg
```

## Deviations and honest notes

* The CLI audit recorder runs `without_exporters()` (durable rows only).
  Wiring deployment webhook export for CLI-initiated migrations is a
  possible follow-up, not a safety gap.
* The apply-side target-collision probe compares `lower(rtrim(issuer))`
  against the plan's variants: lower-casing URL *paths* can over-match
  (two targets differing only in path case would falsely collide). That
  fails safe — it refuses and routes to manual review — and mirrors the
  in-memory guard's posture.
* Recovery runs as a direct-database operator action (no HTTP
  authentication context), so audit rows are `AuditEvent::background`
  events attributed to the `--as` operator, with the in-transaction
  site-owner re-check as the durable authorization gate. `user_id`/
  `organization_id` nil-defaults in `audit_logs` follow the existing
  recorder behavior for background events.
* Stored IdP token columns for migrated rows are cleared transactionally
  (they cannot refresh against the new issuer); routed users' rows are
  never touched, and no sessions anywhere are revoked by this workflow.
* No new route/migration: verified conversion (`POST /users/{user}/
  oidc/convert`) remains the only interactive re-link path, and its
  password-proof/owner-authorization requirements are inherited unchanged.
