# Gate 98: security-config CLI help-surface integration

Status: **implemented as a write-only lane — NOT compiled or executed.**
No cargo/rustc/pnpm run, no tests executed, no generation, no migrations, no
commit, no push. Everything written here still requires the normal
compile + test + review pass. Checkpoint `8f01e5a` was pushed earlier; all
work in this lane is uncommitted and no commit/push was made here.

This lane is the released CLI help-surface handoff for the gate-95
deployment-security registrations (`reports/deployment-security-config-integration.md`,
itself the config/boot/pool integration of the four domain handoffs:
`reports/additive-csp-policy-configuration.md`,
`reports/smtp-client-certificate-authentication.md`,
`reports/oidc-pki-jwt-client-assertions.md`,
`reports/aws-rds-iam-postgresql-authentication.md`). Gate 95's report noted
that CLI exposure was still owed; gate 94's completed assignment covered only
prebuilds/external-workspaces and never these flags, so this separate handoff
owns exactly the `libredev server` help surface for the security options.

## Decision: no `cli.rs`/`lib.rs` code change (justified no-change)

The `libredev server` config surface is inventory-driven by construction:
`ServerArgs::augment_args` folds `libredev_config::flag_names()` into the clap
tree (`Arg::new(flag).long(flag).value_name("VALUE").action(Set)` + the
existing `server_flag_aliases` legacy aliases), and `from_arg_matches` collects
the same inventory into `ServerArgs::to_flags()`, which `server_config_loader`
feeds through the one `loader.flags(args.to_flags())` seam. Environment
fallback lives entirely in the config engine (`ConfigLoader::with_env` +
`OVERRIDES` classification; `Env::config_vars` forwards every `LIBREDEV_*`).
Gate 95 registered every security option as a regular `OVERRIDES` binding
(`read_file: false`), so `flag_names()` already contains each canonical flag
and `env_var_names()` each canonical env name. Every flag the four contracts
require therefore already renders in `libredev server --help`, parses through
clap into the engine, and falls back to its canonical environment variable —
with zero CLI edits.

Adding static `Arg` definitions for any of these names would duplicate
registration (clap duplicate-id `debug_assert` fires), so the contracts are
met exactly as the existing pattern intends. The lane instead pins the whole
contract with focused tests (below) so the no-change is verified rather than
assumed. The existing generic pin in `tests/cli.rs`
(`server_flags_mirror_config_engine_names`) keeps coverage for any future
inventory additions too.

## Exact exposed surface (verified, all via existing machinery)

| Flag (`libredev server …`) | Environment | TOML key | Contract source |
| --- | --- | --- | --- |
| `--http-additional-csp-policy` | `LIBREDEV_HTTP_ADDITIONAL_CSP_POLICY` | `http.additional_csp_policy` | CSP report ("register the corresponding CLI option") |
| `--postgres-authentication-mode` | `LIBREDEV_POSTGRES_AUTHENTICATION_MODE` | `postgres.authentication_mode` | RDS IAM report (gate-86 config fields; CLI rides `flag_names()`) |
| `--postgres-aws-region` | `LIBREDEV_POSTGRES_AWS_REGION` | `postgres.aws_region` | RDS IAM report (explicit signer input) |
| `--oidc-client-key-file` | `LIBREDEV_OIDC_CLIENT_KEY_FILE` | `oidc.client_key_file` | OIDC PKI report (paths only) |
| `--oidc-client-cert-file` | `LIBREDEV_OIDC_CLIENT_CERT_FILE` | `oidc.client_cert_file` | OIDC PKI report (paths only) |
| `--oidc-assertion-subject` | `LIBREDEV_OIDC_ASSERTION_SUBJECT` | `oidc.assertion_subject` | OIDC PKI report assertion parameters |
| `--oidc-assertion-kid` | `LIBREDEV_OIDC_ASSERTION_KID` | `oidc.assertion_kid` | OIDC PKI report assertion parameters |
| `--oidc-assertion-x5t` | `LIBREDEV_OIDC_ASSERTION_X5T` | `oidc.assertion_x5t` | OIDC PKI report assertion parameters |
| `--oidc-assertion-lifetime-secs` | `LIBREDEV_OIDC_ASSERTION_LIFETIME_SECS` | `oidc.assertion_lifetime_secs` | OIDC PKI report assertion parameters |
| `--smtp-client-cert-file` | `LIBREDEV_SMTP_CLIENT_CERT_FILE` | `smtp.client_cert_file` | SMTP mTLS report (exact env names required for help-surface parity) |
| `--smtp-client-key-file` | `LIBREDEV_SMTP_CLIENT_KEY_FILE` | `smtp.client_key_file` | SMTP mTLS report (exact env names required for help-surface parity) |

Per-domain conclusions:

1. **CSP** — `--http-additional-csp-policy` is registered through the list
   binding already in place (`parse_strings` comma-list at the canonical key,
   empty by default). The CLI forwards the operator's value verbatim (no
   split/trim/grammar handling in `cli.rs`/`lib.rs` — neither file even
   contains "csp"); boot stays the single composition/validation point and the
   unknown-key/unknown-flag/unknown-env refusals are preserved (clap usage
   exit 2; engine `UnknownFlag`/`UnknownEnvVar`; TOML unknown keys untouched).
2. **SMTP mTLS** — the client cert/key **path** flags are already exposed with
   the exact required env names (`LIBREDEV_SMTP_CLIENT_CERT_FILE` /
   `LIBREDEV_SMTP_CLIENT_KEY_FILE`); the pair rule and path-only redaction
   boundary belong to gate 95's `validate` and reach the operator through the
   root handled-error path (verified: half pair → exit 1 naming both keys,
   nothing on stdout, no boot). No new flags were needed and none were
   invented.
3. **OIDC PKI / RDS IAM** — the required config/env fields flow through the
   gate-95 bindings; help-surface exposure is exactly the eleven rows above.
   No new authentication modes, no inline PEM options, no token options, no
   duplicate environment/config paths were added — and the test suite pins
   that no such near-miss flag exists anywhere in the tree (a *plain* path
   binding, not `flag_file`/`secret_file`, is also pinned by loading
   nonexistent paths through `--write-config`: neither the CLI nor the loader
   reads file contents at this layer; boot does).
4. **Preservation** — the gate-85 verbs (`create-admin-user`,
   `migration-preflight-check`, `oidc-migration` pass-through,
   `rotate-vapid-keypair`), the hidden `server migrate`/`server healthcheck`
   packaging verbs, the hidden root `migrate` group, the gate-94
   `prebuilds`/`external-workspaces` groups, default-no-flag behavior, and the
   handled-error/exit-code idioms (usage 2, handled 1) are all re-pinned
   unchanged. Private keys, RDS tokens, and PEM contents appear nowhere in
   help, provenance, or rendered configuration (paths only; the
   `--debug-options` table names inputs, never values).

No server route, OpenAPI surface, migration, config schema, or boot behavior
changed in this lane — the delta is tests plus this report. Gate 95's
additive config content stays with the surface owner.

## Files changed

- `crates/libredev-cli/tests/gate98_security_config_help.rs` (new) — focused
  help-surface suite:
  - inventory: every canonical flag appears exactly once in `flag_names()`
    and every canonical env name exactly once in `env_var_names()`;
  - help: `server --help` documents each flag with the shared `<VALUE>`
    placeholder, the clap tree passes `debug_assert()`, each security flag is
    registered exactly once on the server parser with no aliases, and no
    inline-PEM/token/secret/replacement-policy near-miss flag exists
    anywhere;
  - parsing: the CSP list passes through clap as one raw value (the engine's
    `parse_strings` binding is the only parser), and flags round-trip through
    the existing machinery into the resolved TOML (`additional_csp_policy`
    array entries, smtp/oidc path keys, postgres mode/region);
  - environment fallback: `--debug-options` attributes all eleven canonical
    env names to their bindings (`env` source rows), flag rows name the flag
    as origin, and no configured value ever appears in the source table;
  - defaults: no flag/variable keeps `additional_csp_policy = []` and renders
    none of the credential fields (byte-identical surface for existing
    deployments); an empty flag value resolves to the same empty list; the
    source table shows the `default` layer;
  - handled errors: closed-set `postgres-authentication-mode` refusals for
    flag and env (exit 1, stdout empty, message names the valid set), the
    half-configured SMTP pair refusal before any connection, unknown
    near-miss flag → usage exit 2, unknown near-miss env → engine refusal;
  - non-disclosure: help, rendered config, and the refusal texts carry no PEM
    armor or key material;
  - source invariants: none of the eleven flag/env names is hardcoded in
    `cli.rs`/`lib.rs`, the `flag_names()` fold/collect/merge passes and the
    single `loader.flags(args.to_flags())` seam appear exactly once, and the
    CLI sources contain no CSP logic;
  - gate-85/gate-94 trees: visible/hidden verbs, hidden root `migrate`, and
    representative parses (including the `oidc-migration --` pass-through
    tail) are unchanged.
- `reports/security-config-cli-help.md` (this report).

`crates/libredev-cli/src/cli.rs` and `crates/libredev-cli/src/lib.rs` were
deliberately left unchanged (no-change decision above). No gate-95 domain/
config/boot/pool/notify/middleware module, gate-94 command implementation,
`client/lib.rs`, generated file, OpenAPI surface/inventory, authorization
core, migration SQL, Svelte file, or other active-lane file was touched.

## Blockers / notes (exact)

1. **Compilation and tests were not run** (lane rule). No build, test,
   clippy, format, generation, migration, commit, or push was executed.
2. Expected surface is **CLI-only**: zero new server route, migration, or
   OpenAPI schema change.
3. **Out-of-scope observation**: the RDS report's diagnostics handoff
   (support-bundle output must project only `SupportBundleMetadata`) is a
   support-bundle *content* task in `support_bundle.rs`/`diagnostics.rs`,
   which are not help-surface files and not owned by this lane; it is not
   yet wired there and remains a separate handoff for that owner. This lane
   neither implemented nor regressed it.
4. Help prose: the inventory pattern intentionally renders config flags with
   bare `<VALUE>` placeholders (every existing config flag behaves the same);
   per-flag documentation strings would be a surface-wide change beyond this
   lane and were not invented for the new flags only.

## Validation still required (not run here)

```text
cargo check -p libredev-cli --all-targets
cargo test -p libredev-cli
cargo clippy -p libredev-cli --all-targets
cargo fmt --all -- --check
```

Plus focused `--help` smokes for every newly exposed flag, e.g.:

```text
cargo run -p libredev-cli --bin libredev -- server --help   # each of the
# eleven flags --http-additional-csp-policy, --postgres-authentication-mode,
# --postgres-aws-region, --oidc-client-key-file, --oidc-client-cert-file,
# --oidc-assertion-subject, --oidc-assertion-kid, --oidc-assertion-x5t,
# --oidc-assertion-lifetime-secs, --smtp-client-cert-file,
# --smtp-client-key-file must appear as --<flag> <VALUE>
cargo run -p libredev-cli --bin libredev -- server --debug-options   # the
# eleven FLAG/ENV rows render with the default source
```

and confirmation that `server --help` still lists the gate-85 verbs with
`migrate`/`healthcheck` hidden and the root help still lists the gate-94
groups.
