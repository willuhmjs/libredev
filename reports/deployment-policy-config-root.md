# Deployment-policy config root (password auth + user-secret file paths)

Config/boot root for the two deployment-policy findings: the runtime
password sign-in kill switch and the user-secret file-path delivery kill
switch. This lane owns the configuration surface and the boot-time policy
selection only; the enforcement lanes own reading these flags at request /
delivery time.

## Owned surface and invariants

- **Two new `ServerConfig` switches** (`libredev-config/src/lib.rs`), both
  `bool`, both default `false` (historical behavior preserved):
  - `disable_password_auth` — deployment-wide password sign-in kill switch
    (Coder `DisablePasswordAuth` counterpart). Carries intent only; the
    authentication enforcement lane refuses password sign-ins at runtime.
  - `disable_user_secret_file_path` — deployment-wide user-secret file-path
    delivery kill switch (Coder `DisableUserSecretFilePath` counterpart).
    Boot maps it onto the secrets service's `FilePathPolicy` (below).
- **Independent LibreDev-owned bindings**, one `OVERRIDES` entry each, so
  flag/env/TOML inventories, provenance, `debug_options`, and the
  inventory-driven CLI flag surface pick them up automatically:
  - flag `--disable-password-auth` / env `LIBREDEV_DISABLE_PASSWORD_AUTH` /
    TOML `disable_password_auth`
  - flag `--disable-user-secret-file-path` / env
    `LIBREDEV_DISABLE_USER_SECRET_FILE_PATH` / TOML
    `disable_user_secret_file_path`
  - Env names follow the canonical derivation (kebab flag → upper snake with
    `LIBREDEV_`), which the existing inventory test enforces.
- **Validation posture.** Each switch is validated at parse time in every
  layer: strict bool parsing for flags/env (a bad value surfaces as
    `ConfigError::InvalidValue` naming the env var or `--flag`), the
    `deny_unknown_fields` TOML schema for files, and the engine's
    unknown-`LIBREDEV_*`-variable rejection. Cross-field validation is
    deliberately empty for these switches (`validate()` carries the
    rationale as a comment): neither implies the other, and neither may
    entangle the `initial_setup` bootstrap policy, so all four combinations
    validate.
- **Boot policy selection** (`boot.rs`). The single production
  `SecretsService::new` construction site now builds
  `DeliveryPolicy { file_path: decide_file_path_policy(deployment.disable_user_secret_file_path) }`
  instead of `DeliveryPolicy::default()`. `decide_file_path_policy` is a
  pure `decide_*`-family function (same testable pattern as `decide_boot`):
  flag false → `FilePathPolicy::Allowed` (byte-identical to the previous
  boot behavior), flag true → `FilePathPolicy::Blocked`.
- **Preservation invariants** (properties of the existing centralized
  delivery policy in `secrets/policy.rs`, unchanged here and pinned by new
  boot tests): while blocked, env targets still deliver; the block renders
  file targets empty per candidate and never rewrites stored `file_path`
  values (no destructive rewrite); a later boot with the flag back at its
  default (`Allowed`) resumes delivery for the same stored paths. Boot
  carries no state beyond the selected enum, so re-enablement is just a
  reboot.
- **Bootstrap independence.** `initial_setup.password_enabled` and the
  first-run one-time-setup-token decision (the C11 matrix) were not
  touched. `disable_password_auth` is a separate option with its own
  binding; tests pin that turning it on leaves `initial_setup` untouched
  and a tokenless first boot still mints its setup token, and that the
  bootstrap switch never implies the runtime kill switch.

## Files changed

- `crates/libredev-config/src/lib.rs` — the two fields (+ docs), defaults,
  two `OVERRIDES` bindings, validation-posture note in `validate()`'s doc.
- `crates/libredev-config/src/tests.rs` — focused tests (appended; no
  existing test edited): defaults; every config layer for each switch
  (env/flag/TOML incl. explicit-false re-enable); independence matrix;
  per-layer provenance and precedence (flag > env > TOML > default) with
  per-option isolation; TOML render/reload roundtrip; non-boolean rejection
  per layer; all-combinations validation with bootstrap independence;
  kill-switch vs `initial_setup` distinction.
- `crates/libredev-server/src/boot.rs` — `FilePathPolicy` import,
  `decide_file_path_policy`, policy selection at the existing
  `SecretsService::new` site, and boot tests: selection matrix (default
  deployment boots `Allowed`), blocked-policy behavior through
  `resolve_delivery` (env survives, file suppressed, stored candidate paths
  unchanged), re-enable resumes delivery for the unchanged stored paths,
  and first-run bootstrap unaffected by `disable_password_auth`.
- `reports/deployment-policy-config-root.md` — this report.
- Addendum work (job-timeout reaper mapping, see the addendum below): the
  three `[provisioner]` fields, bindings, and the validation rule in
  `libredev-config/src/lib.rs` (+ 4 tests in `tests.rs`);
  `job_timeouts_from_config` and its boot call site in `boot.rs` (+ 4 boot
  tests); timeout-aware spawn variants in
  `crates/libredev-server/src/provisionerd_host/mod.rs`; addendum appended
  to `reports/provisioner-job-timeout-reaper.md`.

## Deliberately untouched (enforcement / second-lane handoffs)

- `authn/handlers.rs`, `users/users_handlers.rs` — password refusal points
  read `state`'s `ServerConfig.disable_password_auth` (already exposed
  through the existing server configuration); the enforcement lane wires
  them.
- `secrets/mod.rs`, `secrets/policy.rs`, `secrets/build.rs`, `secrets/http.rs`
  — the consumers already honor `FilePathPolicy`; they receive the
  boot-selected value through the existing `SecretsService::new` parameter
  and were not edited.
- First-run bootstrap (`initial_setup.*`, setup-token minting, bootstrap
  409 gate) — unchanged by design.
- No OpenAPI/authorization-core/generated-file changes. The config surface
  is the two canonical kill-switch pairs plus the three reaper knobs
  documented in the addendum (see below); exact key naming tweaks, operator
  docs/inventory regeneration, and enforcement handoffs are left to the
  second lane.

## Validation status

**Not executed.** Per this lane's constraints no build, `cargo test`, or
`cargo clippy`/`fmt` run was performed. All new tests (config: 13 functions;
boot: 8 functions, addendum included) are written but still require `cargo
test -p libredev-config -p libredev-server` (boot tests are unit tests; the
DB-free delivery tests exercise the pure policy path only) plus `cargo
fmt`/clippy to confirm.

## Addendum — provisioner job-timeout reaper mapping

Status: **mapping completed** (same write-only constraints; validation as
above). This lane also implemented the two handoffs of
`reports/provisioner-job-timeout-reaper.md`; that report carries the
matching addendum.

- **Config keys** (`libredev-config/src/lib.rs`), three new options on the
  existing `ProvisionerConfig` / `[provisioner]` section, each with an
  independent flag/env/TOML binding and default numerically equal to the
  detector's conservative built-ins (unconfigured = built-in behavior, not
  disabled):
  - `provisioner.hung_after` — `--provisioner-hung-after` /
    `LIBREDEV_PROVISIONER_HUNG_AFTER`, default 30 minutes. Zero disables
    the hung arm only.
  - `provisioner.pending_after` — `--provisioner-pending-after` /
    `LIBREDEV_PROVISIONER_PENDING_AFTER`, default 10 minutes. Zero disables
    the pending arm only.
  - `provisioner.batch_limit` — `--provisioner-timeout-batch-limit` /
    `LIBREDEV_PROVISIONER_TIMEOUT_BATCH_LIMIT`, default 64. Zero disables
    the whole detector.
  Durations use the crate-wide whole-second grammar (bare integer seconds or
  `ms`/`s`/`m`/`h`/`d` suffix; unsigned, so negatives are parse-time errors
  naming the key). `validate()` gained exactly one rule: a negative
  `batch_limit` is refused as a typo (0 is the documented off switch); zero
  always validates for every knob because zero is the documented disable.
  The two kill switches, their bindings, and the `decide_file_path_policy`
  boot selection are untouched by this addendum, and first-run bootstrap
  independence stands unchanged.
- **Boot mapping** (`crates/libredev-server/src/boot.rs`): pure
  `job_timeouts_from_config(&ProvisionerConfig) -> JobTimeouts` maps config
  values verbatim — zeroed arms reach the detector untouched so
  `JobTimeouts::enabled()` stays the sole arbiter — converting whole-second
  `Duration` to `chrono::TimeDelta` and clamping out-of-range windows to
  `TimeDelta::MAX` rather than failing boot. The daemon-plane spawn site
  calls the new `provisionerd_host::spawn_psk_plane_with_external_auth_and_job_timeouts`
  with `job_timeouts_from_config(&state.config.provisioner)`; that
  server-crate glue (the only host file touched) threads the value through
  `DaemonService::with_job_timeouts`. Every pre-existing host entry point
  keeps its signature and delegates with `JobTimeouts::default()`, so
  existing embedders and integration tests are behaviorally unchanged. No
  `libredev-provisionerd` file was edited.
- **New tests** (written, not executed): config `tests.rs` +4 (defaults vs
  detector constants; per-knob env/flag/TOML parsing with provenance,
  precedence, and render roundtrip; zero/disabled arms per layer with
  fully-disabled validation; boundary 1 s / batch 1 plus negative-batch
  validation refusal and negative/garbage duration rejection by key name);
  `boot.rs` +4 (unconfigured deployment maps to `JobTimeouts::default()` and
  stays enabled; custom values map verbatim; zeroed arms yield
  `JobTimeouts::DISABLED` / per-arm-disable / batch-off `enabled()`
  semantics; oversized durations clamp).


## Addendum (2026-12-23 20:50): reaper mapping handoff — CODE-COMPLETE, validation pending

As recorded in `reports/openapi-surface-integration.md` (gates 30/37):
the reaper timeout-keys + boot mapping assigned to this lane has landed
**in source** — `libredev-config/src/lib.rs`
`provisioner.hung_after`/`provisioner.pending_after`/`provisioner.batch_limit`
(independent flag/env/TOML bindings, whole-second parsing, negative-batch
refusal, zero = documented disable; defaults 30 min / 10 min / 64) and
`boot.rs` pure `job_timeouts_from_config` passing values verbatim to the
daemon-plane spawn, clamping oversized durations to `TimeDelta::MAX`;
`provisionerd_host/mod.rs` adds external-auth-and-job-timeouts spawn
variants with existing entry points delegating `JobTimeouts::default()`.
Four config + four boot tests were written but NOT executed; no build,
clippy, or fmt ran. The handoff is complete **in source only** —
validation and the operator-docs / generated-usage-text regeneration
remain outstanding and are tracked by the integration report's gates.
