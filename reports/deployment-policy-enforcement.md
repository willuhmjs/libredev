# Deployment-policy enforcement: `disable_password_auth` & `disable_user_secret_file_path`

Companion lane to `reports/deployment-policy-config-root.md` (config + boot
selection, owned elsewhere). This lane wires the **consumers** of the two
deployment switches and the UI honesty around them, and pins everything with
tests. Nothing here touches the OpenAPI surface: `AuthMethods.password` and
`/deployment/user-secrets/capabilities` are already registered wire shapes —
the switches flip VALUES, never schema.

## Configuration contract (consumed, not owned)

Two top-level `ServerConfig` (= `Deployment`) booleans, Coder-flag parity:

| Field | Env | CLI flag | Default |
| --- | --- | --- | --- |
| `disable_password_auth` | `LIBREDEV_DISABLE_PASSWORD_AUTH` | `--disable-password-auth` | `false` |
| `disable_user_secret_file_path` | `LIBREDEV_DISABLE_USER_SECRET_FILE_PATH` | `--disable-user-secret-file-path` | `false` |

Consumers read `state.config.disable_password_auth` directly; the secrets
lane consumes the file-path switch as the boot-selected
`DeliveryPolicy { file_path: FilePathPolicy::Blocked|Allowed }` injected into
`SecretsService` (selection lives in `boot.rs`, config-lane owned).

## Enforcement matrix — `disable_password_auth`

Server-side (`crates/libredev-server/src/authn/handlers.rs`,
`users/users_handlers.rs`). Refusal posture:
`403 FORBIDDEN` — "Password authentication is disabled by the deployment
administrator." No role is exempt (owners included). `/auth/methods`
publishes `password: false` publicly first, so refusals add no oracle.

| Path | Status when set | Where |
| --- | --- | --- |
| `GET /auth/methods` | `password: false` | `methods` handler |
| `POST /auth/session` (password login) | 403 before any credential check | `login` |
| `POST /auth/otp/request` | 403 before any store write | `otp_request` |
| `POST /auth/otp/change-password` | 403 before OTP verification | `otp_change_password` |
| `POST /users` with a human + non-empty `password` | 403 + `validations[0].field = "password"` | `create_user` |
| `POST /users` password-free human / service account | unaffected | `create_user` |
| `POST /bootstrap` (first-run) | **unaffected** — separate `initial_setup` policy | `bootstrap` |
| `PUT /users/{user}/password` (admin reset) | **available** — RBAC-gated break-glass | `change_password` |
| `PUT /users/me/password` (self change) | **available** — credential management, not sign-in | `change_password` |
| Passkeys / OIDC / device flow / PATs / agent tokens | unaffected | — |

Deliberate semantics:
- **Bootstrap independence.** Disabling steady-state password sign-in must
  never strand an unclaimed deployment; the first-owner claim stays governed
  by `initial_setup` alone (setup token, password form).
- **Break-glass resets.** Admin reset (`update` on `user`) and authenticated
  self-change remain: the switch is a sign-in kill switch. The stored
  password simply cannot authenticate until re-enablement — the UI says so
  (below).
- **Provisioning split.** Blocking *password-based* creation (non-empty
  password on a human) closes the provisioning hole without banning
  passwordless human accounts, whose row carries no credential while sign-in
  is off.

## Enforcement matrix — `disable_user_secret_file_path`

Already enforced end-to-end by the secrets module; this lane **verified the
consumers and pinned them with new tests** rather than rewriting them:

- Create (`secrets/mod.rs`) and update guards: file targets refused by field
  name; retargeting a stored path refused; re-stating the stored path verbatim
  is a no-op; unrelated patches preserve the stored path (no destructive
  rewrite).
- Batch import (`secrets/batch.rs`): file-target entries refused; env-target
  imports keep flowing (imports are env-only by format).
- Delivery (`secrets/policy.rs` `resolve_delivery`): `Blocked` drops file
  targets; env targets keep delivering the value.
- Agent manifest (`SecretsService::manifest_specs_for_*`, consumed by
  `agents/manifest.rs`): no `file_path` spec ships while blocked; on
  re-enable, delivery resumes from the preserved path without operator action.
- Capabilities (`secrets/http.rs`): `GET /deployment/user-secrets/capabilities`
  reports `file_path_delivery_enabled` from the injected policy.
- Rust SDK: `vault_capabilities()` already surfaces the flag
  (`crates/libredev-client/src/endpoints.rs`) — verified, unchanged.

## UI changes (Svelte)

- `site/src/routes/(auth)/login/+page.svelte` — (pre-existing) honest
  disabled state keyed on `methods.data.password`; unchanged.
- `site/src/routes/(auth)/reset-password/+page.svelte` — (pre-existing)
  disabled posture; unchanged.
- `site/src/routes/(auth)/reset-password/change/+page.svelte` — NEW honest
  disabled state: redemption is server-refused (403) while the switch is set,
  so the page shows "Password authentication is disabled… Contact an
  administrator" instead of a form that can only fail; submit also guards.
- `site/src/routes/(app)/users/[user]/+page.svelte` — password dialog gains a
  **break-glass warning** when `GET /auth/methods` reports `password: false`:
  the reset stays available (RBAC), but says the saved password "cannot be
  used to sign in until an administrator re-enables password authentication."
- `site/src/routes/(app)/users/new/+page.svelte` — initial-password input is
  disabled (with honest copy) when the deployment disables password auth;
  password-free account creation stays available.
- Settings/secrets file-path input — (pre-existing) gated on
  `file_path_delivery_enabled` from capabilities; unchanged.

## Tests written (NOT yet executed — validation deferred by instruction)

Rust (in-file / integration):
- `authn/handlers.rs`: `methods_report_the_password_switch` (default true,
  flipped false); `disabled_password_auth_refuses_owner_login_but_bootstrap_stays_independent`
  (bootstrap 201 + owner login 403 + default-path login 201);
  `disabled_password_auth_refuses_otp_request_and_redemption` (403 posture,
  no passcode stored, password untouched, default path still 401).
- `tests/users_api.rs`: fixture gained `Ctx::start_with` (config tuning);
  US-11 pins refused password provisioning (owner included, field named),
  password-free human create, unaffected service account, and working
  break-glass admin reset.
- `tests/secrets.rs`: `blocked_file_path_policy_gates_writes_preserves_paths_and_resumes_delivery`
  — blocked create refused by name; env + batch continue; stored dual-target
  row survives blocked updates verbatim; retarget refused; manifest ships no
  file specs while blocked and resumes from the preserved path after
  re-enable.
- `tests/user_secrets_api.rs`: fixture gained `fixture_with_policy`;
  `blocked_deployment_reports_capabilities_and_preserves_stored_targets`
  — capabilities `false`, file create 400 `file_path`, env create OK, stored
  path preserved through patches, retarget 400, verbatim re-state no-op.
- `crates/libredev-config/tests/deployment_policy_enforcement.rs` (NEW file;
  `lib.rs` untouched): defaults false, TOML/env/flag loads for both switches,
  orthogonality + layering. **Compiles only after the config-root lane lands
  the two `ServerConfig` fields** — the known cross-lane dependency.

TypeScript (vitest):
- `site/src/routes/(auth)/password-switch.test.ts` (NEW, render-based):
  login + both recovery pages render forms when enabled and the honest
  disabled posture (request AND redemption) when `password: false`.
- `site/src/routes/(app)/users/route.test.ts`: new "deployment password
  switch wiring" describe pins the break-glass dialog warning and the
  disabled create-time password field.

## Pending validation

- `cargo test -p libredev-server` (authn in-file, `users_api`, `secrets`,
  `user_secrets_api` — the last three TestPg-gated) and
  `cargo test -p libredev-config` (config test requires the config-lane
  fields; until then the file does not compile — expected ordering, not a
  defect in this lane).
- `pnpm -C site test` (new + extended vitest files), plus `svelte-check`/lint
  for the four touched Svelte pages.
- Config/boot: `boot.rs` must inject `FilePathPolicy::Blocked` when
  `disable_user_secret_file_path` is set (config-lane owned; the secrets
  tests exercise the injected-policy seam this depends on).
