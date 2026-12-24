# Mounted domain SDK modules + account recovery lane

Scope: typed Rust SDK coverage for the domain surfaces the server mounts
outside the frozen OpenAPI snapshot — workspace-app management (lane 3A),
account recovery and provider-account conversion (lane 3B), the
agent-firewall management/audit plane (lane 3F), owner-scoped Web Push
(lane 3G), and token-key rotation administration (lane 3H) — plus the
follow-up additive appearance extension (`theme_mode` / `theme_light` / `theme_dark` /
tri-state `terminal_font_size`, reconciled against the filed
`reports/appearance-accessibility-lane.md`). All work is client/types
SDK code with wiremock contract tests; no CLI, Svelte, server, `endpoints.rs`, `openapi.rs`/`openapi.json`, OpenAPI inventory,
`users/appearance.rs`, migrations, or generated file was touched.
`reports/domain-sdk-modules-account-recovery.md` is this file.

**This lane was write-only: nothing was built, compiled, or tested (no
cargo/rustc/pnpm invocations). All validation steps are listed in the
handoff at the bottom and remain required.**

## Files owned by this lane

Types crate (`libredev-types`):

- `crates/libredev-types/src/apps.rs` (extended) — 3A management DTOs
  appended to the existing app view file: `AppHealthcheckInput`
  (url required, interval/threshold omitted ⇒ server defaults 60000/1),
  `AppRegistration` (POST body: agent-declared coordinates only, no
  sharing field), `AppPatch` (PATCH body: user-managed fields only,
  `share_level` spelling, `group: Option<Option<String>>` tri-state with
  `clear_group()`), and the `AppList` `{"apps": […]}` envelope. The
  request DTOs deliberately carry no `ToSchema` derive (nested option /
  free-form `headers` are outside the OpenAPI 3.1 surface). The
  reconciliation turn added a module-local `deserialize_nullable`
  wrapper so `AppPatch.group`'s explicit-`null` clear decodes apart
  from an absent key (plain serde collapsed the two).
- `crates/libredev-types/src/firewall.rs` (new) — `FirewallAction`/
  `FirewallDirection`/`FirewallProtocol` wire enums (unknown fallback),
  `FirewallRuleInput`/`FirewallPolicyPublishRequest` (PUT body; rules
  always travel, omitted default action ⇒ `deny`), `FirewallRuleView`/
  `FirewallPolicyView` (version `0` = never published),
  `FirewallPolicyVersion` (history rows preserve stored action text),
  `NetworkSession`/`NetworkSessionDetail` (flattened session +
  caller-authorized link names), `NetworkDecision` (verdict fields
  preserve stored wire strings; server-assigned `sequence_number`
  cursor separate from the agent's `client_sequence_number`), and
  `FirewallDecisionPage` with `apply_read_redaction()` — a client-side
  mirror of the server's boundary redaction (URL-credential stripping
  via `sanitize_destination`/`MAX_DESTINATION_BYTES` mirrored from
  `firewall/handlers.rs`, deny rows drop `matched_rule`).
- `crates/libredev-types/src/webpush.rs` (new) —
  `WebpushPublicConfig` (public VAPID key only; structurally cannot
  carry the private half; redacts `csrf_token` in `Debug`),
  `WebpushSubscriptionInput` (canonical `auth_key`/`p256dh_key`,
  server-accepted `auth`/`p256dh` aliases on decode, browser
  `PushSubscription.toJSON()` converter, fully redacting `Debug`), and
  `WebpushSubscriptionDelete` (endpoint as ownership key, redacted).
- `crates/libredev-types/src/rotation.rs` (new) — `TokenKeyRingState`/
  `TokenKeySequence`/`TokenKeySequencePhase`/`TokenKeyCount`/
  `TokenKeyRehashCounters` (`GET /auth/tokens/keys`),
  `TokenKeyRotationRequest` (omit `keep_old_seconds` ⇒ server default;
  `DEFAULT_KEEP_OLD_SECS` = 604800 / `MAX_KEEP_OLD_SECS` = 31536000
  mirrored constants), `TokenKeyRotationResult` (`verifying` ascending,
  `unreadable` re-hash list, supersession fields absent on first
  rotation), and `TokenKeyRetirementRequest`/`TokenKeyRetirementResult`.
  No response type has a field that could carry key material.
- `crates/libredev-types/src/account.rs` (extended) — 3B recovery DTOs:
  `RecoveryOtpRequest`, `RecoveryOtpRedeem` (redacts `otp` +
  `password`), `PasswordValidationRequest` (redacting) /
  `PasswordValidationResult`; and the reconciled appearance extension:
  `THEME_MODES` (`single`/`sync`), `APPEARANCE_PALETTES` (the six
  lane-verified ids), `TERMINAL_FONT_SIZE_MIN`/`_MAX`/`_DEFAULT` with
  `terminal_font_size_in_range()`, extended `AppearanceSettings` (all
  new fields serde-defaulted so pre-extension responses decode:
  `single`/`light`/`dark`/unset with
  `effective_terminal_font_size()` ⇒ 13px) and `AppearanceUpdate`
  (sparse builder per slot; `terminal_font_size` is the reconciled
  tri-state `Option<Option<u16>>` with `clear_terminal_font_size()`
  and a `deserialize_nullable` wrapper).
- `crates/libredev-types/src/lib.rs` — one contiguous registration edit:
  three `pub mod` lines (`firewall`, `rotation`, `webpush`) in the
  lane-style registration block; `apps` was already registered. No
  root re-export churn.

Client crate (`libredev-client`):

- `crates/libredev-client/src/apps.rs` (new) — `list_agent_apps`
  (decodes the `{"apps": […]}` envelope), `agent_app`,
  `register_agent_app` (201), `update_agent_app`, `delete_agent_app`
  (204); slugs percent-encoded defensively (`encode_slug`, no new
  dependency).
- `crates/libredev-client/src/firewall.rs` (new) — `firewall_policy`,
  `publish_firewall_policy`, `firewall_policy_versions`,
  `network_sessions`, `network_session`, `network_session_logs`,
  `network_decisions`, `agent_network_decisions`; client-owned
  `FirewallPageQuery` (after/limit/agent_id/decision/session_id, mirroring
  server `PageQuery`) and `SessionLogPageQuery` (exclusive `after`/
  `before` window). Every decision page additionally runs
  `apply_read_redaction` after decode (defense in depth).
- `crates/libredev-client/src/webpush.rs` (new) — `webpush_config`,
  `subscribe_webpush` (POST, validated-by-real-push, 204),
  `unsubscribe_webpush` (DELETE **with** JSON endpoint body),
  `test_webpush` (bodyless POST).
- `crates/libredev-client/src/rotation.rs` (new) — `token_key_state`,
  `rotate_token_keys`, `rotate_token_keys_default`, `retire_token_key`.
- `crates/libredev-client/src/account.rs` (extended) — recovery:
  `request_recovery_otp`, `redeem_recovery_otp`, `validate_password`;
  conversion: `begin_github_conversion_for` / `begin_oidc_conversion_for`
  sharing a private `begin_conversion` handshake (cookie-jar required —
  bearer-only/cookieless refused with `Error::Unsupported` before I/O;
  `{password?, redirect?}` body with omitted slots absent; `login_url`
  validated same-origin and API-prefixed; `303` fetched without
  following; provider URL returned); appearance: existing
  `appearance`/`update_appearance` docs updated for the additive
  vocabulary, `AccountConversionHandoff` alias re-exported. The existing
  `Client::begin_github_conversion` (`/users/me` self-service entry
  point) is untouched and covered by a regression test.
- `crates/libredev-client/src/lib.rs` — one contiguous registration edit:
  four `pub mod` lines. Conversion-wiring edits outside registration:
  none needed (the OIDC login redirect validates the query state only —
  its HttpOnly conversion cookie belongs to the browser jar and is
  consumed at the provider callback, so the SDK jar deliberately does
  not model it).

## Wire contracts pinned (against server sources, read-only)

- 3A (`apps/mod.rs`, `apps/handlers.rs`, `apps/store.rs`): independent
  `deny_unknown_fields` register/patch bodies; slug rule
  `[a-z0-9]([a-z0-9-]*[a-z0-9])?` ≤ 12 chars (validation names `slug`);
  `open_in` `unknown` refused; healthcheck `url: ""` is the clear
  convention on both POST (no probe registered) and PATCH (stored value
  cleared, view reports `healthcheck: null` + `health: disabled`);
  PATCH `enabled: false` ⇒ `health: disabled`, `true` ⇒ `initializing`;
  `share_level` above the template cap is a validation naming
  `share_level`; PATCH/DELETE on a missing app ⇒ 404 envelope.
- 3B (`authn/handlers.rs`, `github_auth/conversion.rs`,
  `oidc/conversion.rs`): OTP request answers 204 for unknown emails too
  (no existence oracle); redemption is single-use — wrong/expired/
  replayed all answer the same 401 `UNAUTHENTICATED` message; a weak
  new password answers `VALIDATION_FAILED` naming `password` BEFORE
  consumption (retry-after-fix within TTL stays valid); the probe is
  always 200 `{"valid": …}`. Conversion responses:
  `{state, expires_at, login_url, user_id, admin_initiated}`; self-
  service requires an active signed-in session (bearer PAT ⇒ 403),
  owner recovery ignores `password`; GitHub login path
  `/auth/github/login?`, OIDC `/auth/oidc/login?` (state may carry
  `&redirect=`).
- 3F (`firewall/handlers.rs`, `policy.rs`, `store.rs`): PUT always
  publishes a new immutable version (validation failure writes nothing
  — `rules[{i}].{field}` validation shape); reads default 200/cap 1000
  (decisions), 50/200 (sessions), 100 (versions); `decision` filter
  accepts exactly `allow`/`deny`; log window requires `after < before`
  (validation names `after`); owner narrowing vs `audit_log/read`;
  non-members get the canonical 403, never an empty-page oracle.
- 3G (`webpush/routes.rs`, `service.rs`): config exposes only the
  public VAPID key (+ readable CSRF proof); subscribe validates via a
  real test push (dead endpoint ⇒ `VALIDATION_FAILED` naming
  `subscription`; disabled template ⇒ 403; paused delivery ⇒ 503
  `UNAVAILABLE`); DELETE requires a JSON body; foreign endpoints read
  identical to unknown (404); scopes `read_personal`/
  `update_personal`/`update`.
- 3H (`authn/rotation/handlers.rs`, `service.rs`): deployment-resource
  RBAC (read for state, update for mutations); keep-old default 7 days,
  ceiling one year (validation names `keep_old_seconds`); retire errors
  404 unknown / 409 signing-key-rotate-first / 409 still-carried-with-
  count / 503 no durable database; audit + outbox commit inside the key
  transaction (INTERNAL ⇒ keyring untouched, safe to retry); no response
  ever carries key material.

## Reconciled appearance contract (was: pinned proposal)

The appearance lane filed `reports/appearance-accessibility-lane.md`
(2026-12-23, implementing `users/appearance.rs` + migration `0055`); this
lane reconciled the SDK against its ACTUAL contract. What changed and
what was already identical:

- `theme_mode`: `single` (legacy `theme_option` semantics) / `sync`
  (browser light/dark preference through the slots) — **already
  identical**; docs now also record the lane's migration backfill
  (`theme_option = system` → `sync`, `light`/`dark` → `single`).
- `APPEARANCE_PALETTES`: the lane's six ids are byte-identical to this
  SDK's constant (`light`, `dark`, `solarized-light`, `solarized-dark`,
  `high-contrast-light`, `high-contrast-dark`, kebab-case, same order).
  Slot defaults/backfill `light`/`dark` confirmed (migration backfills
  every pre-existing row with the slot defaults; newer rows keep NULL
  slots that GET re-reads as the same non-null wire defaults). Doc
  comment updated from "proposal" to verified-identical with the
  four-file rename rule (report, server module, `appearance.ts`,
  `libredev-types`).
- **`terminal_font_size` — reconciled change:** the server PUT is
  tri-state (omitted → preserve, integer → set, explicit JSON `null` →
  clear to unset/13px), and the lane's handoff #3 explicitly deferred
  SDK-side reset to this lane. `AppearanceUpdate::terminal_font_size`
  is now `Option<Option<u16>>` (outer `None` = absent/preserve,
  `Some(Some(px))` = set, `Some(None)` = explicit-null clear) with a
  new `clear_terminal_font_size()` builder; a module-local
  `deserialize_nullable` wrapper (same pattern as
  `UpdateWorkspaceRequest`/`UpdateSchedulingRequest`/
  `UpdateGroupRequest`) keeps a decoded `null` apart from an absent
  key. `with_terminal_font_size(px)` keeps its `u16` signature. Bounds
  stay 8..=32 inclusive (`TERMINAL_FONT_SIZE_MIN`/`_MAX`, DB CHECK
  duplicated), unset renders `TERMINAL_FONT_SIZE_DEFAULT` = 13px, and
  the client wire test now pins the server's exact detail sentence
  "must be between 8 and 32 pixels". The `ToSchema` derive on
  `AppearanceUpdate` is preserved (the nested-option precedent above
  proves the utoipa-feature build carries it).
- **Sync-slot rule documented and tested:** switching `theme_mode` to
  `sync` is validated against the post-merge state — a slot stored NULL
  and not named in the same request answers `VALIDATION_FAILED` naming
  `theme_light`/`theme_dark` (added client wire test; noted on
  `update_appearance`).
- `theme_option` preserved verbatim; pre-extension two-field responses
  still decode with the additive defaults; string fields still reject
  explicit `null` (the size is the only null-carrying slot).
- Drive-by fix in this lane's own file while touching the tri-state
  pattern: `AppPatch.group` (`Option<Option<String>>`) got the same
  `deserialize_nullable` wrapper — without it serde collapsed an
  explicit wire `null` into "absent", contradicting this lane's own
  decode test for the keep/clear/set tri-state.

### Remaining mismatches (explicit)

1. **Stale prose in the appearance lane's report, not a wire mismatch:**
   its "Sync-slot/DTO notes" (lines ~66-69) and handoff #3 describe the
   shared SDK type as `Option<u16>` with `skip_serializing_if` that
   "never emits null" and keep SDK-side reset as a future option. Since
   this reconciliation the Rust `AppearanceUpdate` DOES express the
   null-clear (exactly the handoff #3 path the lane pre-authorized).
   Server, migration, and Svelte behavior are unchanged; only the
   appearance report's characterization of the Rust SDK is outdated and
   its owner may want to amend handoff #3 at their next touch.
2. **Surface inventory/OpenAPI regeneration is still open and not this
   lane's:** the lane's handoffs #1/#2 (adding the additive fields to
   `xtask/src/surface.rs` rows, regenerating `openapi.json` +
   `types.gen.ts`) belong to the surface/integration owner; this lane
   touches no OpenAPI surface/inventory file.
3. Nothing else: ids, order, bounds, defaults, mode semantics, slot
   independence, sparse-merge string rules, and the 13px unset
   rendering are byte-identical between `libredev-types/src/account.rs`
   and the server appearance contract as filed.

## Contract tests written (NOT executed)

Unit/serde tests (`libredev-types`): apps registration/patch exact-key
serialization incl. group tri-state and empty-URL clear (client and
types); firewall view/page/history/decision decoding incl. unknown-
verdict fallback and the read-redaction sanitizer mirror; webpush
public/private separation, alias decoding, full redaction; rotation
lifecycle/counters/absent-metrics decoding and "no shape can carry key
material".

Wiremock tests (`libredev-client`, written but deliberately never run):

- apps: envelope decode, 201 registration key-exactness, slug
  validation envelope, group keep/clear/set wire shapes, empty-URL
  healthcheck clear, `share_level` naming, slug segment GET/DELETE,
  404 envelope, slug encoding.
- account/recovery: silent-204 OTP request for known AND unknown
  emails, exact redeem triple + redacted Debug, wrong-vs-replayed
  envelope indistinguishability, weak-password validation before
  consumption, probe both-verdicts-as-200.
- account/conversion: bearer and cookieless refused before any I/O
  (`received_requests` empty), self-service password+redirect body,
  owner-recovery `{}` body with `admin_initiated`, OIDC same-origin
  handshake to the IdP URL, cross-origin `login_url` ⇒
  `InvalidHandoff`, legacy `begin_github_conversion` regression.
- appearance extension: single/sync modes, independent light/dark
  slots, all six palette identifiers in both slots, sparse updates
  never sending untouched slots, font-size bounds 8/32 accepted + 40
  named-validation envelope with the server's exact "must be between 8
  and 32 pixels" detail + client pre-flight neighbours, the reconciled
  explicit-null clear returning the account to unset/13px, the
  post-merge sync-slot rule (slot-less `sync` switch names
  `theme_light`), unset stays-13px behavior (server answers `null`),
  and secret-free projections (rogue `session_token` key dropped). The
  types-side serde test pins all three wire shapes of
  `terminal_font_size` (absent ≠ null ≠ value) through
  `deserialize_nullable`, and covers the same wrapper on
  `AppPatch.group`.
- firewall: version-zero policy, complete-replacement publish + server-
  minted ids, validation-writes-nothing envelope, default request
  omits every query key, session agent filter, auditor projection,
  cursor/filter encoding, client-side redaction, bounded log window +
  inverted-window validation, 403-not-empty-oracle.
- webpush: public-key-only config (rogue private key dropped),
  unconfigured read, canonical subscription keys + 204, JSON-body
  DELETE, foreign==unknown 404, bodyless test, dead-endpoint
  subscription validation, 503 paused delivery.
- rotation: ring state lifecycle/counts/metrics-absent decode,
  default-`{}` rotate body + outcome, explicit keep-old, over-one-year
  validation, retire round-trip, 404/409×2/503 envelopes, smuggled
  key-material dropped at decode.

## Validation handoff (required — nothing was built or run)

1. `cargo test -p libredev-types -p libredev-client` — every test above
   is unexecuted; expect the normal compile-fix cycle. Highest-risk
   spots: exact wiremock matcher equality on serialized key sets
   (builder field order is irrelevant to `body_json`, but accidental
   extra fields are not), utoipa-feature builds of `libredev-types`
   (all new nested types got `cfg_attr(utoipa)` derives;
   `AppRegistration`/`AppPatch` intentionally have none), and the
   private-item access from `account.rs` into crate-root conversion
   helpers.
2. `cargo clippy -p libredev-client -p libredev-types --all-targets`
   against the workspace lint set (pedantic `#[must_use]` coverage was
   written to match sibling lanes but is unchecked).
3. The appearance vocabulary/bounds/tri-state ARE reconciled against
   the filed `reports/appearance-accessibility-lane.md` (this turn);
   re-run only if that lane amends its contract afterwards (rename
   rule: report, server module, `appearance.ts`, `libredev-types` in
   one change). Still re-pin the 3A/3F/3G/3H details against the
   server if any of those routes move.
4. Confirm the OpenAPI inventory tooling does not sweep the new types
   (they are module-path-addressed, no root re-exports — expected
   clean, but the inventory job must say so).
