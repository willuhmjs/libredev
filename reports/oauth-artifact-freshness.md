# OAuth2 successor artifact freshness — gate 174 (D2/D3)

Date: 2026-12-25
Scope: independent OAuth2 refresh-digest validation (D2) and lock-wait TTL
freshness (D3). Reference-union predicates, reference population expansion,
and rotated-history retention are deliberately outside this lane.

## Exact digest, rollback, and retry contract

- `ProviderStore::exchange_code` and `rotate_refresh` still parse and hash the
  attempt's access and optional refresh plaintext before opening the issuance
  transaction. The parent authorization-code/grant row is locked first, all
  presented-credential and binding checks retain their existing order, and the
  guarded predecessor consumption remains in that transaction.
- After consumption, `prepare_successor` acquires the existing credential
  rotation advisory lock in **parent/credential row -> rotation** order. It calls
  `api_token_hash_is_signing` separately for the precomputed access digest and
  the precomputed successor refresh digest. A current access digest therefore
  cannot mask a stale refresh digest, and vice versa.
- The shared helper's common initialization policy is unchanged: a wholly
  uninitialized `token_hash` feature retains the legacy write behavior; once any
  lifecycle row exists, each artifact must independently name the durable
  signing sequence. Malformed, HA-lagged, retired, and otherwise non-signing
  digests fail closed through that helper.
- `StaleAccessSequence`, `StaleRefreshSequence`, and `SuccessorExpired` explicitly
  roll back the transaction before being returned. Thus the code `used_at`, grant
  `rotated_at`/`revoked_at`, predecessor refresh consumption, new `api_keys`
  mirror, and new grant all remain unchanged. Store outcomes and errors contain
  no plaintext.
- The service has one explicit bounded fresh-material path of at most **3
  attempts**. Every attempt mints new access plaintext and, when applicable, new
  refresh plaintext; the store recomputes both digests and both validity windows.
  Only the three retryable store errors above continue. Exhaustion answers the
  static RFC `server_error` response with no access or refresh plaintext.
- `RefreshReuse`, invalid predecessors, client/redirect/PKCE binding failures,
  database failures, and plaintext-mint failures are not retried. Refresh reuse
  still performs the existing best-effort family revocation and uniform
  `invalid_grant` answer. Error responses retain `Cache-Control: no-store` and
  static redaction.

## Exact validity-timestamp contract

- `CodeExchangeParams` and `RefreshRotationParams` now carry refresh **TTLs**, not
  service-computed absolute `refresh_expires_at` values. The service no longer
  reads an issuance clock before store lock waits.
- After the parent-row and rotation-lock waits, the store reads PostgreSQL
  `clock_timestamp()` (not transaction-pinned `now()`) and derives one access
  expiry and optional refresh expiry from that instant.
- The same absolute access expiry is bound to `api_keys.expires_at`,
  `api_keys.absolute_expires_at`, and `oauth2_tokens.expires_at`; the refresh
  expiry is bound to `oauth2_tokens.refresh_expires_at`. The existing
  `api_keys` authoritative access mirror is therefore preserved exactly.
- After the final inserts, `ensure_successor_fresh` reads `clock_timestamp()`
  again and rejects before commit unless access expiry and every present refresh
  expiry are strictly greater than that instant. **Exact equality is expired.**
  This failure explicitly rolls back predecessor consumption and both inserts.
- After commit, the service performs one last strict freshness check before
  constructing `TokenResponse`. It returns no plaintext if the credential reached
  expiry in that final window. This post-commit check is intentionally not
  retried, because the predecessor may already be consumed; no compensating
  revocation or rotated-history behavior was added in this lane.

## Edits

- `crates/libredev-server/src/oauth2/store.rs`
  - Added `IssuedValidity` and `ExchangeOutcome`; extended `RotationOutcome` with
    the committed validity windows.
  - Replaced absolute refresh-expiry params with post-lock TTL params.
  - Added independent access/refresh signing-sequence validation under the
    existing rotation lock, post-lock database clocks, final pre-commit
    freshness rechecks, explicit stale/expiry rollback, and absolute expiry
    binds shared by the access mirror and grant.
- `crates/libredev-server/src/oauth2/service.rs`
  - Added attempt-local plaintext minting, the three-attempt bounded fresh retry,
    retry classification, static exhaustion errors, and post-commit response
    freshness checking.
  - Preserved immediate refresh-reuse family revocation and existing success
    response shape (`expires_in` remains the configured 3600 seconds).
- `crates/libredev-server/tests/oauth2_provider.rs`
  - Added durable-stale-digest fixtures and HTTP rollback/redaction/normal-flow
    regressions.
- `reports/oauth-artifact-freshness.md`
  - This contract and verification handoff.

No authn rotation SQL, pg store, boot/config, devcontainer, generated, Cargo,
migration, ledger, FEATURES_IMPLEMENTED.md, or continue.md file was edited.

## Tests written but NOT run

Per the lane restriction, no tests, builds, compilation, formatters, generators,
or live systems were run.

In `oauth2/store.rs`:

- `artifact_freshness_tests::stale_access_and_refresh_digests_are_validated_independently`
  - separately proves stale-access/current-refresh and current-access/stale-refresh
  rejection, plus a current pair control.
- `artifact_freshness_tests::exact_expiry_is_not_fresh_for_either_artifact`
  - pins strict expiry equality for access and refresh independently.
- `artifact_freshness_tests::lock_wait_longer_than_ttl_uses_the_post_wait_clock`
  - holds the real rotation advisory lock longer than both short TTLs and asserts
  that validity starts after lock release.

In `oauth2/service.rs`:

- `successor_freshness_tests::stale_artifacts_retry_with_fresh_material_within_the_bound`
  - stale access then stale refresh followed by fresh third-attempt material.
- `successor_freshness_tests::repeated_stale_artifacts_exhaust_the_bound_without_success_material`
  - proves the three-attempt ceiling and absence of success material.
- `successor_freshness_tests::refresh_reuse_is_never_retried_as_a_stale_artifact`
  - proves reuse exits after one attempt.

In `tests/oauth2_provider.rs`:

- `stale_successor_rolls_back_code_consumption_and_returns_no_plaintext`
  - checks static redacted failure, code/mirror/grant rollback, and a later
    explicit fresh request against the still-live code.
- `stale_successor_rolls_back_refresh_consumption_and_returns_no_plaintext`
  - checks predecessor `rotated_at`/`revoked_at` rollback, no successor rows or
    plaintext, no false reuse revocation, and a later fresh rotation.
- `normal_exchange_and_refresh_keep_fresh_authoritative_expiry_mirrors`
  - checks normal exchange and refresh, exact access-mirror expiry equality,
    future access/refresh expiry, predecessor consumption, and `no-store`.

## Remaining decisions / handoffs

- The main integration lane must compile and run the new unit/PostgreSQL tests;
  they are intentionally unexecuted here.
- Durable reference-union predicates, reference population, retirement draining,
  and rotated-history retention remain with gate 173/future population lanes.
  This change only consumes the existing signing-sequence/common-initialization
  helper and does not alter those decisions.
- A post-commit response-clock expiry fails closed without plaintext and without
  automatic retry or compensating family revocation. Changing that committed
  credential's cleanup/retention policy would be a separate lifecycle decision.
