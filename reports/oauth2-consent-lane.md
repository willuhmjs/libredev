# OAuth2 browser consent lane

## Owned implementation

- `crates/libredev-server/src/oauth2/handlers.rs`: the authorization `GET`
  now validates the request and redirects an authenticated browser to the
  dedicated `/consent` Svelte route. Anonymous requests return to the original
  `/oauth2/authorize` path and complete raw query through the existing login
  `redirect_uri` contract. The raw query is retained on consent details and
  decision submissions, including unknown and repeated parameters.
- `GET /oauth2/consent` is the JSON data source for that Svelte route; the
  browser no longer receives the old consent payload from `GET
  /oauth2/authorize`. Form-less decision posts no longer fall back to that
  payload.
- Decision posts accept the original query on the URL while retaining the
  existing form-body parameter API. Both approve and deny revalidate the
  registered redirect. Callback construction preserves registered query
  parameters and replaces reserved OAuth response fields.
- The Svelte UI requests a JSON decision response so it can navigate to the
  validated callback itself; ordinary API posts retain their `302` behavior.
  It uses the existing session cookie and `X-CSRF-Token` double-submit proof.
- `site/src/lib/oauth2-consent.ts`, `site/src/routes/consent/+page.svelte`,
  and their focused tests contain the UI and browser-client contract.
- `crates/libredev-server/tests/oauth2_provider.rs` adds real cookie-session
  coverage for query/login return, CSRF rejection, unregistered redirect
  refusal, approve, deny, and the details route. Focused handler unit tests
  cover raw query and callback query handling.

## Shared-file coordination

The provider-enable and grant-administration lanes also edit
`oauth2/handlers.rs`, `oauth2/service.rs`, and the provider test harness.
This lane did not change their enable gates, registration logic, grant
revocation logic, generated files, or their tests. The only service edit from
this lane is the consent-payload documentation comment.

## Verification

- `cargo test -p libredev-server --lib oauth2::` — 8 passed.
- `cargo test -p libredev-server --test oauth2_provider browser_consent` —
  3 passed.
- `pnpm --dir site exec vitest run src/lib/oauth2-consent.test.ts src/routes/consent/route.test.ts` —
  9 passed.
- Focused ESLint and Prettier checks for the new consent files passed.
- `pnpm --dir site build` — production site build passed, including `/consent`.

At the time of this report, the complete `oauth2_provider` integration suite
had 18 passing tests and two failures in the concurrent grants lane:
`plural_token_path_keeps_only_the_scheduled_removal_delete` and
`user_token_purge_revokes_provider_grants` still expect the old all-apps
purge response, while that lane now requires `client_id`. Those failures were
left for the grants owner rather than changed here.
