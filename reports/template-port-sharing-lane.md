# Template port-sharing cap lane

Scope: template cap persistence/migration (`0041_template_port_sharing_cap.sql`), app share handlers/store/serve, and the template settings UI/tests. Mesh grant internals in `apps/proxy.rs` were left unchanged.

Migration coordination: concurrent lanes are adding 0039 through 0042 files. This lane uses 0041 to avoid renaming or editing their work; re-check the directory before final integration if another 0041 appears.

Behavioral notes:
- The durable column is `templates.max_port_sharing_level`; the existing public wire field remains `max_port_share_level`.
- Cap order from narrowest to broadest is `owner`, `organization`, `authenticated`, `public`.
- Per the lane's explicit requirement, both app-resource and port-share mutations are capped, and both subdomain app and port proxy opens re-check the cap. Owner-forced path routes remain owner-level and still require `connect`.
- An absent port-share row resolves as implicit `owner`; an explicit row that exceeds the current cap is denied rather than reinterpreted as owner access.
- Every actual mesh dial still requires an active authenticated subject and workspace `connect`; sharing never substitutes for that gate. The separate direct TCP `portforward.rs` route is a connect-authorized transport, not a shared-URL proxy open, and was left to its owning lane.
- Lowering a cap reconciles existing app and port-share rows in the same template update transaction: owner clamps app rows to owner and deletes port rows, organization clamps wider rows to organization, authenticated clamps public rows to authenticated.

Shared-file coordination: `apps/handlers.rs`, `apps/store.rs`, and `apps/serve.rs` already contain concurrent app telemetry/scoped-dial work. Preserve those changes and report any further integration needs here rather than rewriting unrelated sections. `apps/proxy.rs` remains with its owning lane.

Validation performed:
- `cargo test -p libredev-types` passed.
- Isolated migration run with baseline 0001-0004 plus `0041_template_port_sharing_cap.sql` passed.
- `pnpm exec vitest run src/lib/template-settings.test.ts src/lib/template-starters.test.ts` passed (27 tests).
- `pnpm check` completed with zero errors (existing warnings only).
- `git diff --check` and rustfmt checks passed.
- Full server compile/test remains blocked by unrelated concurrent edits in `ha/mesh_runtime.rs`, `boot.rs`, `ports_stream.rs`, SCIM, OIDC, and users code; the final server check reported no cap-file errors.

## Follow-up resolution: projection and port-share flake

Root causes found by inspecting and reproducing the current code/tests:
- `APP_COLS` contained a second copy of `a.external`, `a.subdomain`, `a.sharing_level`, and `a.healthcheck_url`. Removed only the repeated projection line; retained every required `AppRow` field, including `max_port_share_level` and the fan-out name fields. Added `app_projection_has_unique_complete_columns` to pin uniqueness and completeness.
- The implicit-owner `LEFT JOIN` rewrite in `resolve_port_share` had dropped both `ag.name = $3` and `ag.deleted_at IS NULL`. An unknown agent could therefore resolve to another agent's implicit owner share. Restored `ag.deleted_at IS NULL AND lower(ag.name) = lower($3)` in the query.
- The old test also expected 404 for an unshared port on a real agent, contradicting the implemented implicit-owner contract. Updated the fixture to assert owner success with `connect`, denial without `connect`, and a true 404 for an unknown agent. No cap or authorization assertion was weakened.

The reproduced failures were deterministic implementation/fixture issues, not a shared-fixture or timing race. The normal parallel run initially showed the same failure; after the fixes it is stable.

Verification:
- `cargo test -p libredev-server --lib app_projection_has_unique_complete_columns` — 1 passed.
- `cargo test -p libredev-server --test apps_crud_pg port_share_crud_and_foreign_agent_guard` — 1 passed in isolation.
- `cargo test -p libredev-server --test apps_crud_pg` — 8 passed in the normal parallel configuration; three additional quiet parallel runs also passed 8/8 each.
- `cargo test -p libredev-server --test apps_proxy` — 13 passed.
- `cargo test -p libredev-server --test build_resources_pg` — 5 passed.
- `cargo test -p libredev-server --test apps_crud_pg cap_` — 2 passed (app and port cap coverage).

No generated files, migrations, OpenAPI surface/inventory, mesh grant internals, or unrelated features were changed in this follow-up.
