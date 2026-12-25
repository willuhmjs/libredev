# External-workspaces CLI family (write-only, intentionally unregistered)

Lane report for the CLI command family covering workspaces whose agents run
on physical machines or VMs. The lane is **write-only**: the module and this
report are the complete deliverable. Nothing was compiled, run, formatted, or
registered — the active registration gate owns `cli/lib.rs` and `cli/cli.rs`,
so the family ships self-contained in one new file and the post-gate CLI
integration lane adds exactly the three glue pieces documented under
*Registration handoff* below.

## Files changed

- NEW `crates/libredev-cli/src/external_workspaces.rs` (module + inline
  `#[cfg(test)] mod tests`; 22 tests).
- NEW this report.
- Zero edits to any existing file: no `lib.rs`, no `cli.rs`, no
  `resolution.rs`, no client/server/OpenAPI/migration change.

## Behavior

### `external-workspaces create <name> --template <t> [--var K=V] [--no-wait]`

- Resolves `--template` through gate 75's organization-safe resolver
  (`resolution::resolve_template_id`): name → one scoped
  `GET /templates?organization=<id>` lookup; a UUID is a direct id; never a
  cross-organization fallback.
- Submits the ordinary `POST /api/v1/workspaces` body
  `{name, template_id, parameters}` — no new wire surface.
- Without `--no-wait`: waits with the shared `wait_for_build_with_logs`
  (status poll → log drain → terminal re-check), fails honestly on a
  non-`succeeded` terminal status, re-reads `GET /workspaces/{id}` (the POST
  response carries no resources fan-out), and prints one install instruction
  per **root** external agent of the latest build.
- `--no-wait` prints a stderr pointer to `agent-instructions` and makes zero
  credential calls: the install token exists only in the applied build's
  provisioner state, so a pre-apply credential fetch would honestly 404.
- No template-level external-agent pre-check exists anywhere on the API
  (`has_external_agent` appears only on `Build`), so a non-external template
  is caught **after** the successful build with a message naming
  `libredev_external_agent` — and zero credential calls.

### `external-workspaces agent-instructions [owner/]workspace[.agent]`

- `[.agent]` splits on the last dot (workspace names cannot contain one);
  empty sides keep the whole reference so the resolver reports it honestly.
- Workspace resolves through the same bounded `resolve_workspace_id`
  (one `owner=..&name=..&limit=2` page; a UUID id read with a 404 stays
  verbatim when the reference cannot be a legal name).
- Agent selection from the latest build's external-agent resources:
  case-insensitive name match must hit exactly one **root** row. A child-only
  match is an error (children report through their parent and receive no
  install command); a root+child collision or multiple root matches is an
  ambiguity refusal — the credentials route is keyed by name, so the CLI
  never guesses which row the deployment would answer. With no `.agent`
  suffix, exactly one root is required, else the error lists every
  `name (root|child)` and suggests `{reference}.{first}`.
- The *canonical wire spelling* travels to the credentials call; the user's
  spelling only selects.
- Credentials come from the existing typed client method
  `libredev_client::Client::external_agent_credentials` (the one method the
  external-agent lane already ships), behind a module-local
  `CredentialsApi` seam so tests drive both wire answers without a network.

### `external-workspaces list [--owner U] [--after CURSOR]` (alias `ls`)

- `GET /api/v1/workspaces` today supports only
  `limit/after/owner/name/favorites` — **no external-agent filter** — so the
  list is a *bounded* keyset scan: `limit=200` per page, a hard ceiling of 5
  pages, client-side filter on `latest_build.has_external_agent` OR an
  external resource kind (`libredev_external_agent`, plus the
  `coder_external_agent` bridge spelling as a wire contract). There is no
  unbounded page crawl anywhere.
- Completion vs truncation is honest: no `next_cursor` ⇒ complete; a cursor
  present when the page budget ran out ⇒ `truncated: true` in JSON plus a
  stderr warning naming `--after <cursor>` to continue.
- Empty complete list prints nothing on stdout and nudges toward
  `external-workspaces create` on stderr. 403s and other denials surface
  verbatim — never as a truncation or an empty list.

## Secret handling

- Install commands embed agent tokens. They reach output only through the
  explicitly requested instruction rendering: `agent-instructions` (one
  object) and `create` (array of objects). Text mode appends a stderr note
  that the output is secret-bearing **only when an item carries a token**;
  identity answers get no false warning; JSON output carries no note.
- The instruction JSON preserves the server's exact key discipline
  (`serde_json::to_value` of the typed `ExternalAgentCredentials`, which
  skips absent options): a token answer has no `identity_provider` key, an
  identity answer no `agent_token` key, plus `workspace`, `agent`, and
  `auth_type` ∈ {`token`, `instance_identity`}. Both-keys or neither-key is
  a contract violation and refuses to render.
- Credentials failures never carry a response body: 404 keeps the fixed
  existence-hiding message naming all three indistinguishable reasons; other
  statuses surface as `HTTP <status>` alone (the `Error::Status.body`, which
  can echo anything, is deliberately dropped); transport failures are the
  only source of free-form detail. The `Instruction` type deliberately has
  no `Debug`, and the client type's own `Debug` redacts command and token.
- 403 from the credentials route is not part of the mounted contract (all
  server refusals answer the fixed 404); if a deployment misbehaves, the CLI
  reports the status and still refuses to disambiguate.

## JSON shapes

- `agent-instructions -o json`: one object —
  `{"command", ("agent_token"|"identity_provider"), "workspace", "agent", "auth_type"}`.
- `create -o json`: stdout carries exactly one document, the array of those
  objects (the human mutation echo and build-log stream are suppressed so
  the pipe stays machine-clean).
- `list -o json`: `{"items": [...], "truncated": bool, "next_cursor": str|null}`.

## Tests (written, not compiled)

Inline `#[cfg(test)] mod tests` with a path-keyed `FakeControlPlane`
(recording exact `(method, path)` + bodies) and a `FakeCredentials` seam
fake. The matrix:

| Area | Test |
| --- | --- |
| grammar | `clap_grammar_carries_the_verbs_aliases_and_flags` (standalone `command()`/`parse_from` seam, mirroring `prebuilds.rs`; pins `ls`/`instructions` aliases and `create` flags pre-registration) |
| reference parsing | `agent_suffix_splits_only_on_a_non_empty_dot` |
| auth classification | `auth_type_preserves_token_versus_identity_answers` (both/neither = error) |
| JSON discipline | `instruction_json_keeps_the_server_key_discipline` |
| create wire contract | `create_waits_then_prints_instructions_over_the_exact_request_set` (templates → POST → build poll → logs → status re-check → workspace read, nothing more; POST body asserted; token on stdout only, note on stderr without repeating the token) |
| create JSON | `create_json_output_is_an_array_of_instruction_objects` |
| create honesty | `create_reports_honestly_when_the_build_carries_no_external_agent` (zero credential calls); `create_no_wait_points_at_agent_instructions_without_secrets` |
| agent-instructions | token shape; identity shape (no token key, no false secret note); canonical-spelling selection (`dev.METAL` → `metal`); child refusal + root/child collision ambiguity; several-roots selector demand |
| existence hiding | `credentials_404_keeps_the_existence_hiding_message` (names all three reasons, never a body); `workspace_existence_hiding_survives_the_command_layer` (one read, original 404 on the cause chain, no name retry) |
| error mapping | `credential_error_mapping_never_reflects_a_response_body` (500 body dropped; 403 envelope never travels; `Unsupported` → Unavailable) |
| list | bounded two-page keyset scan with client-side filter (complete scan, silent stderr); honest truncation exactly at `MAX_LIST_PAGES` with `--after c5` continuity; `owner`/`after` in the query; 403 verbatim; empty nudge |
| detection | `external_detection_accepts_the_flag_or_either_resource_spelling` |

## Validation still required

Nothing here has been compiled. Before merge the next lane must run, at
minimum:

1. `cargo fmt --check` / `cargo fmt` on `libredev-cli`.
2. `cargo clippy --all-targets -p libredev-cli`.
3. `cargo test -p libredev-cli` — the request-sequence asserts encode this
   lane's wire contract; a failure there means a helper behavior change
   (e.g. `wait_for_build_with_logs` order), not a flake.
4. Live smoke against a dev server: create from an external-agent template;
   `agent-instructions` on a token agent and an instance-identity agent; a
   `--after` continuation across the page ceiling.

Two known watch-items the compiler must confirm:

- `resolution.rs`'s own tests (gate 75, also never compiled) use
  `error.downcast_ref::<ClientError>()` on `resolve_workspace_id` errors.
  `anyhow`'s `downcast_ref` matches the **outer** boxed type only
  (`WorkspaceResolutionError`), so those asserts are suspect; this lane's
  equivalent test searches `error.chain()` instead (the `Failed` variant is
  `#[error(transparent)]`, so `ClientError` travels as a source).
- `Context` field construction in the test builder mirrors
  `resolution.rs`'s builder and must be re-checked against any new field.

## Registration handoff (post-gate CLI integration lane)

Exactly three edits, all owned by that lane:

1. `crates/libredev-cli/src/lib.rs`, module list — add alphabetically after
   `pub mod experiments;` (~line 16):

   ```rust
   mod external_workspaces;
   ```

2. `crates/libredev-cli/src/cli.rs`, `pub enum Command` — next to the
   `Experiments(ExperimentsArgs)` variant (~line 158), following the same
   shape as the other subcommand groups:

   ```rust
   /// Workspaces whose agents run on external machines
   ExternalWorkspaces(Box<crate::external_workspaces::ExternalWorkspacesArgs>),
   ```

   (Clap renders the verb as `external-workspaces` from the variant name;
   the `ls`/`instructions` aliases already live inside the module.)

3. `crates/libredev-cli/src/lib.rs`, `dispatch` — one arm (both `out` and
   `err` are in scope there; the family writes notes to `err`):

   ```rust
   Command::ExternalWorkspaces(args) => {
       external_workspaces::run(args.action, &cp, &ctx, out, err).await
   }
   ```

No other change is needed: the args types, verb names, aliases, and all
handlers live in `external_workspaces.rs`, and the module compiles against
public/`pub(crate)` items already exported by `lib.rs` (`parse_parameters`,
`render_mutation_response`, `wait_for_build_with_logs`,
`ensure_build_succeeded`, `write_response`, `list_rows`, `Context`,
`EXIT_OK`), `cli.rs` (`OutputFormat`, `TableArgs`), `client.rs`
(`ControlPlane`, `remote`), and `resolution.rs`
(`resolve_template_id`, `resolve_workspace_id`).

## Server-filter handoff (reviewed, not implemented here)

`GET /api/v1/workspaces` filters are `limit/after/owner/name/favorites`
only. Until a reviewed `has_external_agent=true` keyset-stable query
parameter exists, `list` must client-side filter and can only promise "first
5 pages, honestly truncated". The handoff: the server lane adds
`has_external_agent` to the workspaces list query (predicate on the latest
build's external-agent resource projection); when it lands, `list` replaces
the scan loop with a single filtered query (`is_external_workspace` stays as
defense in depth) and the truncation ceiling becomes unreachable. The
warning text already names this handoff.

## Behavioral reference

`coder`'s enterprise `externalworkspaces.go` (`create`, `agent-instructions
[user/]workspace[.agent]`, `list`) was used as a read-only behavioral
reference — output shapes, the `.agent` suffix, and the
install-command-after-create flow mirror it; implementation is
independent and rides only this codebase's mounted routes (its `list` also
assumes a server-side external filter, which is exactly the handoff above).
