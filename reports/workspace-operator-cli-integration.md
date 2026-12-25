# Gate 94 — Workspace-operator CLI integration (prebuilds + external workspaces registration)

Status: **code complete, not compiled** (write-only lane: no build, test,
generation, commit, or push was performed; see §6).
Checkpoint base: `8f01e5a` (pushed HEAD); all work is uncommitted in the
working tree, as required.

## 1. What this lane did

Registered the two finalized, previously unregistered domain modules into the
CLI root clap tree and dispatch, exactly per their registration handoffs
(`reports/prebuild-pause-resume-cli.md` §"Registration handoff", lines
84–131, and `reports/external-workspaces-cli.md` lines 158–197), and added a
focused registration suite:

- gate 91 `prebuilds` — `libredev prebuilds pause|resume` (alias
  `prebuild`), driving `PUT /api/v1/prebuilds/reconciliation` through the
  existing typed client.
- gate 92 `external_workspaces` — `libredev external-workspaces
  create|agent-instructions|list` (aliases `instructions`, `ls`), riding the
  gate-75 resolvers, the shared build-wait, and the credentials route.

Both handoffs' expected APIs were verified to exist verbatim before wiring —
`prebuilds::execute(args, &client, out, err) -> i32`,
`external_workspaces::run(action, cp, ctx, out, err) -> Result<i32>`,
`libredev_client::Client::new(base_url, token)`,
`endpoints.rs::put_prebuild_reconciliation`, and
`external_agent.rs::external_agent_credentials` — so **no domain-side blocker
was encountered and no domain file was touched**.

## 2. Files changed

| File | Change |
| --- | --- |
| `crates/libredev-cli/src/cli.rs` | Two new root `Command` variants after `Experiments`: `ExternalWorkspaces(Box<crate::external_workspaces::ExternalWorkspacesArgs>)` (doc `Workspaces whose agents run on external machines`) and `Prebuilds(crate::prebuilds::PrebuildsArgs)` with `#[command(visible_alias = "prebuild")]` (doc `Manage deployment-wide prebuild reconciliation`) |
| `crates/libredev-cli/src/lib.rs` | Module declarations `pub mod external_workspaces;` (alphabetical, after `pub mod experiments;`) and `pub mod prebuilds;` (after `pub mod portforward;`); two dispatch arms in the main `match cli.command`, next to `Command::Experiments` and long before the `server` subcommand match |
| `crates/libredev-cli/tests/gate94_cli_registration.rs` | New focused registration suite — 23 tests (see §4) |
| `reports/workspace-operator-cli-integration.md` | This report |

The dispatch arms are the handoff snippets verbatim:

```rust
Command::ExternalWorkspaces(args) => {
    external_workspaces::run(args.action, &cp, &ctx, out, err).await
}
Command::Prebuilds(args) => {
    let client =
        libredev_client::Client::new(ctx.require_url()?.as_str(), ctx.require_token()?);
    Ok(prebuilds::execute(args, &client, out, err).await)
}
```

`external_workspaces` was declared `pub mod`, the handoff's sanctioned
alternative ("or `pub mod`, matching the surrounding style"): the CLI crate's
module list is uniformly `pub mod`, and the public `Command` variant names the
type's `pub` args struct, so `pub mod` is the spelling that avoids any
private-in-public exposure question. The module's own visibility of its
handlers (`pub(crate) run`, private verbs) is unchanged.

## 3. Semantics deliberately left to the domain modules

The arms are pure delegation (pinned by a source-inspection test): the
prebuilds arm contains no request/rendering logic, and the external arm passes
both `out` and `err` because the family writes its truncation warning and
secret-bearing note to `err`. All of the following behaviors come unchanged
from the domain modules and must continue to be covered by their own suites:

- prebuild exact `{"paused": bool}` body and rendering of the **returned**
  `ReconciliationView`, never the requested state; API/transport failures are
  nonzero with no success output; missing URL/token ride the root
  handled-error path (exit 1, zero wire traffic);
- external create = gate-75 template resolution → ordinary `POST /workspaces`
  → shared build wait with logs → canonical workspace re-read → per-root-agent
  credentials; `--no-wait` prints the create echo plus an
  `agent-instructions` pointer and makes no build/wait/credential calls;
- list = fixed `limit=200`, five-page ceiling, stderr `--after <cursor>`
  truncation warning, `--after` continuation;
- tokens appear only in explicitly requested instruction output; text token
  answers carry the "treat them like passwords" stderr note, identity answers
  and JSON do not; root/child ambiguity and child selectors refuse without
  spending a credential request; credential refusals never echo the response
  body and keep the 404 existence-hiding message.

## 4. Registration suite (`tests/gate94_cli_registration.rs`)

`cargo fmt`/clippy-clean-by-construction, but — per lane rules — never
compiled or executed. It follows the gate-85 registration-suite style
(`run`/`parse`/tree-introspection helpers over `libredev_cli::execute`) and
drives only the *registration seam*; it re-implements no domain fakes, and
PG-backed behavior stays in the domain inline suites:

- clap registration: root tree `debug_assert()`; `prebuilds`/`prebuild` and
  `external-workspaces` variants, verbs, module-owned `ls`/`instructions`
  aliases, visibility; help text for root/group/`create`/`list`; missing and
  unknown actions are usage errors (exit 2, no output), never defaults.
- dispatch purity: source-level arm extraction (same seam as the gate-85
  suite) requiring delegation-only bodies and correct top-level placement.
- handled errors through the registered arms: missing URL and missing token
  for both families — exit 1, empty stdout, requirement message, and
  *wiremock-verified zero requests*.
- prebuilds wire contract through the registered arm: exact `pause`/`resume`
  request bodies, returned-state rendering (including a resume that stays
  paused), and a 403 refusal with no success output.
- external sequences through the registered arm: token vs instance-identity
  instruction answers (key discipline + secret note only on the token text
  path), root/child and child-only refusals with zero credential calls,
  refusal bodies never reflected, the five-page truncation scan (five
  requests, client-side external filter, warning naming the continuation
  cursor, cursor never followed in-scan), `--after cursor-5` continuation
  (exactly one request), the full create sequence with an exact
  request-path order assertion, `--no-wait` (echo + pointer, no
  wait/re-read/credential traffic), and the honest after-the-fact refusal for
  a non-external template.
- registration invariants: exactly-one module declarations in `lib.rs`,
  alphabetical position, thin `main.rs`, unchanged client-crate module
  registration (the CLI domain modules must not leak into `libredev-client`).

## 5. Surface check — server side untouched

Zero changes to server routes, migrations, OpenAPI, or the client crate: both
verbs ride already-shipped routes (`PUT /prebuilds/reconciliation`,
`GET /workspaces/{id}/external-agent/{agent}/credentials`, and the ordinary
workspace/build/template endpoints). The two client endpoints the CLI uses
were confirmed registered from prior gates and were not re-registered here.

## 6. Deviations and blockers

- **No blockers.** Both handoffs applied verbatim; no domain, resolver,
  client, server, or generated file was edited.
- One deliberate choice within handoff latitude: `pub mod external_workspaces;`
  instead of bare `mod` (§2). If the compiler disagrees with anything else,
  the fix is confined to the two glue snippets in §2 — none of it may move
  into the domain modules.
- Watch-items inherited from the gate-92 report, unchanged and unverifiable
  without compiling: the `resolution.rs` `downcast_ref` test suspicion, and
  `Context` field mirroring in test builders.

## 7. Required validation (NOT run by this lane)

Every command below still has to be run; nothing in §2–§4 has been compiled,
clippy-checked, formatted, tested, generated, committed, or pushed:

```sh
cargo test -p libredev-cli --lib prebuilds
cargo test -p libredev-cli --lib external_workspaces
cargo test -p libredev-client --test prebuild_authorization_contracts
cargo test -p libredev-cli --test gate94_cli_registration
cargo test -p libredev-cli --test cli --test honesty        # new root groups vs golden/hidden-verb tables
cargo test -p libredev-cli --test gate85_cli_registration   # registration regression rerun
cargo check -p libredev-cli --all-targets
cargo clippy -p libredev-cli --all-targets
cargo fmt --all -- --check
cargo test -p libredev-cli                                   # full crate
```

Plus the gate-92 live smoke from `reports/external-workspaces-cli.md`
(create → agent-instructions → list against a real deployment) once the
workspace compiles, and the standing gate-75/91/92 inline suites.
