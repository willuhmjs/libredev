# CLI stat and first-party dotfiles lane

## Implemented

- Added `libredev stat cpu`, `libredev stat mem`, and `libredev stat disk` to the
  clap tree and dispatcher. The shipped metadata forms are supported directly,
  including `stat disk --path …`.
- Added `--host`, `--prefix Ki|Mi|Gi|Ti` (lowercase aliases are accepted), and
  `--path`. Scalar stdout is one numeric value followed by a newline; JSON is
  available with `--output json` or `--json` and includes the metric, scope,
  value, unit, and applicable bytes/prefix/path fields.
- Added an independent Linux sampler using procfs, cgroup v1/v2 counters, and
  direct `df` argument-vector invocation. CPU and memory have injectable
  `Sampler` seams and pure conversion/parsing functions; no agent telemetry or
  Coder implementation is used.
- Added `libredev dotfiles [REPO_URL]` with environment-based repository,
  home, branch, and symlink-directory configuration. The workflow supports
  shallow clone, fast-forward-only updates, optional branches, URL-change
  repository backups, recognized install-script confirmation, and dotfile
  symlinks. Existing destinations and repositories are preserved using
  non-overwriting `.bak`/`.bak.N` names.
- Git and install scripts use argument vectors, not shell command strings.
  Repository URLs, branches, and script paths are validated; Git host-key
  verification is not disabled or overridden. Lifecycle state is persisted as
  `.libredev-dotfiles.json` and is readable with `libredev dotfiles --status`.
- Replaced the template's `git clone … || true` with the CLI lifecycle. The
  module passes values through container environment entries and exits the
  setup shell on failure. The catalog now describes updates, backups, and
  confirmed install scripts.
- Added the Dotfiles settings route, typed API/query modules, and settings
  navigation. The page covers repository/branch configuration, success and
  failure timestamps/errors, conflict backups, and accessible install and
  recovery instructions.

## Files changed

- `crates/libredev-cli/src/cli.rs`
- `crates/libredev-cli/src/lib.rs`
- `crates/libredev-cli/src/stat.rs` (new)
- `crates/libredev-cli/src/dotfiles.rs` (new)
- `crates/libredev-server/src/templates/builder/assets/modules/dotfiles.tf`
- `crates/libredev-server/src/templates/builder.rs`
- `crates/libredev-server/tests/dotfiles_template.rs` (new)
- `site/src/lib/api/dotfiles.ts` (new)
- `site/src/lib/api/dotfiles.test.ts` (new)
- `site/src/lib/api/queries/dotfiles.ts` (new)
- `site/src/routes/(app)/@me/settings/dotfiles/+page.svelte` (new)
- `site/src/routes/(app)/@me/settings/dotfiles/route.test.ts` (new)
- `site/src/routes/(app)/@me/settings/+layout.svelte`
- `reports/cli-stat-dotfiles.md`

Tests were added inside the new Rust modules for all shipped stat forms,
host/container/prefix/path sampling, scalar/JSON output, pure sampling seams,
clone/fast-forward/branch/URL-change behavior, script confirmation, symlink
conflicts and backup preservation, host-key defaults, untrusted input, and
lifecycle state. Site API/query and route contract tests cover configuration,
success/failure, conflicts, and install instructions. The template source
contract test covers failure honesty and shell interpolation avoidance.

## Validation still required

No build, compile, test, formatter, or live-system command was run under the
write-only restriction. Validation remains required:

- Run focused `libredev-cli` Rust tests and `cargo check`/`clippy` for the CLI.
- Run the dotfiles template source test and template-builder/HCL validation.
- Run the new site API/query/route tests, Svelte/TypeScript checks, and lint.
- Exercise real Git clone/pull/branch/URL-change and install-script flows in an
  isolated workspace, including SSH host-key failure behavior and `.bak`
  recovery.
- The site client uses the first-party `/api/v1/users/me/dotfiles` projection.
  This lane did not add server routes, authorization code, OpenAPI entries, or
  generated inventories. The owning server integration must provide/verify
  that route before browser end-to-end validation; the CLI `--status --json`
  output is the local lifecycle source of truth.
