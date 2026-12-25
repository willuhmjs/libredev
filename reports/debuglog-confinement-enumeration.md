# Debug-log confinement and enumeration-bound repair (gate 139)

Date: 2026-12-25. Scope: support-debug findings 2–3 in
`crates/libredev-agent/src/debuglogs.rs`. This lane is **WRITE ONLY**. No
cargo/rustc/pnpm command, test, build, compilation, formatter, generator,
migration, network/live-system operation, commit, push, deploy, or OpenAPI-SDK
generation was performed. Tests below are written, not run.

## Findings closed

1. The reader used `symlink_metadata(path)` followed by a separate
   `File::open(path)`. The writer similarly inspected the active path and later
   opened it by name; rotation used path-based remove/rename/open operations.
   A final-component swap could therefore select a different file between the
   check and use.
2. Enumeration stopped after the directory-entry budget without returning that
   the bound had fired. Callers could report `truncated: false` after omitting
   generations, and an active file located beyond the bound could be misreported
   as missing.

The repair pins a directory handle and performs lookups, opens, deletion, and
rename relative to that handle. Opened files are checked with `fstat` metadata;
where the platform exposes device/inode identity, the opened identity must match
the identity observed during enumeration/inspection. Regular-file replacement is
thus refused as well as symlink replacement.

## Exact platform behavior

### Linux and macOS backend

The agent already depends on `libc`; no dependency or Cargo file changed. std
does not expose the required directory-FD-relative operations, so a private
`platform` module in `debuglogs.rs` uses them directly.

- **Root:** the configured parent is opened once, then the final root name uses
  `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, followed by handle
  metadata verification. Writer creation initializes only the parent with
  `create_dir_all`, then uses parent-FD-relative `mkdirat(0700)` before the
  no-follow open; it never calls `create_dir_all` on the final root. Thus even a
  dangling root symlink cannot create its outside target. Paths with no final file
  name (for example `/` or `.`) are opened directly no-follow and are not created.
  The root is chmodded `0700` with `fchmod` through the opened handle, and
  reader/writer retain that handle for the complete operation.
- **Enumeration:** a fresh `openat(".", O_DIRECTORY | O_NOFOLLOW)` handle plus
  `fdopendir` + `readdir` reads the pinned directory, not a re-resolved pathname.
  The fresh open description avoids the shared directory offset of `dup`.
  `.` and `..` are skipped to match `read_dir`.
  Every matching rotated name is classified with
  `fstatat(AT_SYMLINK_NOFOLLOW)`. The entry budget permits one look-ahead name
  to distinguish an exact-bound walk from a bound hit; that look-ahead name is
  not classified or metadata-inspected. `Enumeration` now returns candidates,
  refused count, `directory_bound_hit`, and `inspected_entries` to the caller.
- **Reader open:** `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)`
  relative to the pinned root. `O_NONBLOCK` prevents a substituted FIFO from
  blocking before the handle is rejected; it does not change regular-file read
  semantics. Handle metadata must say regular file and its device/inode must
  equal the enumerated identity. `ENOENT`, `ELOOP`, non-regular type, and identity
  mismatch become the existing marked `FILE_VANISHED` race path; other I/O errors
  remain explicit.
- **Active anchor:** the fixed `agent.log` name is independently inspected with
  `fstatat(AT_SYMLINK_NOFOLLOW)` through the same root handle after enumeration.
  Its presence therefore does not depend on readdir order or the directory bound.
  A genuine `NotFound` at that direct probe remains `DebugLogReadError::Root`
  (the existing local 503); an active symlink/non-regular file is an explicit
  `DebugLogReadError::Active` refusal (the existing local 500), not a fabricated
  “missing active” inference. Active presence is checked before applying the
  matching-file budget, so even an injected zero file budget cannot turn a present
  active file into a missing-active error.
- **Writer create/reopen/append:** existing active files use
  `openat(O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)` and must
  match the inspected device/inode. Fresh files add `O_CREAT | O_EXCL`, mode
  `0600`; handle metadata must be regular and `fchmod(0600)` re-asserts the mode.
  Before every append, both the open handle identity and a fresh no-follow lookup
  relative to the pinned root must still equal the active identity. A replaced
  active name fails instead of appending to an orphaned or substituted file.
- **Rotation:** oldest-generation deletion uses `unlinkat`; generation shifts and
  active rotation use `renameat`, all relative to the pinned root. Source type and
  device/inode are re-verified, and the destination must be absent at the
  no-follow inspection. Fresh active creation uses the exclusive no-follow open
  above. Failed rotation preserves bounded append degradation **only** if the old
  active handle still passes the active-name identity check; otherwise the event
  fails closed and follows the existing process-stream warning path.
- **Retention probe:** the fixed oldest-generation check also uses no-follow
  `fstatat` relative to the reader's pinned root; it no longer re-resolves the
  root pathname.

The configured root's **parent components** are still resolved by the OS once,
as with ordinary configured-path opening; the final root component is no-follow.
The parent deployment must therefore be trusted. After the root handle is open,
renaming the root pathname does not redirect these operations.

### Other targets — explicit fail-closed handoff

Targets other than Linux/macOS (including Windows and other Unix variants) compile
through a stub that returns `io::ErrorKind::Unsupported` before creating or reading
logs. There is deliberately **no fallback to pathname opens**, because such a
fallback could silently follow symlinks/reparse points. This preserves
cross-platform builds but makes the debug-log feature unavailable on those targets
until a target owner supplies and validates a backend.

A Windows handoff needs directory-handle-relative open/rename/delete semantics,
reparse-point refusal (not merely a post-open path-string check), opened-handle
file-type verification, and a stable file-identity comparison. Another Unix
handoff needs validated `openat`/`fstatat` flags and stat layout plus a reliable
`readdir` end-vs-error errno mechanism. These are separate implementation gates,
not behavior silently assumed by this lane.

### Residual namespace boundary

These changes close the reported check/open and root-reresolution swaps. As with
any descriptor-based appender, an attacker who already can modify the log
directory can rename an open inode after the final identity check and before/during
`write`; a descriptor continues to reference that inode. Rename destination
absence is likewise not an atomic no-replace primitive on both supported systems,
although `renameat` never follows a substituted symlink target. Identity checks
also depend on the filesystem reporting stable, meaningful device/inode values and
cannot distinguish another hard link to the same inode. This lane does not claim a
new same-UID hostile-directory guarantee or redesign permissions. The `0700` root,
`0600` files, process UID separation, and deployment filesystem semantics remain
required validation items below.

## Enumeration and marker contract

All four neighboring support-debug gates were inspected before choosing the
marker behavior: gate 138 (`support-bundle-denial-status.md`), gate 140
(`agent-local-bridge-bounded-exchange.md`), gate 141
(`mesh-dial-epoch-teardown.md`), and gate 142
(`debug-proxy-framing-contract.md`). They preserve the authoritative header and
opaque marker-containing body; none coordinates a new agent marker code.

The underlying four coordinated contract documents were also inspected:

- `reports/agent-runtime-debug-logs.md`
- `reports/support-bundle-agent-diagnostics.md`
- `reports/support-bundle-dial-wiring.md`
- `reports/agent-local-debug-log-bridge.md`

They coordinate seven advisory codes and make `X-LibreDev-Logs-Truncated` the
authoritative completeness signal. **No code or prefix was added or renamed.** A
directory-entry bound hit now calls `Omissions::note`, so every successful read
that hits the bound sets `DebugLogRead::truncated = true` and emits:

```text
# libredev-debuglogs FILE_COUNT_OMITTED: directory-entry bound hit after N inspected entries; one or more uninspected entries may contain omitted debug log generations
```

`FILE_COUNT_OMITTED` is intentionally reused rather than introducing an
uncoordinated eighth code. Its human text distinguishes this directory-scan use
from the existing numeric older-file file-count message. An exact-bound walk with
no look-ahead entry remains clean. A bound hit even on non-matching entries is
still marked, because the walk cannot prove that later entries are irrelevant.
Downstream gates continue to pass markers as advisory bytes and derive completeness
only from the existing header/`truncated` flag.

## Tests written (NOT run)

### Deterministic unit tests in `src/debuglogs.rs`

Thread-local, one-shot `cfg(test)` hooks inject swaps without sleeping or relying
on scheduler timing:

- reader symlink swap at open, including end-to-end `FILE_VANISHED` + truncation;
- reader regular-file device/inode swap at open;
- reader name swap after open, proving the pinned original inode is read and the
  outside symlink target is not;
- writer reopen symlink and regular-file inode swaps at append-open;
- writer symlink swap before append, caught by the final identity check;
- active and rotated-generation symlink swaps at rotation rename, plus an
  oldest-generation symlink swap at rotation deletion;
- a plant at the fresh active name during rotation reopen;
- directory-bound truncation/marker with the active file first, middle, and beyond
  the injected enumeration bound, including omitted rotated-generation visibility;
- exact-bound clean read, genuine missing-active error under a bound, and present
  active with a zero matching-file budget;
- two complete enumeration walks through one pinned root, proving independent
  directory offsets and repeatable normal-path results;
- all pre-existing normal rotation, ordering, permission, cursor, ceiling, budget,
  retention, symlink, and malformed-line tests remain in the module.

### Public integration tests in `tests/debuglog_confinement.rs`

- normal create → reopen → append → read round trip, chronological bytes, clean
  truncation state, and `0700`/`0600` modes;
- static active symlink refusal on both writer create and reopen;
- static active and rotated reader symlink refusal without target disclosure;
- root symlink refusal for reader/writer, proof that the target directory mode is
  not changed, and a dangling-root case proving no outside directory is created.

## Required executor validation

No command below was run in this lane. At minimum, an executor should run the new
unit/integration tests, the existing agent debug-log suites, formatting/lint checks,
and cross-target compile checks for the fail-closed stubs:

```text
cargo test -p libredev-agent --lib debuglogs::tests
cargo test -p libredev-agent --test debuglog_confinement
cargo test -p libredev-agent --test agent_debug_logs
cargo clippy -p libredev-agent --all-targets -- -D warnings
```

Run the socket-level debug-log contract as well, then exercise the deterministic
tests repeatedly on Linux and macOS. Cross-compile at least one non-Linux/macOS
target to prove the `Unsupported` stub builds; do not treat that as runtime validation
of a secure backend on that target.

## Separate deployment validation handoff — local socket UID/mode

No `localapi.rs`, socket bind, authorization, UID, mode, or permission design was
changed in this gate. In particular, the existing bind path does not gain a new
chmod from this lane. A deployment validator must separately record the agent
process UID, workspace UID, state-directory ownership/mode, `agent.sock` owner and
exact mode, process umask, and runtime log root/file ownership and modes on the real
deployment. Verify that the intended same-UID/different-UID access cases match the
existing local-socket trust contract, that a separate workspace UID cannot read or
replace the `0700`/`0600` log objects, and that the socket's actual mode is acceptable
for that deployment. Any socket-mode or UID redesign requires its own approved gate;
it is not smuggled into this confinement fix.

## Ownership

Changed only:

- `crates/libredev-agent/src/debuglogs.rs`
- `crates/libredev-agent/tests/debuglog_confinement.rs` (new)
- `reports/debuglog-confinement-enumeration.md` (new)

No generated/Cargo files, ledger, feature/continuation documents, bridge/mesh/dial
files, server proxy, CLI, or site files were edited.
