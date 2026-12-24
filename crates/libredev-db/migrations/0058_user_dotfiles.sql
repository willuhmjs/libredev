-- 0058_user_dotfiles.sql - owner-scoped dotfiles repository configuration and
-- the durable CLI lifecycle projection served by GET/PUT /users/me/dotfiles
-- (reports/dotfiles-server-route.md).
--
-- Prefix note: the weekly-failed-build digest lane renumbered its migration
-- from 0056 to 0057 under the first-claimer adjudication (see the renumber
-- header in 0057_weekly_failed_build_digest.sql). A read-only directory
-- re-audit at this lane's dispatch confirmed 57 files, contiguous prefixes
-- 0001-0057, no duplicates, so 0058 is the next free prefix.
--
-- One row per user, addressed only by `user_id`: the API deliberately has no
-- caller-supplied user id (mirroring /users/me/appearance), so knowledge of
-- another user's id can never address their configuration. `repository` and
-- `branch` are the desired-state configuration the site edits; `status`,
-- `last_success_at`, `last_failure_at`, `last_error`, `conflicts`,
-- `install_script`, and `instructions` are the projection of the CLI
-- lifecycle state file (`.libredev-dotfiles.json`, crates/libredev-cli/src/
-- dotfiles.rs). The server NEVER clones, symlinks, or executes anything:
-- installs run only in the workspace through the CLI, whose recognized
-- install scripts require explicit confirmation and whose conflicts are
-- preserved as non-overwriting `.bak` files. Conflict rows carry those
-- backup paths verbatim for review; nothing here is shell-evaluated.
--
-- The `status` vocabulary and length caps mirror the shared wire DTOs
-- (libredev-types/src/dotfiles.rs) and the server route validator
-- (crates/libredev-server/src/users/dotfiles.rs): repository <= 2048 chars,
-- branch <= 255 chars, validated before every write.

CREATE TABLE IF NOT EXISTS user_dotfiles (
  user_id         uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  repository      text NOT NULL DEFAULT ''
    CONSTRAINT user_dotfiles_repository_len
    CHECK (char_length(repository) <= 2048),
  branch          text
    CONSTRAINT user_dotfiles_branch_len
    CHECK (branch IS NULL OR char_length(branch) <= 255),
  status          text NOT NULL DEFAULT 'never'
    CONSTRAINT user_dotfiles_status_check
    CHECK (status IN ('never', 'success', 'failure')),
  last_success_at timestamptz,
  last_failure_at timestamptz,
  last_error      text,
  conflicts       jsonb NOT NULL DEFAULT '[]'::jsonb,
  install_script  text,
  instructions    jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE user_dotfiles IS
  'Owner-scoped dotfiles configuration plus the CLI lifecycle projection for /users/me/dotfiles. Lifecycle columns are a projection only; the CLI state file in the workspace home remains the local source of truth.';
COMMENT ON COLUMN user_dotfiles.repository IS
  'Desired dotfiles Git repository URL as one argv-safe value (no whitespace or shell metacharacters; validated by the route). Empty string means unconfigured.';
COMMENT ON COLUMN user_dotfiles.branch IS
  'Desired branch, or NULL for the repository default. Git-refspec-safe names only (validated by the route).';
COMMENT ON COLUMN user_dotfiles.status IS
  'Last projected CLI lifecycle status: never, success, or failure. Written by lifecycle ingestion, never by the site PUT.';
COMMENT ON COLUMN user_dotfiles.conflicts IS
  'JSON array of {source, destination, backup} conflict rows from the last CLI run; backups are non-overwriting .bak paths preserved for the user, never deleted by the server.';
COMMENT ON COLUMN user_dotfiles.install_script IS
  'Repository-relative path of the recognized install script that ran after explicit CLI confirmation; informational projection, never executed by the server.';
