//! Golden-path E2E harness machinery (spec 23, R2.1 lane G).
//!
//! Shared plumbing for the four legs declared in `tests/golden_path.rs`:
//!
//! - [`cluster`]: real-Postgres + in-process server fixture booted through
//!   `boot::assemble_with`, the single production assembly path (spec 23
//!   section 1.2 "minimal server startup"), served through the committed
//!   `serve_with_graceful_shutdown` seam with `TestPg` conventions.
//! - [`tofu`]: `OpenTofu` fixture runner with a `dev_overrides` CLI config
//!   (spec 20 sections 5.4/5.10; the committed bridge equivalent is the
//!   filesystem-mirror `provider::materialize`, which this crate cannot link
//!   because `libredev-provisioner-terraform` is not a dev-dependency of
//!   `libredev-server`, so the CLI contract is rebuilt here from the same
//!   sources of truth).
//! - [`agent`]: full agent-context chain seeded through `libredev-db`, a
//!   canonical `ldv_ag_` token minted through `libredev-agent-token` and
//!   hashed with the boot-seeded verification ring, authenticated against
//!   the mounted `/api/v1/agent/*` API for real, and (once the last seam
//!   converts) the `libredev_agent` binary spawn against the fixture server.
//! - [`terminal`]: spec 37 (Amendment) dial wire contract proved in process
//!   against the real `MeshPtyDial` and the shared dial-JWT codec, plus the
//!   end-to-end echo leg: the seeded agent joins the cluster's coordinator
//!   as a real mesh destination (`agent::AgentMeshNode`, mirroring the
//!   real agent's attach loop) and the spec 23 section 4 flow runs over
//!   `GET /api/v1/agents/{id}/terminal?ticket=...`.
//!
//! Every leg that cannot pass today is gated by a seam function returning
//! [`Blocked`] with the exact lane and reason, never a mock of another lane's
//! module.

use std::{
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub mod agent;
pub mod cluster;
pub mod terminal;
pub mod tofu;

/// A required upstream API or mount that does not exist yet. Carrying the
/// lane and reason in the error type (instead of `todo!()` or a mock) keeps
/// every leg's failure mode honest and greppable:
/// `rg 'blocked on' crates/libredev-server/tests/golden_path`.
#[derive(Debug, Clone, Copy)]
pub struct Blocked(pub &'static str);

impl std::fmt::Display for Blocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "golden path blocked: {}", self.0)
    }
}

impl std::error::Error for Blocked {}

/// Single error type shared by every leg so `#[tokio::test]` bodies stay a
/// one-line `... .await.unwrap()`.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    #[error(transparent)]
    Blocked(#[from] Blocked),
    #[error("postgres fixture: {0}")]
    TestPg(#[from] libredev_db::TestPgError),
    #[error("migration: {0}")]
    Migrate(#[from] libredev_db::MigrateError),
    #[error("boot assembly: {0}")]
    Boot(#[from] libredev_server::boot::BootError),
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("server: {0}")]
    Serve(#[from] libredev_server::ServeError),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Other(String),
}

/// Convenience alias for leg and helper results.
pub type HarnessResult<T> = Result<T, HarnessError>;

/// First-account credentials for the fixture (created through
/// `POST /api/v1/bootstrap`, never seeded out of band; decision F7 ships no
/// default admin).
pub const ADMIN_EMAIL: &str = "admin@golden-path.test";
pub const ADMIN_USERNAME: &str = "admin";
pub const ADMIN_PASSWORD: &str = "golden-path-first-account-2026!";

/// Repository root resolved from this crate's manifest directory
/// (`<root>/crates/libredev-server` -> `<root>`).
#[must_use]
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/libredev-server sits two levels under the workspace root")
        .to_path_buf()
}

/// A throwaway fixture directory removed on drop. `tempfile` is not a
/// dev-dependency of this crate, so the harness carries its own minimal
/// equivalent (stdout-visible path plus best-effort recursive removal).
#[derive(Debug)]
pub struct FixtureDir {
    path: PathBuf,
}

impl FixtureDir {
    /// Creates `<system temp>/libredev-golden-<tag>-<pid>-<nanos>`.
    pub fn new(tag: &str) -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() % 1_000_000_000);
        let path = std::env::temp_dir().join(format!(
            "libredev-golden-{}-{}-{nanos}",
            tag.replace('_', "-"),
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Recursive file-tree copy (no `walkdir`/`tempfile` in this crate's dev
/// dependencies; `std::fs` covers what a template directory needs).
pub fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Candidate `cargo build` output directories, honoring `CARGO_TARGET_DIR`
/// and `CARGO_BUILD_TARGET` (debug first: `cargo test` builds debug).
#[must_use]
pub fn cargo_output_dirs() -> Vec<PathBuf> {
    let root = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace_root().join("target"), PathBuf::from);
    let mut dirs = vec![root.join("debug"), root.join("release")];
    if let Some(triple) = std::env::var_os("CARGO_BUILD_TARGET") {
        let triple = PathBuf::from(triple);
        dirs.push(root.join(&triple).join("debug"));
        dirs.push(root.join(&triple).join("release"));
    }
    dirs
}

/// Locates a freshly built workspace binary by target name, mirroring the
/// `CARGO_BIN_EXE_<name>` lookup those bins would get if they were
/// dev-dependency bins of this crate (they are not, and adding them is not
/// this lane's edit).
#[must_use]
pub fn find_built_binary(name: &str) -> Option<PathBuf> {
    let executable = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    cargo_output_dirs()
        .into_iter()
        .map(|dir| dir.join(&executable))
        .find(|path| path.is_file())
}

/// `sha256_hex` over UTF-8 bytes, identical in output to the committed
/// bridge helper `libredev-provisioner-terraform/src/env.rs:157`
/// (`LIBREDEV_PARAMETER_<sha256hex(name)>` naming contract, spec 20
/// section 5.6).
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    use sha2::{Digest as _, Sha256};
    hex::encode(Sha256::digest(input.as_bytes()))
}
