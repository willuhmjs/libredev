//! First-party dotfiles lifecycle for the CLI.
//!
//! Git and install scripts are invoked with argument vectors, never through a
//! shell command string. Repository URLs, branch names, and relative script
//! paths are therefore data rather than shell syntax. Normal Git SSH host-key
//! verification is intentionally left untouched.

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, anyhow, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::cli::{DotfilesArgs, StatOutputArgs};
use crate::{Env, EXIT_OK};

pub const STATE_FILE_NAME: &str = ".libredev-dotfiles.json";

/// Recognized setup entry points, in precedence order. A repository uses the
/// first one found; automatic dotfile symlinking is skipped when one runs.
pub const RECOGNIZED_INSTALL_SCRIPTS: &[&str] = &[
    "install.sh",
    "install",
    "bootstrap.sh",
    "bootstrap",
    "setup.sh",
    "setup",
    "script/install.sh",
    "script/install",
    "script/bootstrap.sh",
    "script/bootstrap",
    "script/setup.sh",
    "script/setup",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DotfilesStatus {
    #[default]
    Never,
    Success,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotfilesConflict {
    pub source: String,
    pub destination: String,
    pub backup: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DotfilesReport {
    pub repository: String,
    pub branch: Option<String>,
    pub repo_dir: PathBuf,
    pub symlink_dir: PathBuf,
    pub action: String,
    pub backup: Option<PathBuf>,
    pub install_script: Option<PathBuf>,
    pub conflicts: Vec<DotfilesConflict>,
    pub instructions: Vec<String>,
}

/// Durable state written beside the persistent home. The site can project
/// this same shape when a dotfiles status API is available; the CLI status
/// command is the local source of truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotfilesState {
    pub repository: String,
    pub branch: Option<String>,
    pub status: DotfilesStatus,
    pub last_success_at: Option<String>,
    pub last_failure_at: Option<String>,
    pub last_error: Option<String>,
    pub conflicts: Vec<DotfilesConflict>,
    pub install_script: Option<String>,
    pub instructions: Vec<String>,
}

impl DotfilesState {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            repository: String::new(),
            branch: None,
            status: DotfilesStatus::Never,
            last_success_at: None,
            last_failure_at: None,
            last_error: None,
            conflicts: Vec::new(),
            install_script: None,
            instructions: vec!["Configure a repository and run `libredev dotfiles <url>`.".to_owned()],
        }
    }
}

#[derive(Debug, Clone)]
pub struct DotfilesOptions {
    pub repository: String,
    pub repo_dir: PathBuf,
    pub symlink_dir: PathBuf,
    pub home: PathBuf,
    pub branch: Option<String>,
    pub yes: bool,
}

/// High-level Git seam. Implementations must not disable host-key checks or
/// route a repository through a shell.
pub trait Git {
    fn clone(&self, repository: &str, branch: Option<&str>, destination: &Path) -> Result<()>;
    fn remote_url(&self, repo: &Path) -> Result<String>;
    fn update(&self, repo: &Path, branch: Option<&str>) -> Result<()>;
}

/// Install-script execution seam. Output goes to diagnostics, keeping JSON
/// and scalar stdout machine-readable.
pub trait ScriptExecutor {
    fn execute(&self, repo: &Path, script: &Path, err: &mut dyn Write) -> Result<()>;
}

/// Confirmation seam for recognized install scripts.
pub trait Confirmation {
    fn confirm(&mut self, prompt: &str, err: &mut dyn Write) -> Result<bool>;
}

/// Produce a Git command without adding environment overrides. In particular,
/// do not add `GIT_SSH_COMMAND`, `StrictHostKeyChecking=no`, or a shell.
#[must_use]
pub fn git_command(args: &[OsString]) -> Command {
    let mut command = Command::new("git");
    command.args(args);
    command
}

#[derive(Debug, Default)]
pub struct SystemGit;

impl Git for SystemGit {
    fn clone(&self, repository: &str, branch: Option<&str>, destination: &Path) -> Result<()> {
        let mut args = vec![
            OsString::from("clone"),
            OsString::from("--depth"),
            OsString::from("1"),
        ];
        if let Some(branch) = branch {
            args.push(OsString::from("--branch"));
            args.push(OsString::from(branch));
        }
        args.push(OsString::from("--"));
        args.push(OsString::from(repository));
        args.push(destination.as_os_str().to_owned());
        run_git(git_command(&args)).map(|_| ())
    }

    fn remote_url(&self, repo: &Path) -> Result<String> {
        let args = vec![
            OsString::from("-C"),
            repo.as_os_str().to_owned(),
            OsString::from("remote"),
            OsString::from("get-url"),
            OsString::from("origin"),
        ];
        run_git(git_command(&args))
    }

    fn update(&self, repo: &Path, branch: Option<&str>) -> Result<()> {
        let Some(branch) = branch else {
            let args = vec![
                OsString::from("-C"),
                repo.as_os_str().to_owned(),
                OsString::from("pull"),
                OsString::from("--ff-only"),
            ];
            return run_git(git_command(&args)).map(|_| ());
        };
        validate_branch(branch)?;
        let local_ref = format!("refs/heads/{branch}");
        let args = vec![
            OsString::from("-C"),
            repo.as_os_str().to_owned(),
            OsString::from("rev-parse"),
            OsString::from("--verify"),
            OsString::from("--quiet"),
            OsString::from(local_ref),
        ];
        let local_exists = git_command(&args)
            .output()
            .context("cannot inspect the local dotfiles branch")?
            .status
            .success();
        if local_exists {
            let args = vec![
                OsString::from("-C"),
                repo.as_os_str().to_owned(),
                OsString::from("checkout"),
                OsString::from(branch),
            ];
            run_git(git_command(&args))?;
        } else {
            let args = vec![
                OsString::from("-C"),
                repo.as_os_str().to_owned(),
                OsString::from("fetch"),
                OsString::from("origin"),
                OsString::from(branch),
            ];
            run_git(git_command(&args))?;
            let remote_branch = format!("origin/{branch}");
            let args = vec![
                OsString::from("-C"),
                repo.as_os_str().to_owned(),
                OsString::from("checkout"),
                OsString::from("--track"),
                OsString::from("-b"),
                OsString::from(branch),
                OsString::from(remote_branch),
            ];
            run_git(git_command(&args))?;
        }
        // `--ff-only` is essential: a local divergence is an error, never a
        // reset or an automatic merge commit.
        let args = vec![
            OsString::from("-C"),
            repo.as_os_str().to_owned(),
            OsString::from("pull"),
            OsString::from("--ff-only"),
            OsString::from("origin"),
            OsString::from(branch),
        ];
        run_git(git_command(&args)).map(|_| ())
    }
}

fn run_git(mut command: Command) -> Result<String> {
    let output = command.output().context("cannot execute git")?;
    if !output.status.success() {
        bail!(
            "git failed (status {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[derive(Debug, Default)]
pub struct SystemScriptExecutor;

impl ScriptExecutor for SystemScriptExecutor {
    fn execute(&self, repo: &Path, script: &Path, err: &mut dyn Write) -> Result<()> {
        // `sh` receives the path as one argv item. There is no `sh -c` string
        // and no repository/script interpolation into shell source.
        let output = Command::new("sh")
            .arg(script)
            .current_dir(repo)
            .output()
            .with_context(|| format!("cannot execute install script {}", script.display()))?;
        err.write_all(&output.stdout)?;
        err.write_all(&output.stderr)?;
        if !output.status.success() {
            bail!(
                "dotfiles install script {} failed with status {}",
                script.display(),
                output.status
            );
        }
        Ok(())
    }
}

struct CliConfirmation<'a> {
    input: &'a mut dyn Read,
    input_is_terminal: bool,
    yes: bool,
}

impl<'a> CliConfirmation<'a> {
    fn new(input: &'a mut dyn Read, input_is_terminal: bool, yes: bool) -> Self {
        Self {
            input,
            input_is_terminal,
            yes,
        }
    }
}

impl Confirmation for CliConfirmation<'_> {
    fn confirm(&mut self, prompt: &str, err: &mut dyn Write) -> Result<bool> {
        if self.yes {
            return Ok(true);
        }
        if !self.input_is_terminal {
            return Ok(false);
        }
        writeln!(err, "{prompt} [y/N]")?;
        let answer = read_line(self.input)?;
        Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}

fn read_line(input: &mut dyn Read) -> Result<String> {
    let mut line = String::new();
    let mut byte = [0_u8; 1];
    loop {
        let read = input.read(&mut byte)?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(char::from(byte[0]));
    }
    Ok(line)
}

/// Entry point used by the CLI dispatcher.
pub fn run(
    args: DotfilesArgs,
    env: &Env,
    input: &mut dyn Read,
    input_is_terminal: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let home = args
        .home
        .clone()
        .or_else(|| env.get("LIBREDEV_DOTFILES_HOME").map(PathBuf::from))
        .or_else(|| env.get("HOME").map(PathBuf::from))
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow!("cannot determine a home directory; pass --home"))?;

    if args.status {
        if args.repo_url.is_some() {
            bail!("--status cannot be combined with a repository URL");
        }
        let state = read_state(&home)?.unwrap_or_else(DotfilesState::empty);
        write_state_output(out, &state, &args.output)?;
        return Ok(EXIT_OK);
    }

    let repository = args
        .repo_url
        .clone()
        .or_else(|| env.get("LIBREDEV_DOTFILES_REPO").map(str::to_owned))
        .ok_or_else(|| {
            anyhow!("a dotfiles repository URL is required (argument or LIBREDEV_DOTFILES_REPO)")
        })?;
    let branch = args
        .branch
        .clone()
        .or_else(|| env.get("LIBREDEV_DOTFILES_BRANCH").map(str::to_owned))
        .filter(|branch| !branch.is_empty());
    let repo_dir = if args.repo_dir.is_absolute() {
        args.repo_dir.clone()
    } else {
        home.join(&args.repo_dir)
    };
    let symlink_dir = args
        .symlink_dir
        .clone()
        .or_else(|| env.get("LIBREDEV_SYMLINK_DIR").map(PathBuf::from))
        .unwrap_or_else(|| home.clone());
    let options = DotfilesOptions {
        repository,
        repo_dir,
        symlink_dir,
        home: home.clone(),
        branch,
        yes: args.yes,
    };

    let result = {
        let mut confirmation = CliConfirmation::new(input, input_is_terminal, args.yes);
        apply_with_runtime(
            &options,
            &SystemGit,
            &SystemScriptExecutor,
            &mut confirmation,
            err,
        )
    };
    match result {
        Ok(report) => {
            write_success_state(&home, &options, &report)?;
            write_report(out, &report, &args.output)?;
            Ok(EXIT_OK)
        }
        Err(error) => {
            if let Err(state_error) = write_failure_state(&home, &options, &error) {
                return Err(error.context(format!(
                    "additionally could not persist dotfiles failure state: {state_error}"
                )));
            }
            Err(error)
        }
    }
}

/// Apply a repository with injectable Git, script, and confirmation seams.
pub fn apply_with_runtime<G: Git, S: ScriptExecutor, C: Confirmation>(
    options: &DotfilesOptions,
    git: &G,
    scripts: &S,
    confirmation: &mut C,
    err: &mut dyn Write,
) -> Result<DotfilesReport> {
    validate_options(options)?;
    fs::create_dir_all(&options.home)
        .with_context(|| format!("cannot create home directory {}", options.home.display()))?;
    fs::create_dir_all(&options.symlink_dir).with_context(|| {
        format!(
            "cannot create symlink directory {}",
            options.symlink_dir.display()
        )
    })?;

    let mut action = "cloned";
    let mut repository_backup = None;
    if path_exists(&options.repo_dir)? {
        if fs::symlink_metadata(&options.repo_dir)?.file_type().is_symlink() {
            bail!("refusing to replace symlink repository directory {}", options.repo_dir.display());
        }
        let current = git.remote_url(&options.repo_dir).with_context(|| {
            format!(
                "existing destination {} is not a usable Git repository; refusing to overwrite it",
                options.repo_dir.display()
            )
        })?;
        if current != options.repository {
            let backup = backup_repository(&options.repo_dir)?;
            git.clone(
                &options.repository,
                options.branch.as_deref(),
                &options.repo_dir,
            )
            .with_context(|| {
                format!(
                    "could not clone changed repository URL; previous repository preserved at {}",
                    backup.display()
                )
            })?;
            repository_backup = Some(backup);
        } else {
            git.update(&options.repo_dir, options.branch.as_deref())?;
            action = "updated";
        }
    } else {
        if let Some(parent) = options.repo_dir.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("cannot create repository parent {}", parent.display())
            })?;
        }
        git.clone(
            &options.repository,
            options.branch.as_deref(),
            &options.repo_dir,
        )?;
    }

    let install_script = recognized_install_script(&options.repo_dir)?;
    let (install_script, conflicts, instructions) = if let Some(script) = install_script {
        let prompt = format!(
            "Execute recognized dotfiles install script {}?",
            script.display()
        );
        if !options.yes && !confirmation.confirm(&prompt, err)? {
            bail!(
                "recognized install script {} requires explicit confirmation; rerun with --yes to confirm execution",
                script.display()
            );
        }
        scripts.execute(&options.repo_dir, &script, err)?;
        (
            Some(script.clone()),
            Vec::new(),
            vec![format!(
                "Recognized install script {} ran after explicit confirmation.",
                script.display()
            )],
        )
    } else {
        install_symlinks(options, err)?
    };

    Ok(DotfilesReport {
        repository: options.repository.clone(),
        branch: options.branch.clone(),
        repo_dir: options.repo_dir.clone(),
        symlink_dir: options.symlink_dir.clone(),
        action: action.to_owned(),
        backup: repository_backup,
        install_script,
        conflicts,
        instructions,
    })
}

fn validate_options(options: &DotfilesOptions) -> Result<()> {
    validate_repository_url(&options.repository)?;
    if let Some(branch) = &options.branch {
        validate_branch(branch)?;
    }
    if options.repo_dir == Path::new("/")
        || options.repo_dir == options.home
        || options.home.starts_with(&options.repo_dir)
    {
        bail!("repository directory must not be the home directory, its parent, or /");
    }
    if options.repo_dir == options.symlink_dir {
        bail!("repository and symlink directories must be different");
    }
    Ok(())
}

/// Reject shell syntax and whitespace while leaving valid Git URL punctuation
/// intact. The value is still passed as one argv item, not evaluated.
pub fn validate_repository_url(repository: &str) -> Result<()> {
    if repository.is_empty() {
        bail!("dotfiles repository URL cannot be empty");
    }
    if repository.chars().any(|character| {
        character.is_whitespace()
            || character.is_control()
            || matches!(
                character,
                ';' | '$' | '`' | '|' | '&' | '<' | '>' | '\'' | '"' | '\\'
            )
    }) {
        bail!("dotfiles repository URL contains whitespace or shell metacharacters");
    }
    Ok(())
}

/// Validate a branch before using it in Git refspecs and checkout arguments.
pub fn validate_branch(branch: &str) -> Result<()> {
    if branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.contains("..")
        || branch.contains("@{")
        || branch.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || matches!(character, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        bail!("invalid or unsafe Git branch name {branch:?}");
    }
    Ok(())
}

/// Resolve a recognized script without permitting absolute paths or `..`.
pub fn resolve_script_path(repo: &Path, relative: &str) -> Result<PathBuf> {
    let path = Path::new(relative);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("dotfiles script path must be a safe repository-relative path");
    }
    Ok(repo.join(path))
}

/// Find the first recognized install script, refusing symlinked entry points.
pub fn recognized_install_script(repo: &Path) -> Result<Option<PathBuf>> {
    for relative in RECOGNIZED_INSTALL_SCRIPTS {
        let path = resolve_script_path(repo, relative)?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    bail!("recognized install script {} is not a regular file", path.display());
                }
                return Ok(Some(path));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        }
    }
    Ok(None)
}

/// Choose a backup name without ever overwriting an existing `.bak`.
pub fn available_backup_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("cannot derive backup name for {}", path.display()))?;
    let base = format!("{name}.bak");
    for index in 0..1_000_u32 {
        let candidate_name = if index == 0 {
            base.clone()
        } else {
            format!("{base}.{index}")
        };
        let candidate = path.with_file_name(candidate_name);
        if !path_exists(&candidate)? {
            return Ok(candidate);
        }
    }
    bail!("could not allocate a backup path for {}", path.display())
}

fn backup_repository(repo: &Path) -> Result<PathBuf> {
    let backup = available_backup_path(repo)?;
    fs::rename(repo, &backup).with_context(|| {
        format!(
            "cannot preserve existing repository {} as {}",
            repo.display(),
            backup.display()
        )
    })?;
    Ok(backup)
}

fn install_symlinks(
    options: &DotfilesOptions,
    err: &mut dyn Write,
) -> Result<(Vec<DotfilesConflict>, Vec<String>)> {
    let repo = fs::canonicalize(&options.repo_dir)
        .with_context(|| format!("cannot canonicalize repository {}", options.repo_dir.display()))?;
    let symlink_root = fs::canonicalize(&options.symlink_dir).with_context(|| {
        format!(
            "cannot canonicalize symlink directory {}",
            options.symlink_dir.display()
        )
    })?;
    let mut sources = Vec::new();
    for entry in fs::read_dir(&repo)
        .with_context(|| format!("cannot read dotfiles repository {}", repo.display()))?
    {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| {
            anyhow!("dotfiles repository contains a non-UTF-8 file name")
        })?;
        if !name.starts_with('.') || name == ".git" || name == STATE_FILE_NAME {
            continue;
        }
        if entry.file_type()?.is_symlink() {
            bail!("refusing to auto-link symlink source {}", entry.path().display());
        }
        sources.push((name, entry.path()));
    }
    sources.sort_by(|left, right| left.0.cmp(&right.0));
    if sources.is_empty() {
        return Ok((
            Vec::new(),
            vec!["No dot-prefixed files or recognized install script were found.".to_owned()],
        ));
    }

    let mut conflicts = Vec::new();
    let mut instructions = Vec::new();
    for (name, source) in sources {
        let destination = symlink_root.join(&name);
        if path_exists(&destination)? && same_symlink(&destination, &source)? {
            continue;
        }
        let backup = if path_exists(&destination)? {
            let backup = available_backup_path(&destination)?;
            fs::rename(&destination, &backup).with_context(|| {
                format!(
                    "cannot preserve conflicting destination {} as {}",
                    destination.display(),
                    backup.display()
                )
            })?;
            writeln!(
                err,
                "warning: preserved conflicting {} as {}",
                destination.display(),
                backup.display()
            )?;
            Some(backup)
        } else {
            None
        };
        if let Err(error) = create_symlink(&source, &destination) {
            if let Some(backup) = &backup {
                let _ = fs::rename(backup, &destination);
            }
            return Err(error).with_context(|| {
                format!("cannot create dotfile symlink {}", destination.display())
            });
        }
        if let Some(backup) = backup {
            conflicts.push(DotfilesConflict {
                source: source.display().to_string(),
                destination: destination.display().to_string(),
                backup: backup.display().to_string(),
            });
            instructions.push(format!(
                "Review the conflict at {}; the previous file is preserved at {}.",
                destination.display(),
                backup.display()
            ));
        }
    }
    Ok((conflicts, instructions))
}

fn same_symlink(destination: &Path, source: &Path) -> Result<bool> {
    if !fs::symlink_metadata(destination)?.file_type().is_symlink() {
        return Ok(false);
    }
    let target = fs::read_link(destination)?;
    let target = if target.is_absolute() {
        target
    } else {
        destination
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    };
    let (Ok(target), Ok(source)) = (fs::canonicalize(target), fs::canonicalize(source)) else {
        return Ok(false);
    };
    Ok(target == source)
}

#[cfg(unix)]
fn create_symlink(source: &Path, destination: &Path) -> Result<()> {
    std::os::unix::fs::symlink(source, destination)
        .with_context(|| format!("symlink {} -> {}", destination.display(), source.display()))
}

#[cfg(not(unix))]
fn create_symlink(_source: &Path, _destination: &Path) -> Result<()> {
    bail!("automatic dotfile symlinks are only supported on Unix")
}

fn path_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
    }
}

fn state_path(home: &Path) -> PathBuf {
    home.join(STATE_FILE_NAME)
}

/// Read the durable lifecycle state, if one has been written.
pub fn read_state(home: &Path) -> Result<Option<DotfilesState>> {
    let path = state_path(home);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let state = serde_json::from_str(&text)
        .with_context(|| format!("invalid dotfiles state in {}", path.display()))?;
    Ok(Some(state))
}

fn write_state(home: &Path, state: &DotfilesState) -> Result<()> {
    fs::create_dir_all(home)?;
    let path = state_path(home);
    let temporary = home.join(format!(".libredev-dotfiles.json.{}.tmp", std::process::id()));
    fs::write(&temporary, serde_json::to_string_pretty(state)?)
        .with_context(|| format!("cannot write {}", temporary.display()))?;
    fs::rename(&temporary, &path)
        .with_context(|| format!("cannot replace dotfiles state {}", path.display()))?;
    Ok(())
}

fn write_success_state(home: &Path, options: &DotfilesOptions, report: &DotfilesReport) -> Result<()> {
    let mut state = read_state(home)?.unwrap_or_else(DotfilesState::empty);
    state.repository = options.repository.clone();
    state.branch = options.branch.clone();
    state.status = DotfilesStatus::Success;
    state.last_success_at = Some(Utc::now().to_rfc3339());
    state.last_error = None;
    state.conflicts = report.conflicts.clone();
    state.install_script = report
        .install_script
        .as_ref()
        .map(|path| path.display().to_string());
    state.instructions = report.instructions.clone();
    write_state(home, &state)
}

fn write_failure_state(home: &Path, options: &DotfilesOptions, error: &anyhow::Error) -> Result<()> {
    let mut state = read_state(home)?.unwrap_or_else(DotfilesState::empty);
    state.repository = options.repository.clone();
    state.branch = options.branch.clone();
    state.status = DotfilesStatus::Failure;
    state.last_failure_at = Some(Utc::now().to_rfc3339());
    state.last_error = Some(format!("{error:#}"));
    state.instructions = vec![format!(
        "Resolve the dotfiles error and rerun `libredev dotfiles --home {} --yes <url>`.",
        home.display()
    )];
    write_state(home, &state)
}

fn write_report(out: &mut dyn Write, report: &DotfilesReport, output: &StatOutputArgs) -> Result<()> {
    if output.is_json() {
        writeln!(out, "{}", serde_json::to_string_pretty(report)?)?;
        return Ok(());
    }
    writeln!(out, "Dotfiles {} for {}", report.action, report.repository)?;
    writeln!(out, "repository: {}", report.repo_dir.display())?;
    if let Some(branch) = &report.branch {
        writeln!(out, "branch: {branch}")?;
    }
    if let Some(backup) = &report.backup {
        writeln!(out, "previous repository backup: {}", backup.display())?;
    }
    if let Some(script) = &report.install_script {
        writeln!(out, "install script: {}", script.display())?;
    }
    for conflict in &report.conflicts {
        writeln!(
            out,
            "conflict: {} preserved as {}",
            conflict.destination, conflict.backup
        )?;
    }
    for instruction in &report.instructions {
        writeln!(out, "instruction: {instruction}")?;
    }
    Ok(())
}

fn write_state_output(
    out: &mut dyn Write,
    state: &DotfilesState,
    output: &StatOutputArgs,
) -> Result<()> {
    if output.is_json() {
        writeln!(out, "{}", serde_json::to_string_pretty(state)?)?;
        return Ok(());
    }
    writeln!(out, "status: {:?}", state.status)?;
    writeln!(out, "repository: {}", state.repository)?;
    if let Some(branch) = &state.branch {
        writeln!(out, "branch: {branch}")?;
    }
    if let Some(success) = &state.last_success_at {
        writeln!(out, "last success: {success}")?;
    }
    if let Some(failure) = &state.last_failure_at {
        writeln!(out, "last failure: {failure}")?;
    }
    if let Some(error) = &state.last_error {
        writeln!(out, "error: {error}")?;
    }
    for conflict in &state.conflicts {
        writeln!(
            out,
            "conflict: {} preserved as {}",
            conflict.destination, conflict.backup
        )?;
    }
    for instruction in &state.instructions {
        writeln!(out, "instruction: {instruction}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::OsStr;

    use anyhow::anyhow;
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Command as CliCommand};

    const URL: &str = "https://example.invalid/dotfiles.git";

    #[derive(Debug)]
    struct FakeGit {
        calls: RefCell<Vec<String>>,
        remote: RefCell<String>,
        fail_clone: bool,
    }

    impl FakeGit {
        fn new(remote: &str) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                remote: RefCell::new(remote.to_owned()),
                fail_clone: false,
            }
        }
    }

    impl Git for FakeGit {
        fn clone(&self, repository: &str, branch: Option<&str>, destination: &Path) -> Result<()> {
            self.calls.borrow_mut().push(format!(
                "clone:{repository}:{branch:?}:{}",
                destination.display()
            ));
            if self.fail_clone {
                return Err(anyhow!("injected clone failure"));
            }
            fs::create_dir_all(destination.join(".git"))?;
            Ok(())
        }

        fn remote_url(&self, _repo: &Path) -> Result<String> {
            Ok(self.remote.borrow().clone())
        }

        fn update(&self, repo: &Path, branch: Option<&str>) -> Result<()> {
            self.calls.borrow_mut().push(format!(
                "update:{}:{branch:?}",
                repo.display()
            ));
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct FakeScripts {
        calls: RefCell<Vec<PathBuf>>,
    }

    impl ScriptExecutor for FakeScripts {
        fn execute(&self, _repo: &Path, script: &Path, _err: &mut dyn Write) -> Result<()> {
            self.calls.borrow_mut().push(script.to_owned());
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct FakeConfirmation {
        answers: RefCell<Vec<bool>>,
        prompts: RefCell<Vec<String>>,
    }

    impl Confirmation for FakeConfirmation {
        fn confirm(&mut self, prompt: &str, _err: &mut dyn Write) -> Result<bool> {
            self.prompts.borrow_mut().push(prompt.to_owned());
            Ok(self.answers.borrow_mut().pop().unwrap_or(false))
        }
    }

    fn options(home: &Path, repository: &str) -> DotfilesOptions {
        DotfilesOptions {
            repository: repository.to_owned(),
            repo_dir: home.join(".dotfiles"),
            symlink_dir: home.to_owned(),
            home: home.to_owned(),
            branch: None,
            yes: false,
        }
    }

    fn existing_repo(options: &DotfilesOptions) {
        fs::create_dir_all(options.repo_dir.join(".git")).unwrap();
    }

    fn apply(
        options: &DotfilesOptions,
        git: &FakeGit,
        scripts: &FakeScripts,
        confirmation: &mut FakeConfirmation,
    ) -> Result<DotfilesReport> {
        apply_with_runtime(options, git, scripts, confirmation, &mut Vec::<u8>::new())
    }

    #[test]
    fn clone_and_fast_forward_update_are_distinct() {
        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), URL);
        let git = FakeGit::new(URL);
        let scripts = FakeScripts::default();
        let mut confirmation = FakeConfirmation::default();
        let report = apply(&options, &git, &scripts, &mut confirmation).unwrap();
        assert_eq!(report.action, "cloned");
        assert!(git.calls.borrow()[0].starts_with("clone:"));

        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), URL);
        existing_repo(&options);
        let git = FakeGit::new(URL);
        let report = apply(&options, &git, &scripts, &mut confirmation).unwrap();
        assert_eq!(report.action, "updated");
        assert!(git.calls.borrow()[0].starts_with("update:"));
        assert!(!git.calls.borrow()[0].starts_with("clone:"));
    }

    #[test]
    fn branch_selection_reaches_the_fast_forward_seam() {
        let temp = tempfile::tempdir().unwrap();
        let mut options = options(temp.path(), URL);
        options.branch = Some("feature/workspace".to_owned());
        existing_repo(&options);
        let git = FakeGit::new(URL);
        let scripts = FakeScripts::default();
        let mut confirmation = FakeConfirmation::default();
        let report = apply(&options, &git, &scripts, &mut confirmation).unwrap();
        assert_eq!(report.branch.as_deref(), Some("feature/workspace"));
        assert!(git.calls.borrow()[0].contains("feature/workspace"));
    }

    #[test]
    fn changed_url_preserves_the_old_repository_as_bak() {
        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), "https://example.invalid/new.git");
        existing_repo(&options);
        fs::write(options.repo_dir.join("old-marker"), "old").unwrap();
        let git = FakeGit::new(URL);
        let scripts = FakeScripts::default();
        let mut confirmation = FakeConfirmation::default();
        let report = apply(&options, &git, &scripts, &mut confirmation).unwrap();
        let backup = temp.path().join(".dotfiles.bak");
        assert_eq!(report.backup.as_deref(), Some(backup.as_path()));
        assert_eq!(fs::read_to_string(backup.join("old-marker")).unwrap(), "old");
        assert!(options.repo_dir.join(".git").is_dir());
    }

    #[test]
    fn failed_url_change_clone_leaves_the_backup_intact() {
        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), "https://example.invalid/new.git");
        existing_repo(&options);
        fs::write(options.repo_dir.join("old-marker"), "old").unwrap();
        let mut git = FakeGit::new(URL);
        git.fail_clone = true;
        let scripts = FakeScripts::default();
        let mut confirmation = FakeConfirmation::default();
        let error = apply(&options, &git, &scripts, &mut confirmation).unwrap_err();
        assert!(format!("{error:#}").contains(".dotfiles.bak"));
        assert_eq!(
            fs::read_to_string(temp.path().join(".dotfiles.bak/old-marker")).unwrap(),
            "old"
        );
    }

    #[test]
    fn recognized_script_requires_confirmation_and_then_runs() {
        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), URL);
        existing_repo(&options);
        fs::write(options.repo_dir.join("install.sh"), "echo installed").unwrap();
        let git = FakeGit::new(URL);
        let scripts = FakeScripts::default();
        let mut confirmation = FakeConfirmation::default();
        confirmation.answers.borrow_mut().push(false);
        let error = apply(&options, &git, &scripts, &mut confirmation).unwrap_err();
        assert!(format!("{error:#}").contains("--yes"));
        assert!(scripts.calls.borrow().is_empty());

        confirmation.answers.borrow_mut().push(true);
        let report = apply(&options, &git, &scripts, &mut confirmation).unwrap();
        let expected_script = options.repo_dir.join("install.sh");
        assert_eq!(report.install_script.as_deref(), Some(expected_script.as_path()));
        assert_eq!(scripts.calls.borrow().len(), 1);
        assert!(confirmation.prompts.borrow()[0].contains("install.sh"));
    }

    #[test]
    fn recognized_script_precedence_is_stable() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("install"), "second").unwrap();
        fs::write(temp.path().join("install.sh"), "first").unwrap();
        assert_eq!(
            recognized_install_script(temp.path()).unwrap(),
            Some(temp.path().join("install.sh"))
        );
    }

    #[test]
    fn symlink_conflicts_preserve_bak_and_existing_backups() {
        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), URL);
        existing_repo(&options);
        fs::write(options.repo_dir.join(".vimrc"), "new").unwrap();
        fs::write(temp.path().join(".vimrc"), "old").unwrap();
        fs::write(temp.path().join(".vimrc.bak"), "older").unwrap();
        let git = FakeGit::new(URL);
        let scripts = FakeScripts::default();
        let mut confirmation = FakeConfirmation::default();
        let report = apply(&options, &git, &scripts, &mut confirmation).unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(fs::read_to_string(temp.path().join(".vimrc.bak")).unwrap(), "older");
        assert_eq!(fs::read_to_string(temp.path().join(".vimrc.bak.1")).unwrap(), "old");
        assert!(fs::symlink_metadata(temp.path().join(".vimrc"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn git_commands_keep_host_key_verification_and_avoid_shells() {
        let command = git_command(&[OsString::from("clone"), OsString::from("--") ]);
        assert_eq!(command.get_program(), OsStr::new("git"));
        assert_eq!(command.get_envs().count(), 0);
        assert!(!command
            .get_args()
            .any(|argument| argument.to_string_lossy().contains("StrictHostKeyChecking")));
        assert!(validate_repository_url("https://example.invalid/repo.git;touch").is_err());
        assert!(validate_repository_url("https://example.invalid/repo.git$(id)").is_err());
        assert!(resolve_script_path(Path::new("/repo"), "../../install.sh").is_err());
        assert!(resolve_script_path(Path::new("/repo"), "/tmp/install.sh").is_err());
        assert!(validate_branch("-upload-pack=bad").is_err());
    }

    #[test]
    fn dotfiles_cli_accepts_positional_environment_and_status_forms() {
        for argv in [
            vec!["libredev", "dotfiles", URL],
            vec!["libredev", "dotfiles"],
            vec![
                "libredev",
                "dotfiles",
                "--repo-dir",
                ".dotfiles",
                "--symlink-dir",
                "/home/coder",
                "--home",
                "/home/coder",
                "--branch",
                "main",
                "--yes",
                "--json",
            ],
            vec!["libredev", "dotfiles", "--status", "--output", "json"],
        ] {
            let cli = Cli::try_parse_from(argv).expect("dotfiles arguments parse");
            assert!(matches!(cli.command, CliCommand::Dotfiles(_)));
        }
    }

    #[test]
    fn lifecycle_state_records_success_and_failure_without_erasing_history() {
        let temp = tempfile::tempdir().unwrap();
        let options = options(temp.path(), URL);
        let report = DotfilesReport {
            repository: URL.to_owned(),
            branch: None,
            repo_dir: options.repo_dir.clone(),
            symlink_dir: options.symlink_dir.clone(),
            action: "cloned".to_owned(),
            backup: None,
            install_script: None,
            conflicts: Vec::new(),
            instructions: vec!["installed".to_owned()],
        };
        write_success_state(temp.path(), &options, &report).unwrap();
        let success = read_state(temp.path()).unwrap().unwrap();
        assert_eq!(success.status, DotfilesStatus::Success);
        assert!(success.last_success_at.is_some());

        write_failure_state(temp.path(), &options, &anyhow!("network down")).unwrap();
        let failure = read_state(temp.path()).unwrap().unwrap();
        assert_eq!(failure.status, DotfilesStatus::Failure);
        assert!(failure.last_success_at.is_some());
        assert!(failure.last_failure_at.is_some());
        assert!(failure.last_error.unwrap().contains("network down"));
    }
}
