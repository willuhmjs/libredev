//! `libredev_agent` binary entry point (spec 07 "Crate layout").
//!
//! Exit codes: 0 clean stop, 1 internal error, 2 fatal configuration error
//! (LDC10/LDC11/LDC12 bootstrap configuration rejections, and LDC13 when the
//! bootstrap credential was consumed or expired, spec 38 section 16),
//! 3 terminal startup failure when `LIBREDEV_AGENT_EXIT_ON_START_ERROR=1`.

use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};

use libredev_agent::devcontainer::bootstrap::BootstrapOverrides;
use libredev_agent::ptyhost::{SETUID_EXEC_FLAG, parse_setuid_exec_args};
use libredev_agent::{AgentConfig, run};

#[tokio::main(worker_threads = 4)]
async fn main() -> ExitCode {
    // The dependency graph carries both Rustls providers. Select the same
    // provider used by the mesh WebSocket code before any TLS configuration.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args
        .first()
        .is_some_and(|arg| arg.as_str() == SETUID_EXEC_FLAG)
    {
        return setuid_exec_main(&raw_args);
    }
    let overrides = match BootstrapOverrides::from_args(&raw_args) {
        Ok(overrides) => overrides,
        Err(e) => {
            eprintln!("libredev_agent: configuration error: {e} (exit code LDC12)");
            return ExitCode::from(2);
        }
    };
    let bootstrap_in_use = overrides.bootstrap_in_use();
    let cfg = match AgentConfig::from_env_with_overrides(overrides) {
        Ok(cfg) => cfg,
        Err(e) => {
            match e.code() {
                Some(code) => {
                    eprintln!("libredev_agent: configuration error: {e} (exit code {code})");
                }
                None => {
                    eprintln!("libredev_agent: configuration error: {e}");
                }
            }
            return ExitCode::from(2);
        }
    };
    init_tracing();
    tracing::info!(
        url = %cfg.url,
        state_dir = %cfg.state_dir.display(),
        bootstrap = bootstrap_in_use,
        "libredev agent starting"
    );
    match run(cfg, bootstrap_in_use).await {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            tracing::error!(error = %e, "agent terminated with an internal error");
            ExitCode::FAILURE
        }
    }
}

/// The hidden `__setuid-exec` mode (spec 38 section 10): drop privileges via
/// the `setgroups`/`setgid`/`setuid` sequence in a `pre_exec` hook and exec
/// the requested program, replacing this process. The parent PTY host has
/// already resolved the named user to a numeric identity while it still had
/// its own credentials; this mode only applies them.
#[allow(
    unsafe_code,
    reason = "pre_exec runs async-signal-safe setgroups/setgid/setuid between fork and exec"
)]
fn setuid_exec_main(args: &[String]) -> ExitCode {
    let request = match parse_setuid_exec_args(args.iter().cloned()) {
        Ok(request) => request,
        Err(e) => {
            eprintln!("libredev_agent: {e}");
            return ExitCode::from(2);
        }
    };
    let mut command = Command::new(&request.program);
    command.args(&request.args);
    command.stdin(Stdio::inherit());
    command.stdout(Stdio::inherit());
    command.stderr(Stdio::inherit());
    command.current_dir(&request.home);
    command.env("USER", &request.user);
    command.env("LOGNAME", &request.user);
    command.env("HOME", &request.home);
    let uid = request.uid;
    let gid = request.gid;
    // SAFETY: between fork and exec only async-signal-safe libc calls run:
    // getpwnam_r was done by the PTY host before re-execing, so this hook
    // needs nothing but the setgroups/setgid/setuid sequence (setgroups is
    // best-effort: it requires privilege and is absent in some container
    // configurations).
    unsafe {
        command.pre_exec(move || {
            let _ = libc::setgroups(0, std::ptr::null());
            if libc::setgid(gid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::seteuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let error = command.exec();
    tracing::error!(
        error = %error,
        program = %request.program,
        "failed to exec terminal program after privilege drop"
    );
    ExitCode::FAILURE
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if std::env::var_os("LIBREDEV_AGENT_LOG_JSON").is_some() {
        builder.json().init();
    } else {
        builder.init();
    }
}
