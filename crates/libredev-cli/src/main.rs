//! Entry point for the `libredev` binary. All logic lives in the library so
//! integration tests can drive the full command tree without spawning
//! processes.

use std::process::ExitCode;

fn main() -> ExitCode {
    // Both Rustls providers are present in the dependency graph. Select the
    // same provider as the agent and mesh before constructing any TLS client.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    libredev_cli::main()
}
