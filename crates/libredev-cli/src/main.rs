//! Entry point for the `libredev` binary. All logic lives in the library so
//! integration tests can drive the full command tree without spawning
//! processes.

use std::process::ExitCode;

fn main() -> ExitCode {
    libredev_cli::main()
}
