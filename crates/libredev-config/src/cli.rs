//! clap surface for `libredev-cli`, gated behind feature `cli`.
//!
//! The config engine itself is clap-free: flag values reach it through
//! [`crate::ConfigLoader::flags`] as plain `(long-name, value)` pairs. This
//! module only carries the shared `--config` argument so every subcommand
//! resolves the config file the same way.

use std::path::PathBuf;

use clap::Args;

use crate::ConfigLoader;

/// Shared configuration arguments for the `libredev` binary tree. Embed with
/// `#[command(flatten)]` on the top-level CLI struct.
#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Path to the TOML config file (precedence: flag > env > file > default).
    #[arg(long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
}

impl ConfigArgs {
    /// A loader seeded with the process environment and, when given, the
    /// `--config` file. Apply parsed flags on the result before `load`.
    #[must_use]
    pub fn loader(&self) -> ConfigLoader {
        let mut loader = ConfigLoader::from_process_env();
        if let Some(path) = &self.config {
            loader = loader.config_path(path.clone());
        }
        loader
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        config: ConfigArgs,
    }

    #[test]
    fn parses_config_flag() {
        let cli = TestCli::try_parse_from(["libredev", "--config", "/etc/libredev.toml"]).unwrap();
        assert_eq!(
            cli.config.config.as_deref(),
            Some(std::path::Path::new("/etc/libredev.toml"))
        );
        // The loader must exist without touching the (missing) file.
        let _ = cli.config.loader();
    }
}
