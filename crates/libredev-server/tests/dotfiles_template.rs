//! Source contracts for the dotfiles builder module. These tests intentionally
//! inspect the shipped HCL rather than executing a provisioner.

const MODULE: &str = include_str!("../src/templates/builder/assets/modules/dotfiles.tf");
const CATALOG: &str = include_str!("../src/templates/builder.rs");

#[test]
fn dotfiles_module_uses_the_cli_lifecycle_without_shell_interpolation() {
    assert!(MODULE.contains("libredev dotfiles"));
    assert!(MODULE.contains("LIBREDEV_DOTFILES_REPO="));
    assert!(MODULE.contains("LIBREDEV_DOTFILES_HOME="));
    assert!(MODULE.contains("LIBREDEV_DOTFILES_BRANCH="));
    assert!(!MODULE.contains("git clone"));
    assert!(!MODULE.contains("|| true"));
    // Repository and home values are environment entries, not setup-command
    // interpolation. The only setup command is the fixed CLI invocation.
    let setup = MODULE
        .split("module_dotfiles_setup")
        .nth(1)
        .expect("setup local");
    assert!(!setup.contains("${data.libredev_parameter.dotfiles_repo.value}"));
    assert!(!setup.contains("${data.libredev_parameter.home_mount_path.value}"));
    assert!(setup.contains("|| exit $?"));
}

#[test]
fn dotfiles_catalog_describes_updates_backups_and_confirmation() {
    assert!(CATALOG.contains("Clones or fast-forwards dotfiles"));
    assert!(CATALOG.contains(".bak backups"));
    assert!(CATALOG.contains("explicitly confirmed install scripts"));
}
