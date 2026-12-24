// Template builder module: dotfiles
// Clone or fast-forward a repository into the persistent home on every
// container start. Values travel in the container environment, not in a shell
// command string; the CLI treats them as untrusted argv/environment data.
data "libredev_parameter" "dotfiles_repo" {
  name         = "dotfiles_repo"
  display_name = "Dotfiles repository"
  description  = "Git repository URL cloned or fast-forwarded into `<home>/.dotfiles` on start."
  type         = "string"
  mutable      = true

  validation {
    regex = "^[^\\s]+$"
    error = "Enter a git repository URL without spaces."
  }
}

data "libredev_parameter" "dotfiles_branch" {
  name         = "dotfiles_branch"
  display_name = "Dotfiles branch (optional)"
  description  = "Branch to clone or fast-forward. Leave empty to use the repository's current/default branch."
  type         = "string"
  default      = ""
  mutable      = true

  validation {
    regex = "^$|^[^\\s]+$"
    error = "Enter a branch name without spaces, or leave it empty."
  }
}

data "libredev_parameter" "dotfiles_confirm_install" {
  name         = "dotfiles_confirm_install"
  display_name = "Confirm dotfiles install scripts"
  description  = "Allow recognized install scripts to run without an interactive prompt. Conflicts are still preserved as .bak files."
  type         = "bool"
  default      = false
  mutable      = true
}

locals {
  module_dotfiles_mounts = []
  module_dotfiles_env = [
    "LIBREDEV_DOTFILES_REPO=${data.libredev_parameter.dotfiles_repo.value}",
    "LIBREDEV_DOTFILES_HOME=${data.libredev_parameter.home_mount_path.value}",
    "LIBREDEV_DOTFILES_BRANCH=${data.libredev_parameter.dotfiles_branch.value}",
  ]
  # The base entrypoint does not use `set -e`; exit explicitly so a failed
  # clone, pull, confirmation, or install is not hidden by a later command.
  module_dotfiles_setup = data.libredev_parameter.dotfiles_confirm_install.value ? [
    "libredev dotfiles --yes || exit $?",
  ] : [
    "libredev dotfiles || exit $?",
  ]
}
