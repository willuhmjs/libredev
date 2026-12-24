// Template builder module: git-config
// Seeds Git author and committer identity into the workspace environment.
data "libredev_parameter" "git_user_name" {
  name         = "git_user_name"
  display_name = "Git user name"
  description  = "Name Git records as the author and committer of changes."
  type         = "string"
  default      = ""
  mutable      = true
}

data "libredev_parameter" "git_user_email" {
  name         = "git_user_email"
  display_name = "Git user email"
  description  = "Email Git records as the author and committer of changes."
  type         = "string"
  default      = ""
  mutable      = true
}

locals {
  module_git_config_mounts = []
  module_git_config_env = [
    "GIT_AUTHOR_NAME=${data.libredev_parameter.git_user_name.value}",
    "GIT_AUTHOR_EMAIL=${data.libredev_parameter.git_user_email.value}",
    "GIT_COMMITTER_NAME=${data.libredev_parameter.git_user_name.value}",
    "GIT_COMMITTER_EMAIL=${data.libredev_parameter.git_user_email.value}",
  ]
  module_git_config_setup = []
}
