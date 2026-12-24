// Template builder module: workspace-tag
// Tags workspaces with an environment label for cost and fleet filtering.
data "libredev_parameter" "environment_tag" {
  name         = "environment_tag"
  display_name = "Environment tag"
  description  = "Workspace tag `environment` used to group workspaces by purpose."
  type         = "string"
  default      = "dev"
  mutable      = true

  option {
    name  = "Development"
    value = "dev"
  }

  option {
    name  = "Staging"
    value = "staging"
  }

  option {
    name  = "Production"
    value = "prod"
  }
}

data "libredev_workspace_tags" "builder" {
  tags = {
    environment = data.libredev_parameter.environment_tag.value
  }
}

locals {
  module_workspace_tag_mounts = []
  module_workspace_tag_env = []
  module_workspace_tag_setup = []
}
