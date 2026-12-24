// Template builder module: persistent-home-volume
// Mounts a durable Docker volume over the workspace home directory so files
// under it survive container replacement.
data "libredev_parameter" "home_mount_path" {
  name         = "home_mount_path"
  display_name = "Home mount path"
  description  = "Container path backed by a persistent Docker volume."
  type         = "string"
  default      = "/home/coder"
  mutable      = false

  validation {
    regex = "^/[^\\s]+$"
    error = "The home mount path must be an absolute path without spaces."
  }
}

resource "docker_volume" "builder_home" {
  count = data.libredev_workspace.me.start_count
  name  = "libredev-${lower(data.libredev_workspace.me.id)}-home"
}

locals {
  module_persistent_home_volume_mounts = [
    {
      volume_name    = docker_volume.builder_home[0].name
      container_path = data.libredev_parameter.home_mount_path.value
    },
  ]
  module_persistent_home_volume_env = []
  module_persistent_home_volume_setup = []
}
