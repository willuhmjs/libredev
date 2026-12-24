// Template builder module: code-server
// Adds the code-server browser IDE app for bases that do not ship it. The
// docker-local base already includes code-server, so the builder hides this
// module for that base (see the base catalog's included_modules).
data "libredev_parameter" "code_server_folder" {
  name         = "code_server_folder"
  display_name = "Workspace folder"
  description  = "Folder code-server opens when the app starts."
  type         = "string"
  default      = "/tmp/workspace"
  mutable      = false

  validation {
    regex = "^/[^\\s]+$"
    error = "The workspace folder must be an absolute path without spaces."
  }
}

resource "libredev_app" "builder_code_server" {
  count        = data.libredev_workspace.me.start_count
  agent_id     = libredev_agent.main[0].id
  display_name = "code-server"
  slug         = "code-server"
  icon         = "/icon/code.svg"
  url          = "http://localhost:8080/?folder=${data.libredev_parameter.code_server_folder.value}"
  share        = "owner"
  subdomain    = false
  external     = false
}

locals {
  module_code_server_mounts = []
  module_code_server_env = []
  module_code_server_setup = [
    "code-server --bind-addr 127.0.0.1:8080 --auth none ${data.libredev_parameter.code_server_folder.value} >/tmp/code-server.log 2>&1 &",
  ]
}
