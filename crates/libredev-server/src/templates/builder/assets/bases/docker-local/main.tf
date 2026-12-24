# Composed by the template builder from the docker-local starter base.
# The generated modules.tf defines the builder extension points
# (builder_mounts, builder_env, builder_setup_commands) that this file
# references; publishing a composed archive always ships both files together.
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    libredev = {
      source = "libredev/libredev"
    }
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}

provider "docker" {}

data "libredev_workspace" "me" {}
data "libredev_workspace_owner" "me" {}
data "libredev_provisioner" "me" {}

data "libredev_parameter" "image" {
  name         = "image"
  display_name = "Container image"
  description  = "Image used for the workspace container. It must include code-server and the libredev agent binaries (the shipped workspace image does)."
  type         = "string"
  default      = "libredev/workspace:latest"
  mutable      = true

  validation {
    regex = "^.+$"
    error = "Choose a container image."
  }
}

data "libredev_parameter" "cpus" {
  name         = "cpus"
  display_name = "CPU count"
  description  = "Number of CPUs available to the container."
  type         = "number"
  default      = 2
  mutable      = true

  validation {
    min = 1
    max = 8
  }
}

data "libredev_parameter" "memory" {
  name         = "memory"
  display_name = "Memory (MiB)"
  description  = "Memory available to the container in MiB."
  type         = "number"
  default      = 2048
  mutable      = true

  validation {
    min = 512
    max = 16384
  }
}

locals {
  # Workspace IDs are UUIDs, so this container name is stable across renames
  # and prebuild claims and remains DNS-safe (45 characters including prefix).
  name = "libredev-${lower(data.libredev_workspace.me.id)}"
}

resource "docker_image" "workspace" {
  count = data.libredev_workspace.me.start_count
  name  = data.libredev_parameter.image.value
  # The workspace base image is deployment infrastructure (built/pulled by
  # the host), not a build artifact: a stop must not rmi it, or the next
  # start can only fail (locally built tags have no registry to pull from).
  keep_locally = true
}

resource "libredev_agent" "main" {
  count = data.libredev_workspace.me.start_count
  os    = "linux"
  arch  = data.libredev_provisioner.me.arch

  env = {
    WORKSPACE_OWNER = data.libredev_workspace_owner.me.name
  }

  metadata {
    display_name = "CPU Usage"
    key          = "0_cpu_usage"
    script       = "libredev stat cpu"
    interval     = 10
    timeout      = 1
  }

  metadata {
    display_name = "RAM Usage"
    key          = "1_ram_usage"
    script       = "libredev stat mem"
    interval     = 10
    timeout      = 1
  }

  metadata {
    display_name = "Workspace Disk"
    key          = "2_workspace_disk"
    script       = "libredev stat disk --path /tmp/workspace"
    interval     = 60
    timeout      = 1
  }
}

resource "docker_container" "workspace" {
  count  = data.libredev_workspace.me.start_count
  name   = local.name
  image  = docker_image.workspace[0].image_id
  cpus   = data.libredev_parameter.cpus.value
  memory = data.libredev_parameter.memory.value
  entrypoint = [
    "sh",
    "-c",
    "mkdir -p /tmp/workspace\n${local.builder_setup}\ncode-server --bind-addr 127.0.0.1:8080 --auth none /tmp/workspace >/tmp/code-server.log 2>&1 &\nexec sh -c \"$1\"",
    "sh",
    replace(libredev_agent.main[0].init_script, "/localhost|127\\.0\\.0\\.1/", "host.docker.internal"),
  ]
  # The container reaches the control plane with the agent token. The access
  # URL itself is embedded in the agent start script, so loopback URLs are
  # rewritten to the docker host gateway below. Builder modules contribute the
  # remaining entries through the generated modules.tf.
  env = concat(["LIBREDEV_AGENT_TOKEN=${libredev_agent.main[0].token}"], local.builder_env)

  # Terminal dials (spec 37) ride the mesh: the server dials the agent's
  # advertised endpoint back, which requires L2 reachability. The
  # deployment's stable `libredev-workspaces` network (deploy/compose) is
  # shared with the server container for exactly this; without it the
  # agent lives on the default bridge and terminals fail closed with 503.
  networks_advanced {
    name = "libredev-workspaces"
  }

  host {
    host = "host.docker.internal"
    ip   = "host-gateway"
  }

  # Builder modules mount persistent volumes through this extension point.
  dynamic "volumes" {
    for_each = local.builder_mounts
    content {
      volume_name    = volumes.value["volume_name"]
      container_path = volumes.value["container_path"]
    }
  }

  # Docker container labels are ForceNew in the provider. Keep only the
  # immutable ID here; human-readable names live in user-facing metadata.
  labels {
    label = "libredev.workspace_id"
    value = data.libredev_workspace.me.id
  }
}

resource "libredev_agent_instance" "main" {
  count       = data.libredev_workspace.me.start_count
  agent_id    = libredev_agent.main[0].id
  instance_id = docker_container.workspace[0].id
}

resource "libredev_metadata" "compute" {
  count       = data.libredev_workspace.me.start_count
  resource_id = "docker_container.workspace[0]"
  daily_cost  = 0

  item {
    key   = "image"
    value = data.libredev_parameter.image.value
  }
}

resource "libredev_app" "code_server" {
  count        = data.libredev_workspace.me.start_count
  agent_id     = libredev_agent.main[0].id
  display_name = "code-server"
  slug         = "code-server"
  icon         = "/icon/code.svg"
  url          = "http://localhost:8080/?folder=/tmp/workspace"
  share        = "owner"
  subdomain    = false
  external     = false
}
