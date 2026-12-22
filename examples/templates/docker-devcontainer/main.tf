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
  display_name = "Parent container image"
  description  = "Image used for the parent workspace container. It must ship the libredev agent binary and a POSIX shell; the bundled workspace image satisfies both. The devcontainer child runs the image from devcontainer.json instead."
  type         = "string"
  default      = "libredev/workspace:latest"
  mutable      = true

  validation {
    regex = "^.+$"
    error = "Choose a container image."
  }
}

data "libredev_parameter" "memory" {
  name         = "memory"
  display_name = "Memory (MiB)"
  description  = "Memory available to the parent container in MiB."
  type         = "number"
  default      = 2048
  mutable      = true

  validation {
    min = 512
    max = 16384
  }
}

resource "docker_image" "workspace" {
  count = data.libredev_workspace.me.start_count
  name  = data.libredev_parameter.image.value
  # The workspace base image is deployment infrastructure (built/pulled by
  # the host), not a build artifact: a stop must not rmi it, or the next
  # start can only fail (locally built tags have no registry to pull from).
  keep_locally = true
}

# Terminal dials (spec 37) ride the mesh: the server dials the child's
# advertised endpoint back, which requires L2 reachability, so parent and
# child live on the deployment's stable `libredev-workspaces` network
# (deploy/compose) exactly like the `docker-local` starter. A per-workspace
# private network would strand the child outside every network the server
# belongs to, and its terminal would fail closed with 503.
data "docker_network" "workspaces" {
  name = "libredev-workspaces"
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
}

resource "docker_container" "workspace" {
  count  = data.libredev_workspace.me.start_count
  name   = "libredev-${data.libredev_workspace_owner.me.name}-${lower(data.libredev_workspace.me.name)}"
  image  = docker_image.workspace[0].image_id
  memory = data.libredev_parameter.memory.value
  entrypoint = [
    "sh",
    "-c",
    "set -e\nmkdir -p /home/coder/app/.devcontainer\nprintf %s \"$LIBREDEV_DEVCONTAINER_JSON_B64\" | base64 -d > /home/coder/app/.devcontainer/devcontainer.json\nexec sh -c \"$1\"",
    "sh",
    replace(libredev_agent.main[0].init_script, "/localhost|127\\.0\\.0\\.1/", "host.docker.internal"),
  ]
  # The devcontainer config source ships with this template. The server reads
  # it from inside the parent container through the Docker archive API, so the
  # file only has to exist at config_path in the parent's filesystem; the
  # parent agent never parses it. It rides in as base64 env rather than a bind
  # mount because the extracted template path exists inside the provisioner
  # daemon's filesystem, which the Docker daemon cannot see.
  env = [
    "LIBREDEV_AGENT_TOKEN=${libredev_agent.main[0].token}",
    "LIBREDEV_DEVCONTAINER_JSON_B64=${filebase64("${path.module}/devcontainer/devcontainer.json")}",
  ]

  host {
    host = "host.docker.internal"
    ip   = "host-gateway"
  }

  # Parent and child share the deployment's workspace network (declared as
  # a data source above); the controller attaches the child to whatever
  # network the parent runs on, so the mesh dial path is uniform.
  network_mode = data.docker_network.workspaces.name

  labels {
    label = "libredev.owner"
    value = data.libredev_workspace_owner.me.name
  }
  labels {
    label = "libredev.workspace_id"
    value = data.libredev_workspace.me.id
  }
  labels {
    label = "libredev.workspace_name"
    value = data.libredev_workspace.me.name
  }
}

# Declares the child. The devcontainer controller then owns the container:
# it reads the config above, pulls the image under registry policy, creates
# and starts the child on the parent's network, injects the agent with a
# one-time bootstrap credential, and supervises it. The resource carries no
# token; child secrets never enter template state.
resource "libredev_devcontainer" "app" {
  count = data.libredev_workspace.me.start_count

  agent_id         = libredev_agent.main[0].id
  name             = "app"
  # The bundled parent image runs as uid 1000 with HOME=/home/coder; the
  # entrypoint writes the config under that home, so the declared paths match
  # what actually exists in the parent (the container user cannot create
  # /home/libredev).
  workspace_folder = "/home/coder/app"
  config_path      = "/home/coder/app/.devcontainer/devcontainer.json"

  cpu_limit_milli = 1000
  memory_limit_mb = 1024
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

# Template-authored apps may target a child through the computed
# subagent_id; the child is an ordinary agent for app purposes, and the URL
# grammar is unchanged with the child name in the agent position.
resource "libredev_app" "app_server" {
  count        = data.libredev_workspace.me.start_count
  agent_id     = libredev_devcontainer.app[0].subagent_id
  display_name = "App server"
  slug         = "app"
  icon         = "/icon/code.svg"
  url          = "http://localhost:3000"
  share        = "owner"
  subdomain    = false
  external     = false
}
