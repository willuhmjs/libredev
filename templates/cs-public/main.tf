terraform {
  required_version = ">= 1.6.0"
  required_providers {
    libredev = {
      source = "libredev/libredev"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.30"
    }
  }
}

# In-cluster provisioning (spec 06, coder-kubernetes shape): the provisioner
# daemon runs as a sidecar of the server pod, so the kubernetes provider
# authenticates with the pod's own service account. The cluster role bound to
# that account (chart `serviceAccount.workspaceNamespaces`) must permit pods,
# PVCs, secrets, services (in the parameter namespace) and deployments.
provider "kubernetes" {}

data "libredev_workspace" "me" {}
data "libredev_workspace_owner" "me" {}
data "libredev_provisioner" "me" {}

data "libredev_parameter" "namespace" {
  name         = "namespace"
  display_name = "Namespace"
  description  = "Namespace the workspace resources are created in. The deployment service account needs workspace permissions there."
  type         = "string"
  default      = "libredev-workspaces"
  mutable      = false

  validation {
    regex = "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
    error = "Not a valid namespace name."
  }
}

data "libredev_parameter" "image" {
  name         = "image"
  display_name = "Container image"
  description  = "Image used for the workspace container. It must include code-server, Node.js, npm, and the libredev agent binaries."
  type         = "string"
  default      = "ghcr.io/willuhmjs/libredev:workspace-sha-55025335e9cd42a88af7e9a640c7536b0f0a4c5d"
  mutable      = true

  validation {
    regex = "^.+$"
    error = "Choose a container image."
  }
}

data "libredev_parameter" "cpus" {
  name         = "cpus"
  display_name = "CPU count"
  description  = "Number of CPUs available to the workspace pod."
  type         = "number"
  default      = 2
  mutable      = true

  validation {
    min = 1
    max = 16
  }
}

data "libredev_parameter" "memory" {
  name         = "memory"
  display_name = "Memory (MiB)"
  description  = "Memory available to the workspace pod in MiB."
  type         = "number"
  default      = 4096
  mutable      = true

  validation {
    min = 1024
    max = 65536
  }
}

data "libredev_parameter" "disk" {
  name         = "disk"
  display_name = "Workspace disk (GiB)"
  description  = "Size of the Longhorn volume backing the workspace home."
  type         = "number"
  default      = 20
  mutable      = false

  validation {
    min = 5
    max = 200
  }
}

locals {
  name = "libredev-${lower(data.libredev_workspace_owner.me.name)}-${lower(data.libredev_workspace.me.name)}"
}

resource "libredev_agent" "main" {
  count        = data.libredev_workspace.me.start_count
  os           = "linux"
  arch         = data.libredev_provisioner.me.arch
  display_apps = ["vscode", "web_terminal"]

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
    script       = "libredev stat disk --path /home/coder/workspace"
    interval     = 60
    timeout      = 1
  }
}

resource "kubernetes_persistent_volume_claim_v1" "workspace" {
  # Deliberately NOT gated on start_count: stopping a workspace tears down
  # the pod/deployment/service, but the home directory survives. This mirrors
  # the coder-kubernetes template contract (the PVC is permanent infra).

  metadata {
    name      = local.name
    namespace = data.libredev_parameter.namespace.value
    labels = {
      "libredev.owner"     = data.libredev_workspace_owner.me.name
      "libredev.workspace" = data.libredev_workspace.me.name
    }
  }

  spec {
    access_modes       = ["ReadWriteOnce"]
    storage_class_name = "longhorn"
    resources {
      requests = {
        storage = "${data.libredev_parameter.disk.value}Gi"
      }
    }
  }

  # Disk size is immutable (parameter declared mutable = false): Longhorn
  # cannot grow an attached RWO volume in place here, so a resize means a
  # fresh workspace rather than a half-applied plan.
}

resource "kubernetes_deployment_v1" "workspace" {
  count = data.libredev_workspace.me.start_count

  metadata {
    name      = local.name
    namespace = data.libredev_parameter.namespace.value
    labels = {
      "app.kubernetes.io/managed-by" = "libredev"
      "libredev.owner"               = data.libredev_workspace_owner.me.name
      "libredev.workspace"           = data.libredev_workspace.me.name
    }
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        "libredev.workspace" = data.libredev_workspace.me.name
        "libredev.owner"     = data.libredev_workspace_owner.me.name
      }
    }

    template {
      metadata {
        labels = {
          "app.kubernetes.io/managed-by" = "libredev"
          "libredev.owner"               = data.libredev_workspace_owner.me.name
          "libredev.workspace"           = data.libredev_workspace.me.name
        }
      }

      spec {
        # Same posture as the control plane (runtime image runs uid 1000;
        # the workspace image is code-server-based, also uid 1000 "coder").
        security_context {
          run_as_non_root = true
          run_as_user     = 1000
          run_as_group    = 1000
          fs_group        = 1000
        }

        # Longhorn RWO: never schedule onto the GPU nodes where longhorn
        # disk/attach is disabled (same gotcha as the control-plane PVC).
        affinity {
          node_affinity {
            required_during_scheduling_ignored_during_execution {
              node_selector_term {
                match_expressions {
                  key      = "gpu"
                  operator = "NotIn"
                  values   = ["on"]
                }
              }
            }
          }
        }

        container {
          name  = "workspace"
          image = data.libredev_parameter.image.value

          # code-server first (detached, as in the docker-local template),
          # then the agent bootstrap the daemon rendered (LIBREDEV_AGENT_SCRIPT_LINUX_<ARCH>
          # passthrough with ${ACCESS_URL} substituted). Carried via env so
          # quoting inside the script cannot corrupt the command string.
          command = ["sh", "-c"]
          args = [
            <<-EOT
            mkdir -p /home/coder/workspace
            libredev-workspace-ssh
            node --version
            npm --version
            code-server --bind-addr 127.0.0.1:8080 --auth none /home/coder/workspace >/tmp/code-server.log 2>&1 &
            exec sh -c "$LIBREDEV_INIT_SCRIPT"
            EOT
          ]

          # Downward API pod IP: the daemon-rendered agent script advertises
          # ${POD_IP}:9090 as its mesh endpoint (no `hostname` binary is
          # guaranteed inside the workspace image).
          env {
            name = "POD_IP"
            value_from {
              field_ref {
                field_path = "status.podIP"
              }
            }
          }

          env {
            name  = "LIBREDEV_AGENT_TOKEN"
            value = libredev_agent.main[0].token
          }

          env {
            name  = "LIBREDEV_INIT_SCRIPT"
            value = libredev_agent.main[0].init_script
          }

          # namespace-enforced Pod Security "restricted" posture.
          security_context {
            run_as_non_root            = true
            run_as_user                = 1000
            run_as_group               = 1000
            allow_privilege_escalation = false
            capabilities {
              drop = ["ALL"]
            }
            seccomp_profile {
              type = "RuntimeDefault"
            }
          }

          port {
            name           = "http"
            container_port = 8080
            protocol       = "TCP"
          }

          resources {
            requests = {
              cpu    = "250m"
              memory = "512Mi"
            }
            limits = {
              cpu    = tostring(data.libredev_parameter.cpus.value)
              memory = "${data.libredev_parameter.memory.value}Mi"
            }
          }

          volume_mount {
            name       = "workspace"
            mount_path = "/home/coder/workspace"
          }
        }

        volume {
          name = "workspace"
          persistent_volume_claim {
            claim_name = kubernetes_persistent_volume_claim_v1.workspace.metadata[0].name
          }
        }
      }
    }
  }
}

resource "kubernetes_service_v1" "workspace" {
  count = data.libredev_workspace.me.start_count

  metadata {
    name      = local.name
    namespace = data.libredev_parameter.namespace.value
    labels = {
      "libredev.owner"     = data.libredev_workspace_owner.me.name
      "libredev.workspace" = data.libredev_workspace.me.name
    }
  }

  spec {
    selector = {
      "libredev.owner"     = data.libredev_workspace_owner.me.name
      "libredev.workspace" = data.libredev_workspace.me.name
    }
    port {
      name        = "http"
      port        = 8080
      target_port = "http"
      protocol    = "TCP"
    }
    type             = "ClusterIP"
    session_affinity = "ClientIP"
  }
}

resource "libredev_agent_instance" "main" {
  count       = data.libredev_workspace.me.start_count
  agent_id    = libredev_agent.main[0].id
  instance_id = kubernetes_deployment_v1.workspace[0].id
}

resource "libredev_app" "code_server" {
  count        = data.libredev_workspace.me.start_count
  agent_id     = libredev_agent.main[0].id
  display_name = "VS Code Web"
  slug         = "code-server"
  icon         = "/icon/code.svg"
  url          = "http://127.0.0.1:8080/?folder=/home/coder/workspace"
  share        = "owner"
  subdomain    = false
  external     = false
}

output "workspace_id" {
  value = data.libredev_workspace.me.id
}
