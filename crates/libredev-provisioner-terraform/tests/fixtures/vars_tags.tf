variable "environment" {
  type    = string
  default = "dev"
}

variable "region" {
  type = string
}

data "libredev_parameter" "architecture" {
  name    = "architecture"
  default = "arm64"
}

data "libredev_workspace_tags" "tags" {
  tags = {
    "env"     = var.environment
    "arch"    = data.libredev_parameter.architecture.value
    "cloud"   = "docker"
    "region"  = var.region
    "summary" = "${var.environment}-${data.libredev_parameter.architecture.value}"
  }
}
