variable "image" {
  type        = string
  description = "Container image to run."
  default     = "ubuntu:24.04"
}

variable "cpus" {
  type        = number
  description = "CPU limit."
  default     = 1
}

variable "regions" {
  type    = list(string)
  default = ["eu-west-1"]
}

variable "ssh_key" {
  type      = string
  sensitive = true
}
