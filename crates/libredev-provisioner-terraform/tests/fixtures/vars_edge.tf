variable "dynamic_default" {
  type    = string
  default = "${var.image}-edge"
}

variable "computed_default" {
  type    = number
  default = 1 + 1
}
