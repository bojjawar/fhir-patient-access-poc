variable "region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Name prefix for every resource."
  type        = string
  default     = "fhir-poc"
}

variable "image_tag" {
  description = "Tag of the images pushed to ECR by manage.py."
  type        = string
  default     = "latest"
}
