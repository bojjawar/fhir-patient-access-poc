# Phase 5: the whole POC on AWS. See ../../README.md "Deploy to AWS" and manage.py.
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.80" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
    tls    = { source = "hashicorp/tls", version = "~> 4.0" }
  }
  # State is kept in this folder (terraform.tfstate). It contains secrets
  # (database password, signing key), so it is git-ignored. A team would use
  # an encrypted S3 backend instead.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = var.project, ManagedBy = "terraform" }
  }
}
