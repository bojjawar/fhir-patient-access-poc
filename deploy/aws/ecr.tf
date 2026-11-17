# Private image repositories. manage.py builds and pushes the images.
# HAPI is pushed too (the exact image that works locally), so the cloud never
# depends on Docker Hub rate limits or a moving "latest" tag.

locals {
  images = toset(["gateway", "member-app", "hapi", "loader"])
}

resource "aws_ecr_repository" "app" {
  for_each             = local.images
  name                 = "${var.project}/${each.key}"
  image_tag_mutability = "MUTABLE"
  force_delete         = true
}

# Keep only the last 3 images of each, so storage costs stay at cents.
resource "aws_ecr_lifecycle_policy" "app" {
  for_each   = aws_ecr_repository.app
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the last 3 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 3 }
      action       = { type = "expire" }
    }]
  })
}
