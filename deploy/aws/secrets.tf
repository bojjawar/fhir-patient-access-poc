# Secrets are generated here and stored in SSM Parameter Store (SecureString,
# free). ECS injects them into containers at start; they never appear in task
# definitions or images.

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "admin_key" {
  length  = 40
  special = false
}

# The gateway's token-signing key. Generated once, so every container and
# every restart signs with the same key and tokens survive a restart.
resource "tls_private_key" "signing" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "aws_ssm_parameter" "db_password" {
  name  = "/${var.project}/db-password"
  type  = "SecureString"
  value = random_password.db.result
}

resource "aws_ssm_parameter" "admin_key" {
  name  = "/${var.project}/admin-key"
  type  = "SecureString"
  value = random_password.admin_key.result
}

resource "aws_ssm_parameter" "signing_key" {
  name  = "/${var.project}/signing-key"
  type  = "SecureString"
  value = tls_private_key.signing.private_key_pem
}

resource "aws_ssm_parameter" "cognito_client_secret" {
  name  = "/${var.project}/cognito-client-secret"
  type  = "SecureString"
  value = aws_cognito_user_pool_client.gateway.client_secret
}
