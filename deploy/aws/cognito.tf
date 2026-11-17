# The member identity provider. The gateway sends members here to sign in
# (gateway/app/idp.py) instead of the local "pick a member + demo password".

resource "random_string" "domain" {
  length  = 8
  upper   = false
  special = false
}

resource "aws_cognito_user_pool" "members" {
  name                = "${var.project}-members"
  deletion_protection = "INACTIVE"

  # No self sign-up: an administrator creates each member account (manage.py add-member).
  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = false
    temporary_password_validity_days = 3
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "admin_only"
      priority = 1
    }
  }

  # Which FHIR Patient this account belongs to. Set by the administrator only:
  # the app client below can read it but not write it.
  schema {
    name                     = "fhir_patient"
    attribute_data_type      = "String"
    mutable                  = true
    developer_only_attribute = false
    string_attribute_constraints {
      min_length = 1
      max_length = 64
    }
  }
}

resource "aws_cognito_user_pool_domain" "main" {
  domain       = "${var.project}-${random_string.domain.result}"
  user_pool_id = aws_cognito_user_pool.members.id
}

# The gateway is a confidential OpenID Connect client of Cognito.
resource "aws_cognito_user_pool_client" "gateway" {
  name                                 = "smart-gateway"
  user_pool_id                         = aws_cognito_user_pool.members.id
  generate_secret                      = true
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  # Only "openid": the access token can't call Cognito's user APIs, so a member
  # can't change their own attributes with it.
  allowed_oauth_scopes         = ["openid"]
  supported_identity_providers = ["COGNITO"]
  callback_urls                = ["${aws_apigatewayv2_api.main.api_endpoint}/auth/cognito/callback"]
  explicit_auth_flows          = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]

  read_attributes  = ["email", "custom:fhir_patient"]
  write_attributes = ["email"]

  prevent_user_existence_errors = "ENABLED"
  id_token_validity             = 5
  access_token_validity         = 5
  refresh_token_validity        = 1
  token_validity_units {
    id_token      = "minutes"
    access_token  = "minutes"
    refresh_token = "days"
  }
}
