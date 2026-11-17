# The containers: the same images as docker-compose, on ECS Fargate.
#
#   gateway, member-app  reachable through API Gateway only
#   hapi                 private; found by the gateway as hapi.<project>.internal
#   loader               one-off task that loads the Synthea data (manage.py load-data)

locals {
  public_url = aws_apigatewayv2_api.main.api_endpoint
  repo       = { for k, r in aws_ecr_repository.app : k => r.repository_url }
  hapi_url   = "http://hapi.${aws_service_discovery_private_dns_namespace.main.name}:8080/fhir"

  # Backend clients (Phase 2-4) are registered with their PUBLIC keys, read from the
  # JWKS files the demo clients write locally with "keygen". A client whose file
  # doesn't exist yet is simply not registered.
  npi = "http://hl7.org/fhir/sid/us-npi"
  backend_client_files = {
    "provider-demo" = "${path.module}/../../data/provider/provider-demo.jwks.json"
    "payer-demo"    = "${path.module}/../../data/payer/payer-demo.jwks.json"
  }
  backend_client_defs = {
    "provider-demo" = {
      name         = "Demo provider group practice"
      role         = "provider"
      scopes       = ["system/*.read", "system/Claim.c"]
      groups       = ["attributed-provider-demo"]
      organization = { system = local.npi, value = "1777777776" }
    }
    "payer-demo" = {
      name         = "Demo new health plan"
      role         = "payer"
      scopes       = ["system/*.read"]
      groups       = []
      organization = { system = local.npi, value = "1999999984" }
    }
  }
  backend_clients = {
    for id, def in local.backend_client_defs :
    id => merge(def, { jwks = jsondecode(file(local.backend_client_files[id])) })
    if fileexists(local.backend_client_files[id])
  }

  log_options = {
    "awslogs-group"         = aws_cloudwatch_log_group.main.name
    "awslogs-region"        = var.region
    "awslogs-stream-prefix" = "ecs"
  }
}

resource "aws_ecs_cluster" "main" {
  name = var.project
}

resource "aws_cloudwatch_log_group" "main" {
  name              = "/ecs/${var.project}"
  retention_in_days = 7
}

# ---------------------------------------------------------------- permissions
# The execution role is what ECS itself uses to start a task: pull the image,
# write logs, and read exactly these four secrets. The containers get no AWS
# permissions at all.

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.project}-ecs-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "read_secrets" {
  name = "read-secrets"
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["ssm:GetParameters"]
      Resource = [
        aws_ssm_parameter.db_password.arn, aws_ssm_parameter.admin_key.arn,
        aws_ssm_parameter.signing_key.arn, aws_ssm_parameter.cognito_client_secret.arn,
      ]
    }]
  })
}

# ---------------------------------------------------------------- private DNS

resource "aws_service_discovery_private_dns_namespace" "main" {
  name = "${var.project}.internal"
  vpc  = aws_vpc.main.id
}

# HAPI: an A record, so the gateway and loader can call http://hapi.<namespace>:8080.
resource "aws_service_discovery_service" "hapi" {
  name          = "hapi"
  force_destroy = true
  dns_config {
    namespace_id   = aws_service_discovery_private_dns_namespace.main.id
    routing_policy = "MULTIVALUE"
    dns_records {
      ttl  = 10
      type = "A"
    }
  }
  health_check_custom_config {
    failure_threshold = 1
  }
}

# Gateway and member app: SRV records (address AND port), which is what
# API Gateway's private integration needs to find them.
resource "aws_service_discovery_service" "web" {
  for_each      = toset(["gateway", "member-app"])
  name          = each.key
  force_destroy = true
  dns_config {
    namespace_id   = aws_service_discovery_private_dns_namespace.main.id
    routing_policy = "MULTIVALUE"
    dns_records {
      ttl  = 10
      type = "SRV"
    }
  }
  health_check_custom_config {
    failure_threshold = 1
  }
}

# ---------------------------------------------------------------- task definitions

resource "aws_ecs_task_definition" "hapi" {
  family                   = "${var.project}-hapi"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.execution.arn
  container_definitions = jsonencode([{
    name         = "hapi"
    image        = "${local.repo["hapi"]}:${var.image_tag}"
    essential    = true
    portMappings = [{ containerPort = 8080, protocol = "tcp" }]
    # The same settings as docker-compose.yml, pointed at RDS.
    environment = [
      { name = "spring.datasource.url", value = "jdbc:postgresql://${aws_db_instance.hapi.address}:5432/hapi" },
      { name = "spring.datasource.username", value = "hapi" },
      { name = "spring.datasource.driverClassName", value = "org.postgresql.Driver" },
      { name = "spring.jpa.properties.hibernate.dialect", value = "ca.uhn.fhir.jpa.model.dialect.HapiFhirPostgresDialect" },
      { name = "hapi.fhir.fhir_version", value = "R4" },
      { name = "hapi.fhir.bulk_export_enabled", value = "true" },
      # Let the JVM use most of the 2 GB (its default is a quarter).
      { name = "JAVA_TOOL_OPTIONS", value = "-XX:MaxRAMPercentage=75" },
    ]
    secrets          = [{ name = "spring.datasource.password", valueFrom = aws_ssm_parameter.db_password.arn }]
    logConfiguration = { logDriver = "awslogs", options = local.log_options }
  }])
}

resource "aws_ecs_task_definition" "gateway" {
  family                   = "${var.project}-gateway"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  container_definitions = jsonencode([{
    name         = "gateway"
    image        = "${local.repo["gateway"]}:${var.image_tag}"
    essential    = true
    portMappings = [{ containerPort = 8000, protocol = "tcp" }]
    environment = [
      { name = "PUBLIC_BASE_URL", value = local.public_url },
      { name = "HAPI_BASE_URL", value = local.hapi_url },
      # Ephemeral: the audit log also goes to CloudWatch Logs (stdout), which is the copy that lasts.
      { name = "AUDIT_LOG_PATH", value = "/tmp/audit.jsonl" },
      { name = "SIGNING_KEY_PATH", value = "/tmp/unused.pem" },
      # Real sign-in: the demo password is switched off.
      { name = "LOGIN_MODE", value = "cognito" },
      { name = "COGNITO_DOMAIN", value = "https://${aws_cognito_user_pool_domain.main.domain}.auth.${var.region}.amazoncognito.com" },
      { name = "COGNITO_ISSUER", value = "https://cognito-idp.${var.region}.amazonaws.com/${aws_cognito_user_pool.members.id}" },
      { name = "COGNITO_CLIENT_ID", value = aws_cognito_user_pool_client.gateway.id },
      { name = "SMART_CLIENTS", value = jsonencode({
        "member-app" = { name = "Demo member app", redirect_uris = ["${local.public_url}/callback"] }
      }) },
      { name = "BACKEND_CLIENTS", value = jsonencode(local.backend_clients) },
    ]
    secrets = [
      { name = "ADMIN_KEY", valueFrom = aws_ssm_parameter.admin_key.arn },
      { name = "SIGNING_KEY_PEM", valueFrom = aws_ssm_parameter.signing_key.arn },
      { name = "COGNITO_CLIENT_SECRET", valueFrom = aws_ssm_parameter.cognito_client_secret.arn },
    ]
    logConfiguration = { logDriver = "awslogs", options = local.log_options }
  }])
}

resource "aws_ecs_task_definition" "member_app" {
  family                   = "${var.project}-member-app"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  container_definitions = jsonencode([{
    name         = "member-app"
    image        = "${local.repo["member-app"]}:${var.image_tag}"
    essential    = true
    portMappings = [{ containerPort = 8501, protocol = "tcp" }]
    # In AWS the app calls the gateway at its public HTTPS address, like any third-party app.
    environment = [
      { name = "FHIR_BASE_PUBLIC", value = "${local.public_url}/fhir" },
      { name = "FHIR_BASE_INTERNAL", value = "${local.public_url}/fhir" },
      { name = "CLIENT_ID", value = "member-app" },
      { name = "REDIRECT_URI", value = "${local.public_url}/callback" },
    ]
    logConfiguration = { logDriver = "awslogs", options = local.log_options }
  }])
}

resource "aws_ecs_task_definition" "loader" {
  family                   = "${var.project}-loader"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  container_definitions = jsonencode([{
    name             = "loader"
    image            = "${local.repo["loader"]}:${var.image_tag}"
    essential        = true
    environment      = [{ name = "HAPI_BASE_URL", value = local.hapi_url }]
    logConfiguration = { logDriver = "awslogs", options = local.log_options }
  }])
}

# ---------------------------------------------------------------- services
# desired_count is changed by "manage.py start/stop", so Terraform ignores it after creation.

resource "aws_ecs_service" "hapi" {
  name            = "hapi"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.hapi.arn
  desired_count   = 1
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.hapi.id]
    assign_public_ip = true
  }
  service_registries {
    registry_arn = aws_service_discovery_service.hapi.arn
  }
  lifecycle {
    ignore_changes = [desired_count]
  }
  depends_on = [aws_db_instance.hapi]
}

resource "aws_ecs_service" "gateway" {
  name            = "gateway"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.gateway.arn
  desired_count   = 1
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.web.id]
    assign_public_ip = true
  }
  service_registries {
    registry_arn   = aws_service_discovery_service.web["gateway"].arn
    container_name = "gateway"
    container_port = 8000
  }
  lifecycle {
    ignore_changes = [desired_count]
  }
}

resource "aws_ecs_service" "member_app" {
  name            = "member-app"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.member_app.arn
  desired_count   = 1
  launch_type     = "FARGATE"
  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.web.id]
    assign_public_ip = true
  }
  service_registries {
    registry_arn   = aws_service_discovery_service.web["member-app"].arn
    container_name = "member-app"
    container_port = 8501
  }
  lifecycle {
    ignore_changes = [desired_count]
  }
}
