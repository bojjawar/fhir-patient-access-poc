output "member_app_url" {
  description = "Open this in a browser."
  value       = aws_apigatewayv2_api.main.api_endpoint
}

output "fhir_base_url" {
  value = "${aws_apigatewayv2_api.main.api_endpoint}/fhir"
}

output "region" {
  value = var.region
}

output "cluster" {
  value = aws_ecs_cluster.main.name
}

output "services" {
  value = [aws_ecs_service.hapi.name, aws_ecs_service.gateway.name, aws_ecs_service.member_app.name]
}

output "db_instance" {
  value = aws_db_instance.hapi.identifier
}

output "ecr_repositories" {
  value = { for k, r in aws_ecr_repository.app : k => r.repository_url }
}

output "loader_task_definition" {
  value = aws_ecs_task_definition.loader.arn
}

output "loader_network" {
  value = {
    subnets         = aws_subnet.public[*].id
    security_groups = [aws_security_group.loader.id]
  }
}

output "log_group" {
  value = aws_cloudwatch_log_group.main.name
}

output "user_pool_id" {
  value = aws_cognito_user_pool.members.id
}

output "admin_key_parameter" {
  description = "Read it with: aws ssm get-parameter --with-decryption --name <this>"
  value       = aws_ssm_parameter.admin_key.name
}

output "registered_backend_clients" {
  description = "Backend clients whose public keys were found locally and registered."
  value       = keys(local.backend_clients)
}
