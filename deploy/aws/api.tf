# The front door: an API Gateway HTTP API with a free HTTPS address
# (https://<id>.execute-api.<region>.amazonaws.com). It reaches the private
# containers through a VPC link. Cost: about $1 per million requests, no hourly charge.
#
# Limits to know: requests time out after 30 seconds, and a response can be at most
# 10 MB, so very large bulk export files would need S3 links instead.

resource "aws_apigatewayv2_api" "main" {
  name          = var.project
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_vpc_link" "main" {
  name               = var.project
  subnet_ids         = aws_subnet.public[*].id
  security_group_ids = [aws_security_group.vpc_link.id]
}

resource "aws_apigatewayv2_integration" "web" {
  for_each               = aws_service_discovery_service.web
  api_id                 = aws_apigatewayv2_api.main.id
  integration_type       = "HTTP_PROXY"
  integration_method     = "ANY"
  connection_type        = "VPC_LINK"
  connection_id          = aws_apigatewayv2_vpc_link.main.id
  integration_uri        = each.value.arn
  payload_format_version = "1.0"
  timeout_milliseconds   = 29000
}

# The gateway's paths go to the gateway; everything else is the member app.
resource "aws_apigatewayv2_route" "gateway" {
  for_each = toset([
    "ANY /auth/{proxy+}", "ANY /fhir", "ANY /fhir/{proxy+}",
    "ANY /cds-services", "ANY /cds-services/{proxy+}", "ANY /admin/{proxy+}",
  ])
  api_id    = aws_apigatewayv2_api.main.id
  route_key = each.value
  target    = "integrations/${aws_apigatewayv2_integration.web["gateway"].id}"
}

resource "aws_apigatewayv2_route" "member_app" {
  api_id    = aws_apigatewayv2_api.main.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.web["member-app"].id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.main.id
  name        = "$default"
  auto_deploy = true
  # Throttling protects the budget if the URL is found and hammered.
  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 20
  }
}
