# HAPI's database: the smallest RDS Postgres, single AZ, no backups.
# Fine for synthetic data; a real payer would use Multi-AZ, backups and a
# customer-managed KMS key.

resource "aws_db_subnet_group" "main" {
  name       = var.project
  subnet_ids = aws_subnet.public[*].id
}

resource "aws_db_instance" "hapi" {
  identifier             = "${var.project}-hapi"
  engine                 = "postgres"
  engine_version         = "16"
  instance_class         = "db.t4g.micro"
  allocated_storage      = 20
  storage_type           = "gp3"
  storage_encrypted      = true
  db_name                = "hapi"
  username               = "hapi"
  password               = random_password.db.result
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = false

  backup_retention_period = 0
  skip_final_snapshot     = true
  deletion_protection     = false
  apply_immediately       = true
}
