# SpannerCG AWS RDS for PostgreSQL 18 & AWS RDS Proxy Reference Configuration
# (`deploy/aws-rds/rds-reference.tf`)
#
# Reference Terraform configuration provisioning:
#   1. Parameter group (`postgres18`) enforcing TLS (`rds.force_ssl = 1`),
#      SCRAM-SHA-256, and code-graph memory sizing (`work_mem`, `maintenance_work_mem`).
#   2. Encrypted private-VPC RDS for PostgreSQL 18 instance with AWS-managed master
#      secret (`manage_master_user_password = true` — zero plaintext passwords in
#      Terraform state) and IAM DB Authentication (`iam_database_authentication_enabled = true`,
#      which enables AWS's managed `rds.iam_authentication = 1` engine setting).
#   3. Optional AWS RDS Proxy (`enable_rds_proxy = true`) enforcing TLS and IAM
#      client authentication (`iam_auth = "REQUIRED"`) with transaction-level
#      connection multiplexing (zero session pinning because SpannerCG never uses
#      session `SET search_path` or session advisory locks).
#   4. Least-privilege IAM policies (`rds-db:connect`) rendered from
#      `iam-policy-writer.json` and `iam-policy-reader.json`.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

variable "name_prefix" {
  description = "Resource name prefix for the SpannerCG PostgreSQL stack."
  type        = string
  default     = "spannercg"
}

variable "aws_region" {
  description = "AWS region hosting the RDS instance and RDS Proxy."
  type        = string
  default     = "us-east-1"
}

variable "vpc_id" {
  description = "Private VPC ID where RDS and RDS Proxy reside."
  type        = string
}

variable "private_subnet_ids" {
  description = "At least two private subnet IDs across distinct Availability Zones."
  type        = list(string)
}

variable "allowed_client_security_group_ids" {
  description = "Security Group IDs permitted to connect on TCP 5432 (CI runners, VPN / workstation ingress)."
  type        = list(string)
}

variable "engine_version" {
  description = "RDS for PostgreSQL major/minor engine version (must be 18 or newer)."
  type        = string
  default     = "18"
}

variable "instance_class" {
  description = "RDS DB instance class (Graviton4 db.r8g.large recommended for 50+ repos)."
  type        = string
  default     = "db.r8g.large"
}

variable "allocated_storage_gb" {
  description = "Initial gp3 storage allocation in GiB."
  type        = number
  default     = 100
}

variable "max_allocated_storage_gb" {
  description = "Autoscaling gp3 storage ceiling in GiB."
  type        = number
  default     = 500
}

variable "enable_rds_proxy" {
  description = "Deploy AWS RDS Proxy for transaction-level connection multiplexing across large engineering teams."
  type        = bool
  default     = true
}

variable "proxy_role_secret_arns" {
  description = "Secrets Manager ARNs holding backend SCRAM credentials for spannercg_writer and spannercg_reader when enable_rds_proxy = true."
  type        = list(string)
  default     = []
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# 1. Networking & Security Groups (Private VPC, TCP 5432 TLS Only)
# ---------------------------------------------------------------------------

resource "aws_db_subnet_group" "spannercg" {
  name       = "${var.name_prefix}-pg-subnets"
  subnet_ids = var.private_subnet_ids
}

resource "aws_security_group" "spannercg_pg" {
  name        = "${var.name_prefix}-pg-sg"
  description = "SpannerCG PostgreSQL 18 TLS ingress from authorized CI and engineer security groups"
  vpc_id      = var.vpc_id

  ingress {
    description     = "PostgreSQL TLS from authorized client security groups"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = var.allowed_client_security_group_ids
  }

  ingress {
    description = "Self-ingress for RDS Proxy -> RDS backend pool"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    self        = true
  }

  egress {
    description = "Self-egress for RDS Proxy -> RDS PostgreSQL backend pool"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    self        = true
  }

  egress {
    description = "Internal RDS Proxy / Secrets Manager HTTPS egress"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------------------------------------------------------------------------
# 2. PostgreSQL 18 Parameter Group (TLS + Code-Graph Memory Sizing)
# ---------------------------------------------------------------------------

resource "aws_db_parameter_group" "spannercg_pg18" {
  name        = "${var.name_prefix}-pg18-params"
  family      = "postgres18"
  description = "SpannerCG PostgreSQL 18 parameter group (mandatory TLS + UNNEST / GIN memory sizing)"

  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "immediate"
  }

  parameter {
    name         = "password_encryption"
    value        = "scram-sha-256"
    apply_method = "immediate"
  }

  # Note: RDS parameter group memory values are expressed in kB (32768 kB = 32 MiB; 262144 kB = 256 MiB).
  parameter {
    name         = "work_mem"
    value        = "32768"
    apply_method = "immediate"
  }

  parameter {
    name         = "maintenance_work_mem"
    value        = "262144"
    apply_method = "immediate"
  }

  parameter {
    name         = "log_min_duration_statement"
    value        = "1000"
    apply_method = "immediate"
  }
}

# ---------------------------------------------------------------------------
# 3. AWS RDS for PostgreSQL 18 Instance
# ---------------------------------------------------------------------------

resource "aws_db_instance" "spannercg" {
  identifier     = "${var.name_prefix}-pg18"
  engine         = "postgres"
  engine_version = var.engine_version
  instance_class = var.instance_class

  db_name                             = "spannercg"
  username                            = "postgres"
  manage_master_user_password         = true
  iam_database_authentication_enabled = true

  storage_type          = "gp3"
  allocated_storage     = var.allocated_storage_gb
  max_allocated_storage = var.max_allocated_storage_gb
  storage_encrypted     = true

  db_subnet_group_name   = aws_db_subnet_group.spannercg.name
  vpc_security_group_ids = [aws_security_group.spannercg_pg.id]
  parameter_group_name   = aws_db_parameter_group.spannercg_pg18.name
  publicly_accessible    = false

  multi_az                    = true
  backup_retention_period     = 14
  copy_tags_to_snapshot       = true
  deletion_protection         = true
  skip_final_snapshot         = false
  final_snapshot_identifier   = "${var.name_prefix}-pg18-final"
  auto_minor_version_upgrade  = true
  apply_immediately           = false
}

# ---------------------------------------------------------------------------
# 4. Optional AWS RDS Proxy (Transaction Multiplexing + Mandatory IAM & TLS)
# ---------------------------------------------------------------------------

resource "aws_iam_role" "rds_proxy" {
  count = var.enable_rds_proxy && length(var.proxy_role_secret_arns) > 0 ? 1 : 0
  name  = "${var.name_prefix}-rds-proxy-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "rds.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "rds_proxy_secrets" {
  count = length(aws_iam_role.rds_proxy)
  name  = "${var.name_prefix}-rds-proxy-secrets"
  role  = aws_iam_role.rds_proxy[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = var.proxy_role_secret_arns
      }
    ]
  })
}

resource "aws_db_proxy" "spannercg" {
  count                  = length(aws_iam_role.rds_proxy)
  name                   = "${var.name_prefix}-pg-proxy"
  engine_family          = "POSTGRESQL"
  require_tls            = true
  idle_client_timeout    = 1800
  role_arn               = aws_iam_role.rds_proxy[0].arn
  vpc_subnet_ids         = var.private_subnet_ids
  vpc_security_group_ids = [aws_security_group.spannercg_pg.id]

  # Clients authenticate to RDS Proxy exclusively via 15-minute IAM DB auth tokens
  # (`iam_auth = "REQUIRED"`), while RDS Proxy authenticates its backend pool to the
  # RDS instance via Secrets Manager SCRAM-SHA-256 secrets (`auth_scheme = "SECRETS"`).
  # IMPORTANT: When `enable_rds_proxy = true`, pass those Secrets Manager passwords
  # (`SPANNERCG_WRITER_PASSWORD` / `SPANNERCG_READER_PASSWORD`) to `bootstrap.sql`
  # so `rds_iam` is NOT granted on the backend PostgreSQL roles (on RDS PostgreSQL,
  # `rds_iam` disables password logins required by RDS Proxy's backend pool).
  dynamic "auth" {
    for_each = toset(var.proxy_role_secret_arns)
    content {
      auth_scheme               = "SECRETS"
      client_password_auth_type = "POSTGRES_SCRAM_SHA_256"
      iam_auth                  = "REQUIRED"
      secret_arn                = auth.value
    }
  }
}

resource "aws_db_proxy_default_target_group" "spannercg" {
  count         = length(aws_db_proxy.spannercg)
  db_proxy_name = aws_db_proxy.spannercg[0].name

  connection_pool_config {
    connection_borrow_timeout    = 30
    max_connections_percent      = 80
    max_idle_connections_percent = 25
  }
}

resource "aws_db_proxy_target" "spannercg" {
  count                  = length(aws_db_proxy.spannercg)
  db_instance_identifier = aws_db_instance.spannercg.identifier
  db_proxy_name          = aws_db_proxy.spannercg[0].name
  target_group_name      = aws_db_proxy_default_target_group.spannercg[0].name
}

# ---------------------------------------------------------------------------
# 5. Least-Privilege IAM DB Auth Policies (`rds-db:connect`)
# ---------------------------------------------------------------------------

locals {
  proxy_resource_id = length(aws_db_proxy.spannercg) > 0 ? split(":", aws_db_proxy.spannercg[0].arn)[6] : aws_db_instance.spannercg.resource_id
  client_host       = length(aws_db_proxy.spannercg) > 0 ? aws_db_proxy.spannercg[0].endpoint : aws_db_instance.spannercg.address
}

resource "aws_iam_policy" "spannercg_writer_connect" {
  name        = "${var.name_prefix}-pg-writer-connect"
  description = "Allows CI indexers (spannercg setup / index / sync / drop-repo) to connect as spannercg_writer via 15-min IAM DB auth tokens"

  policy = replace(
    replace(
      replace(
        replace(
          file("${path.module}/iam-policy-writer.json"),
          "$${AWS_REGION}",
          var.aws_region
        ),
        "$${AWS_ACCOUNT_ID}",
        data.aws_caller_identity.current.account_id
      ),
      "$${RDS_RESOURCE_ID}",
      aws_db_instance.spannercg.resource_id
    ),
    "$${RDS_PROXY_RESOURCE_ID}",
    local.proxy_resource_id
  )
}

resource "aws_iam_policy" "spannercg_reader_connect" {
  name        = "${var.name_prefix}-pg-reader-connect"
  description = "Allows attached engineer workstations (spannercg connect / MCP daemon) to connect read-only as spannercg_reader via 15-min IAM DB auth tokens"

  policy = replace(
    replace(
      replace(
        replace(
          file("${path.module}/iam-policy-reader.json"),
          "$${AWS_REGION}",
          var.aws_region
        ),
        "$${AWS_ACCOUNT_ID}",
        data.aws_caller_identity.current.account_id
      ),
      "$${RDS_RESOURCE_ID}",
      aws_db_instance.spannercg.resource_id
    ),
    "$${RDS_PROXY_RESOURCE_ID}",
    local.proxy_resource_id
  )
}

# ---------------------------------------------------------------------------
# 6. Operator Outputs (Ready-to-Use SpannerCG Coordinates & Token Commands)
# ---------------------------------------------------------------------------

output "postgres_writer_url" {
  description = "Non-secret writer URL for CI / platform setup (`SPANNERCG_POSTGRES_URL` or `spannercg setup --backend postgres --postgres-url`)."
  value       = "postgresql://spannercg_writer@${local.client_host}:5432/spannercg?sslmode=verify-full"
}

output "postgres_reader_url" {
  description = "Non-secret reader URL for engineer workstations (`spannercg connect --backend postgres --postgres-url`)."
  value       = "postgresql://spannercg_reader@${local.client_host}:5432/spannercg?sslmode=verify-full"
}

output "writer_password_cmd" {
  description = "Dynamic 15-minute IAM token command (`SPANNERCG_POSTGRES_PASSWORD_CMD`) for CI / writer sessions."
  value       = "aws rds generate-db-auth-token --hostname ${local.client_host} --port 5432 --region ${var.aws_region} --username spannercg_writer"
}

output "reader_password_cmd" {
  description = "Dynamic 15-minute IAM token command (`SPANNERCG_POSTGRES_PASSWORD_CMD`) for attached engineer MCP sessions."
  value       = "aws rds generate-db-auth-token --hostname ${local.client_host} --port 5432 --region ${var.aws_region} --username spannercg_reader"
}
