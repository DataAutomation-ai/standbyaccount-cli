# One regional stack per enabled Supabase region. Apply with:
#   terraform -chdir=cloud/nitro/terraform/region init -backend-config="key=nitro/<region>.tfstate"
#   terraform -chdir=cloud/nitro/terraform/region apply -var region=<region> -var-file=../fleet.tfvars
# Then feed the outputs into the launcher stack's region maps (see ../README.md).
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
  default_tags { tags = var.tags }
}

variable "account_id" {
  type    = string
  default = "899867382621"
  validation {
    condition     = var.account_id == "899867382621"
    error_message = "Owner portfolio exception covers account 899867382621 only."
  }
}
variable "region" { type = string }
variable "allowed_pcr0" {
  type    = list(string)
  default = []
}
variable "parent_role_arn" {
  description = "Parent instance role ARN (from the launcher stack) allowed to call KMS Decrypt -- still PCR-gated by the key policy."
  type        = string
}
variable "launcher_role_arn" {
  description = "Launcher role ARN allowed to GenerateDataKey under the job key."
  type        = string
}
variable "vpc_cidr" {
  type    = string
  default = "10.91.0.0/24"
}
variable "parent_ami_ssm_parameter" {
  type    = string
  default = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}
variable "tags" {
  type    = map(string)
  default = { project = "standbyaccount", component = "nitro-runner", managed_by = "terraform" }
}

data "aws_availability_zones" "available" { state = "available" }
data "aws_ssm_parameter" "parent_ami" { name = var.parent_ami_ssm_parameter }

# --- Network: one public subnet, egress-only parents, no NAT, no inbound. ---
resource "aws_vpc" "nitro" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = false
  tags                 = { Name = "pb-nitro" }
}

resource "aws_internet_gateway" "nitro" { vpc_id = aws_vpc.nitro.id }

resource "aws_subnet" "parents" {
  vpc_id                  = aws_vpc.nitro.id
  cidr_block              = var.vpc_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true
  tags                    = { Name = "pb-nitro-parents" }
}

resource "aws_route_table" "parents" {
  vpc_id = aws_vpc.nitro.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.nitro.id
  }
}

resource "aws_route_table_association" "parents" {
  subnet_id      = aws_subnet.parents.id
  route_table_id = aws_route_table.parents.id
}

# S3 gateway endpoint: EIF/agent + same-region S3 vault traffic stays off the internet.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.nitro.id
  service_name      = "com.amazonaws.${var.region}.s3"
  route_table_ids   = [aws_route_table.parents.id]
  vpc_endpoint_type = "Gateway"
}

resource "aws_security_group" "parents" {
  name        = "pb-nitro-parents"
  description = "Nitro parents: no inbound, copy egress only"
  vpc_id      = aws_vpc.nitro.id
  egress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = []
    description      = "Supabase/KMS/vault HTTPS via the enclave tunnel allowlist"
  }
  egress {
    from_port        = 5432
    to_port          = 6543
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = []
    description      = "Postgres direct + Supavisor ports via the tunnel allowlist"
  }
  egress {
    from_port        = 53
    to_port          = 53
    protocol         = "udp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = []
    description      = "DNS for parent package installs at boot"
  }
  timeouts {}
}

# --- KMS job key: decryptable ONLY by an enclave whose PCR0 is published. ---
resource "aws_kms_key" "job" {
  description             = "StandbyAccount Nitro job-secret key (${var.region})"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "LauncherWrapsJobKeys"
        Effect    = "Allow"
        Principal = { AWS = var.launcher_role_arn }
        Action    = ["kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
      },
      {
        Sid       = "OnlyMeasuredEnclavesDecrypt"
        Effect    = "Allow"
        Principal = { AWS = var.parent_role_arn }
        Action    = ["kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEqualsIgnoreCase = {
            "kms:RecipientAttestation:PCR0" = var.allowed_pcr0
          }
        }
      },
      {
        # AccountAdministration lets any IAM policy in the account grant use
        # of this key. This Deny wins over every Allow. A request with no
        # attestation document has no PCR0 key, and a negated operator
        # matches a missing key, so it is refused too.
        Sid       = "RefuseDecryptOutsideMeasuredEnclaves"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["kms:Decrypt", "kms:ReEncryptFrom"]
        Resource  = "*"
        Condition = {
          StringNotEqualsIgnoreCase = {
            "kms:RecipientAttestation:PCR0" = var.allowed_pcr0
          }
        }
      },
    ]
  })
}

resource "aws_kms_alias" "job" {
  name          = "alias/pb-nitro-job"
  target_key_id = aws_kms_key.job.key_id
}

# --- EIF + agent bundle bucket (artifacts only; no customer data ever). ---
resource "aws_s3_bucket" "artifacts" {
  bucket = "pb-nitro-artifacts-${var.account_id}-${var.region}"
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration { status = "Enabled" }
}

# --- Managed encrypted capsule vault (ciphertext only; 30-day rolling expiration). ---
resource "aws_s3_bucket" "vaults" {
  bucket = "pb-nitro-vaults-${var.account_id}-${var.region}"
}

resource "aws_s3_bucket_public_access_block" "vaults" {
  bucket                  = aws_s3_bucket.vaults.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "vaults" {
  bucket = aws_s3_bucket.vaults.id
  rule {
    id     = "expire-capsules-30d"
    status = "Enabled"
    filter {
      prefix = "vaults/"
    }
    expiration {
      days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

output "region" { value = var.region }
output "parent_ami" { value = nonsensitive(data.aws_ssm_parameter.parent_ami.value) }
output "subnet_id" { value = aws_subnet.parents.id }
output "security_group_id" { value = aws_security_group.parents.id }
output "kms_key_id" { value = aws_kms_key.job.key_id }
output "eif_bucket" { value = aws_s3_bucket.artifacts.bucket }
output "vault_bucket" { value = aws_s3_bucket.vaults.bucket }
