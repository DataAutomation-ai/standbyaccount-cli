# Launcher stack (us-east-1): IAM for launcher + parents, the Lambda behind
# its Function URL, logs, and the hourly janitor. Regional pieces (VPC, KMS,
# artifact buckets) live in ./region and are applied once per region first.
data "aws_caller_identity" "current" {}

# ------------------------------------------------------------------ parents
resource "aws_iam_role" "parent" {
  name = "pb-nitro-parent"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

# No KMS permission here, on purpose. The job key's own policy (./region)
# lets this role decrypt only with a published PCR0. In the same account
# either policy can allow a call, so an unconditional kms:Decrypt on this
# role would bypass that condition. It may read build artifacts and write
# its own logs. Nothing else.
resource "aws_iam_role_policy" "parent" {
  name = "pb-nitro-parent"
  role = aws_iam_role.parent.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadBuildArtifacts"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:aws:s3:::pb-nitro-artifacts-${var.account_id}-*/*"
      },
      {
        Sid      = "EncryptedScheduleAndSelectionBundles"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = [
          "${aws_s3_bucket.schedules.arn}/schedules/*",
          "${aws_s3_bucket.schedules.arn}/selections/*",
        ]
      },
      {
        Sid      = "EncryptedManagedCapsuleVaults"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = [
          "arn:aws:s3:::pb-nitro-vaults-${var.account_id}-*",
          "arn:aws:s3:::pb-nitro-vaults-${var.account_id}-*/vaults/*",
        ]
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:*:${var.account_id}:log-group:/pb-nitro/*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "parent" {
  name = "pb-nitro-parent"
  role = aws_iam_role.parent.name
}

# ----------------------------------------------------------------- launcher
resource "aws_iam_role" "launcher" {
  name = "pb-nitro-launcher"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "launcher" {
  name = "pb-nitro-launcher"
  role = aws_iam_role.launcher.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The instance itself: must carry the fleet tag and be an allowed size.
        Sid      = "LaunchTaggedSingleUseParents"
        Effect   = "Allow"
        Action   = ["ec2:RunInstances"]
        Resource = "arn:aws:ec2:*:${var.account_id}:instance/*"
        Condition = {
          StringEquals = {
            "aws:RequestTag/pb:nitro" = "true"
            "ec2:InstanceType"        = ["m6a.xlarge", "m6i.xlarge", "m6a.2xlarge", "m6i.2xlarge", "r6i.2xlarge"]
          }
        }
      },
      {
        # The other resources a RunInstances call names. They carry no request
        # tag, so the tag condition above cannot apply to them.
        Sid    = "LaunchSupportingResources"
        Effect = "Allow"
        Action = ["ec2:RunInstances"]
        Resource = [
          "arn:aws:ec2:*::image/*",
          "arn:aws:ec2:*:${var.account_id}:subnet/*",
          "arn:aws:ec2:*:${var.account_id}:security-group/*",
          "arn:aws:ec2:*:${var.account_id}:network-interface/*",
          "arn:aws:ec2:*:${var.account_id}:volume/*",
        ]
      },
      {
        Sid      = "TerminateOwnParents"
        Effect   = "Allow"
        Action   = ["ec2:TerminateInstances"]
        Resource = "arn:aws:ec2:*:${var.account_id}:instance/*"
        Condition = {
          StringEquals = { "ec2:ResourceTag/pb:nitro" = "true" }
        }
      },
      {
        # Describe actions take no resource or tag conditions in IAM; the
        # launcher filters by its own tags in the request.
        Sid      = "DescribeInstances"
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstances"]
        Resource = "*"
      },
      {
        Sid      = "TagOnCreate"
        Effect   = "Allow"
        Action   = ["ec2:CreateTags"]
        Resource = "arn:aws:ec2:*:${var.account_id}:instance/*"
        Condition = {
          StringEquals = { "ec2:CreateAction" = "RunInstances" }
        }
      },
      {
        Sid      = "PassOnlyTheParentRole"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = aws_iam_role.parent.arn
        Condition = {
          StringEquals = { "iam:PassedToService" = "ec2.amazonaws.com" }
        }
      },
      {
        Sid      = "WrapJobKeys"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:DescribeKey"]
        Resource = "*"
      },
      {
        Sid      = "DeleteCiphertextScheduleBundles"
        Effect   = "Allow"
        Action   = ["s3:DeleteObject"]
        Resource = "${aws_s3_bucket.schedules.arn}/schedules/*"
      },
      {
        Sid      = "ManageEncryptedCapsuleVaults"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetObject", "s3:DeleteObject"]
        Resource = [
          "arn:aws:s3:::pb-nitro-vaults-${var.account_id}-*",
          "arn:aws:s3:::pb-nitro-vaults-${var.account_id}-*/vaults/*",
        ]
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:*:${var.account_id}:log-group:/aws/lambda/pb-nitro-launcher*"
      },
      {
        Sid      = "ReadParentAndEnclaveJobLogs"
        Effect   = "Allow"
        Action   = ["logs:GetLogEvents", "logs:DescribeLogStreams"]
        Resource = "arn:aws:logs:*:${var.account_id}:log-group:/pb-nitro/*"
      },
    ]
  })
}

resource "aws_cloudwatch_log_group" "launcher" {
  name              = "/aws/lambda/pb-nitro-launcher"
  retention_in_days = 30
}

resource "aws_lambda_function" "launcher" {
  function_name = "pb-nitro-launcher"
  role          = aws_iam_role.launcher.arn
  runtime       = "nodejs22.x"
  handler       = "cloud/nitro/launcher/server.handler"
  timeout       = 60
  memory_size   = 512
  filename      = var.launcher_zip_path
  environment {
    variables = {
      PB_NITRO_ACCOUNT_ID            = var.account_id
      PB_NITRO_PARENT_AMI_BY_REGION  = var.parent_ami_by_region
      PB_NITRO_SUBNET_BY_REGION      = var.subnet_by_region
      PB_NITRO_SG_BY_REGION          = var.security_group_by_region
      PB_NITRO_KMS_KEY_BY_REGION     = var.kms_key_by_region
      PB_NITRO_EIF_BUCKET_BY_REGION  = var.eif_bucket_by_region
      PB_NITRO_ALLOWED_PCR0          = join(",", var.allowed_pcr0)
      PB_NITRO_INSTANCE_PROFILE      = aws_iam_instance_profile.parent.name
      PB_NITRO_AGENT_BUNDLE_SHA256   = var.agent_bundle_sha256
      PB_NITRO_LAUNCHER_TOKEN_SHA256 = var.launcher_token_sha256
      PB_NITRO_SCHEDULE_BUCKET       = aws_s3_bucket.schedules.bucket
      PB_NITRO_SCHEDULE_REGION       = "us-east-1"
    }
  }
  depends_on = [aws_cloudwatch_log_group.launcher]
}

resource "aws_lambda_function_url" "launcher" {
  function_name      = aws_lambda_function.launcher.function_name
  authorization_type = "NONE" # the handler enforces the launcher bearer itself
}

# The Function URL resource above adds the public-invoke statement
# (FunctionURLAllowPublicAccess) itself. The handler checks the launcher
# bearer on every route except /result, which verifies an attestation
# document instead.

# Hourly sweep for parents past their pb:expires tag (belt to the parent
# agent's own watchdog braces).
resource "aws_cloudwatch_event_rule" "janitor" {
  name                = "pb-nitro-janitor"
  schedule_expression = "rate(1 hour)"
}

resource "aws_cloudwatch_event_target" "janitor" {
  rule = aws_cloudwatch_event_rule.janitor.name
  arn  = aws_lambda_function.launcher.arn
  input = jsonencode({ source = "aws.events", janitor = true })
}

resource "aws_lambda_permission" "janitor" {
  statement_id  = "AllowJanitorSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.launcher.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.janitor.arn
}

# ------------------------------------------------ encrypted schedule bundles
resource "aws_s3_bucket" "schedules" {
  bucket = "pb-nitro-schedules-${var.account_id}"
}

resource "aws_s3_bucket_public_access_block" "schedules" {
  bucket                  = aws_s3_bucket.schedules.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "schedules" {
  bucket = aws_s3_bucket.schedules.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# KMS key for customer schedule & selection bundles: GenerateDataKey + Decrypt
# allowed ONLY to measured Nitro enclaves presenting a published PCR0, with an
# explicit Deny for every other caller (including IAM admins and parents).
resource "aws_kms_key" "schedule" {
  description             = "StandbyAccount Nitro schedule & selection bundle key (us-east-1)"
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
        Sid       = "OnlyMeasuredEnclavesUseScheduleKey"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.parent.arn }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEqualsIgnoreCase = {
            "kms:RecipientAttestation:PCR0" = var.allowed_pcr0
          }
        }
      },
      {
        Sid       = "RefuseScheduleKeyOutsideMeasuredEnclaves"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt", "kms:ReEncryptFrom"]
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

resource "aws_kms_alias" "schedule" {
  name          = "alias/pb-nitro-schedule"
  target_key_id = aws_kms_key.schedule.key_id
}

output "launcher_url" { value = aws_lambda_function_url.launcher.function_url }
output "parent_role_arn" { value = aws_iam_role.parent.arn }
output "launcher_role_arn" { value = aws_iam_role.launcher.arn }
output "schedule_bucket" { value = aws_s3_bucket.schedules.bucket }
output "schedule_kms_key_arn" { value = aws_kms_key.schedule.arn }
output "account_check" { value = data.aws_caller_identity.current.account_id }
