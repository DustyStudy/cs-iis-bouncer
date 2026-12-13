data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.${data.aws_partition.current.dns_suffix}"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name_prefix        = "cs-iis-proof-"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# Least-privilege stand-in for AmazonSSMManagedInstanceCore (which also grants ssm:GetParameter(s) on *).
# Session Manager minimum: docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-create-iam-instance-profile.html
# Run Command: SSM Agent 3.3.40+ uses ssmmessages; ec2messages is the older-agent fallback in pre-2024 Regions.
# docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-setting-up-messageAPIs.html
# No State Manager/Inventory actions: this stack uses no associations. These APIs take no resource ARNs.
data "aws_iam_policy_document" "ssm" {
  statement {
    sid = "SsmAgentCore"
    actions = [
      "ssm:UpdateInstanceInformation",
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
      "ec2messages:AcknowledgeMessage",
      "ec2messages:DeleteMessage",
      "ec2messages:FailMessage",
      "ec2messages:GetEndpoint",
      "ec2messages:GetMessages",
      "ec2messages:SendReply",
    ]
    resources = ["*"]
  }
}

# A customer-managed policy keeps the attachment address that ec2.tf depends_on.
resource "aws_iam_policy" "ssm" {
  name_prefix = "cs-iis-proof-ssm-"
  policy      = data.aws_iam_policy_document.ssm.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = aws_iam_policy.ssm.arn
}

data "aws_iam_policy_document" "instance" {
  # Exact keys only. No s3:ListBucket: Read-S3Object fetches known keys (a missing key returns 403, not 404).
  statement {
    sid       = "ReadArtifacts"
    actions   = ["s3:GetObject"]
    resources = [for k in keys(local.artifact_files) : "${aws_s3_bucket.artifacts.arn}/${k}"]
  }

  # Decrypt only through S3 for this bucket; with bucket_key_enabled the encryption context is the bucket ARN.
  statement {
    sid       = "DecryptArtifacts"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.this.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${data.aws_region.current.region}.${data.aws_partition.current.dns_suffix}"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:EncryptionContext:aws:s3:arn"
      values   = [aws_s3_bucket.artifacts.arn]
    }
  }
}

resource "aws_iam_role_policy" "instance" {
  name   = "artifact-read"
  role   = aws_iam_role.instance.id
  policy = data.aws_iam_policy_document.instance.json
}

resource "aws_iam_instance_profile" "instance" {
  name_prefix = "cs-iis-proof-"
  role        = aws_iam_role.instance.name
}
