data "aws_iam_policy_document" "kms" {
  # Root statement only: the admin role and the instance role get key use through their IAM policies.
  statement {
    sid       = "AccountRoot"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "this" {
  description             = "cs-iis-bouncer live proof: EBS root volume and artifact bucket"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = data.aws_iam_policy_document.kms.json
}

resource "aws_kms_alias" "this" {
  name          = "alias/cs-iis-proof"
  target_key_id = aws_kms_key.this.key_id
}
