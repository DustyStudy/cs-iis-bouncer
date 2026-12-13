data "aws_ssm_parameter" "ami" {
  name = "/aws/service/ami-windows-latest/Windows_Server-2022-English-Full-Base"
}

resource "aws_instance" "iis" {
  ami                         = nonsensitive(data.aws_ssm_parameter.ami.value)
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.web.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.instance.name

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 50
    encrypted   = true
    kms_key_id  = aws_kms_key.this.arn
  }

  # EC2Launch v2 runs this once, as SYSTEM, at first boot.
  user_data = <<-EOT
    <powershell>
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory -Force C:\cs-proof | Out-Null
    $log = 'C:\cs-proof\setup.log'
    try {
        Add-Content $log "$(Get-Date -Format o) user_data: downloading setup.ps1"
        # The instance role is seconds old at first boot; retry until its credentials and policy work.
        foreach ($i in 1..20) {
            try { Read-S3Object -BucketName '${aws_s3_bucket.artifacts.id}' -Key 'setup.ps1' -File 'C:\cs-proof\setup.ps1' -Region '${data.aws_region.current.region}' | Out-Null; break }
            catch { if ($i -eq 20) { throw }; Add-Content $log "$(Get-Date -Format o) user_data: download try $i failed: $_"; Start-Sleep 15 }
        }
        # PS 5.1 turns child stderr into errors when output is redirected; judge setup by its exit code instead.
        $ErrorActionPreference = 'Continue'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\cs-proof\setup.ps1 -Bucket '${aws_s3_bucket.artifacts.id}' -Region '${data.aws_region.current.region}'
        Add-Content $log "$(Get-Date -Format o) user_data: setup.ps1 exited $LASTEXITCODE"
    } catch {
        Add-Content $log "$(Get-Date -Format o) user_data: FAILED: $_"
    }
    </powershell>
  EOT

  user_data_replace_on_change = true

  tags = { Name = "cs-iis-proof" }

  # The AMI parameter tracks "latest"; a new image mid-test must not replace the instance.
  lifecycle {
    ignore_changes = [ami]
  }

  # setup.ps1 and its artifacts must be in S3, and the route out must exist, before first boot.
  depends_on = [
    aws_s3_object.artifacts,
    aws_s3_bucket_policy.artifacts,
    aws_iam_role_policy.instance,
    aws_iam_role_policy_attachment.ssm,
    aws_route_table_association.public,
  ]
}
