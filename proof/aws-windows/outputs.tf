output "instance_id" {
  value = aws_instance.iis.id
}

output "public_ip" {
  value = aws_instance.iis.public_ip
}

output "public_dns" {
  value = aws_instance.iis.public_dns
}

output "artifact_bucket" {
  value = aws_s3_bucket.artifacts.id
}

output "ssm_start_session" {
  description = "Shell on the instance (needs the Session Manager plugin on your laptop)."
  value       = "aws ssm start-session --target ${aws_instance.iis.id} --region ${data.aws_region.current.region}"
}

output "setup_log_hint" {
  description = "Read setup.log without a shell: send the command, then read its output. Run from Git Bash or pwsh 7.3+; Windows PowerShell 5.1 strips the inner JSON quotes."
  value = join("\n", [
    "aws ssm send-command --region ${data.aws_region.current.region} --instance-ids ${aws_instance.iis.id} --document-name AWS-RunPowerShellScript --parameters 'commands=[\"Get-Content C:\\\\cs-proof\\\\setup.log -Tail 60; Test-Path C:\\\\cs-proof\\\\done.txt\"]' --query Command.CommandId --output text",
    "aws ssm get-command-invocation --region ${data.aws_region.current.region} --instance-id ${aws_instance.iis.id} --command-id <id from above> --query StandardOutputContent --output text",
  ])
}
