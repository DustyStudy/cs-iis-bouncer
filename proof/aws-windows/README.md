# Live proof: Windows Server 2022 on AWS

Throwaway stack to test the bouncer on Windows Server 2022 from your laptop over HTTP/HTTPS.
Destroy it the same day.

What it builds: a small VPC with one public subnet, a security group that allows TCP 80 and 443
from `allowed_cidr` only (no 22/3389; shell access is SSM Session Manager), a KMS key (rotation on,
7-day deletion window) for the EBS root volume and the artifact bucket, an artifact bucket (SSE-KMS,
versioned, TLS-only, access logs to a separate SSE-S3 log bucket), and one `t3.medium` with IMDSv2
and an instance role limited to the SSM Agent channel APIs (not `AmazonSSMManagedInstanceCore`) plus
reading the four artifact keys, with `kms:Decrypt` only via S3 for that bucket.

At first boot `user_data` pulls `setup.ps1` from the bucket and runs it as SYSTEM. It installs IIS
with ASP.NET 4.x, adds a self-signed cert and an HTTPS binding, installs CrowdSec 1.8.3 from the
GitHub MSI (SHA256-checked), the `appsec-virtual-patching` and `appsec-generic-rules` collections and
an AppSec listener on `127.0.0.1:7422`, then runs `scripts/install.ps1 -Enforce`, writes
`default.aspx` and `bitness.aspx`, and finally `C:\cs-proof\done.txt`. Log: `C:\cs-proof\setup.log`.

## Inputs

1. The CI build of `main`, checked against its `SHA256SUMS`:

   ```powershell
   $id = gh run list --repo DustyStudy/cs-iis-bouncer --branch main --workflow ci --limit 1 --json databaseId -q '.[0].databaseId'
   gh run download $id --repo DustyStudy/cs-iis-bouncer -n crowdsec-iis-bouncer -D artifact
   ```

2. `terraform.tfvars` (gitignored), from `terraform.tfvars.example`: account ID, region, your public
   IP as a /32 (`curl -s https://checkip.amazonaws.com`) and `dll_dir` pointing at `artifact`.

## Plan, apply, test, destroy

```powershell
$env:AWS_PROFILE = '<sso profile for the sandbox account>'
aws sts get-caller-identity          # check the account before planning
terraform init
terraform plan -out proof.tfplan
terraform apply proof.tfplan
```

Setup takes about 10-15 minutes after the instance starts. Check progress with the commands in the
`setup_log_hint` output, or open a shell with `ssm_start_session` (needs the Session Manager plugin).

```powershell
$h = terraform output -raw public_dns
curl.exe -s "http://$h/default.aspx"                        # ok GET body=0
curl.exe -sk "https://$h/bitness.aspx"                     # 64-bit
curl.exe -sk --http2 -X POST --data-binary "@somefile" "https://$h/default.aspx"
curl.exe -s -o NUL -w "%{http_code}`n" "http://$h/.env"    # 403 from the bouncer (vpatch-env-access)
```

On the instance: `Get-WinEvent -LogName 'CrowdSec IIS Bouncer' -MaxEvents 20`.

When done:

```powershell
terraform destroy
```

The KMS key is scheduled for deletion (7 days); everything else goes at once. Both buckets use
`force_destroy`.
