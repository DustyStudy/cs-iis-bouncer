# Live proof: Windows Server 2022 on AWS

Throwaway stack to test the bouncer on Windows Server 2022 from your laptop over HTTP/HTTPS.
Destroy it the same day.

What it builds: a small VPC with one public subnet, a security group that allows TCP 80 and 443
from `allowed_cidr` only (no 22/3389; shell access is SSM Session Manager), a KMS key (rotation on,
7-day deletion window) for the EBS root volume and the artifact bucket, an artifact bucket (SSE-KMS,
versioned, TLS-only, access logs to a separate SSE-S3 log bucket), and one `t3.large` with IMDSv2
and an instance role limited to the SSM Agent channel APIs (not `AmazonSSMManagedInstanceCore`) plus
reading the six artifact keys, with `kms:Decrypt` only via S3 for that bucket.

At first boot `user_data` pulls `setup.ps1` from the bucket and runs it as SYSTEM. It installs IIS
with ASP.NET 4.x, classic ASP, CGI and WCF HTTP Activation, the ASP.NET Core 10 Hosting Bundle (SHA512 from Microsoft's
release metadata), adds a self-signed cert and an HTTPS binding, installs CrowdSec 1.8.3 from the
GitHub MSI (SHA256-checked), the `appsec-virtual-patching`, `appsec-generic-rules` and
`appsec-crs-inband` collections, the test rules in `appsec/` (T-JSON, T-XML, T-CMD, T-SQLI, T-SCAN) and
an AppSec listener on `127.0.0.1:7422` with 8 `routines` (`appsec-default`, `crs-inband`, `custom/cs-proof`), then runs
`scripts/install.ps1 -Enforce`, writes `default.aspx` and `bitness.aspx`, deploys the test apps,
smoke-tests each one, and finally writes `C:\cs-proof\done.txt`. Log: `C:\cs-proof\setup.log`.

Test apps (`testapps/`, packed by `build-apps.ps1` into `testapps.zip`, with `appsec/`):

| Path | Pool | App |
|---|---|---|
| `/x.aspx`, `/params.ashx`, `/Svc.asmx`, `/Svc.svc` | DefaultAppPool (x64, .NET 4) | WebForms page, IHttpHandler, ASMX, WCF webHttp |
| `/hash.ashx`, `/sess.ashx`, `/x.lane`, `/dd/`, `/ee/` | DefaultAppPool | length and SHA-256 of the body; a page with session state; classic ASP under another extension and as a default document; a 404 page with ExecuteURL |
| `/cookies.asp`, `/dcjson.ashx` | DefaultAppPool | classic ASP that prints its cookies and form fields as it reads them; a `DataContractJsonSerializer` handler, which also reads UTF-16 |
| `/rw-begin/`, `/rw-auth/`, `/rw-hash/`, `/rw-sess/` | DefaultAppPool | an HTTP module that moves the rest of the path to `id=` of one of these pages (`RewritePath`) |
| `/x86/...` (same files) | CsX86 (32-bit) | as above, for test 21 |
| `/core/home/json`, `/core/home/form`, `/core/min`, `/core/hash` | CsCore (No Managed Code) | ASP.NET Core 10 MVC + minimal API, in-process |
| `/mvc5/home/json` | CsMvc5 (x64, .NET 4) | classic MVC 5 (App_Code compiled at runtime) |

`run-tests.ps1` (copied to `C:\cs-proof\run-tests.ps1`) runs the live tests (blocks 0 to 41) against
`http://localhost` on the instance, including the tests that change the bouncer config, the AppSec
body-size action, http.sys limits (test 22; `-Skip431` skips it) or stop CrowdSec, and restores all of
them at the end. It prints a PASS/FAIL/OBSERVE/SKIP table with the bouncer event per test and writes the
full detail to `C:\cs-proof\results.txt`. Test 9 (HTTP/2 request trailers) is not automated.
OBSERVE rows record what happens and fail nothing; among them are known limits and false positives (39m) and the
largest ordinary bodies with the default `appsec_timeout_ms` (39q to 39s), and bodies whose verdict is up to the CRS (39w to 39za).

Block 40 points `appsec_url` at a stand-in inside the script that answers every call the same and keeps what it was asked
about, so its rows test the module alone:

| Row | Expected |
|---|---|
| 40a, 40b | a raw `C3 A9` or `E9` in the query, without a rewrite: 200 and one AppSec call, with that byte as `%XX` |
| 40c | 5600 raw bytes under a name PHP changes: 200, not `invalid_header` |
| 40d, 40e | AppSec gets every cookie value as classic ASP and PHP read it (`+`, `%XX`, `%uXXXX`, subkeys). 40e is SKIP without a `php-cgi.exe` that runs; none is installed |
| 40f | the 62 KB XML of 39v: one call has the whole payload |
| 40g | 32 clients upload 16 MiB at once with `max_body_bytes` 16777216: no 408 |
| 40h | a 1 MiB upload that pauses for 3.5 s finishes while three other clients fill the read buffers; one of theirs gets 408, or the row fails |
| 40i | AppSec answers 500: a GET with 12 KB of cookies passes, with event 1002 |
| 40j | UTF-16 JSON sent as binary data: one call has the value the page reads |
| 40k | classic ASP reads `%uFF07` as `'`, `%uFF1C` as `<`, `%uFF53` as `s` and a lone surrogate (`%uD83D`) as `?`, in a cookie and a form (on a server whose ANSI code page is 1252), and AppSec gets those values |
| 40l | classic ASP drops raw spaces, tabs and line breaks inside a cookie and form value (`UN` CRLF `ION` is `UNION`), and AppSec gets the joined words |
| 40m | `Content-Type: text/plain; application/x-www-form-urlencoded` to classic ASP: 403 (reason `body_type`), and in `log_only` the page reads the form (`Request.Form`) |

Row 41 sends a HEAD that gets 403 and a GET on the same connection, one right behind the other: the second answer starts
with its own status line (200), not with the text of the 403.

`custom/cs-proof` turns off CRS rule 920420, which refuses content types outside a short list, `text/plain` among them:
with it these tests would only show that rule. A server with the CRS as it comes blocks such requests.

Off AWS, `setup.ps1 -FileDir <folder>` takes the same files from a local folder laid out like the
bucket (`testapps.zip`, `run-tests.ps1`, `bouncer\<arch>\crowdsec-iis-bouncer.dll`,
`scripts\install.ps1`) and names the certificate `localhost`. The `live-test` workflow
(`.github/workflows/live-test.yml`) runs it this way on GitHub's Windows Server runners. Only there run the checks of the
locked folders (with cscli's own links, a path over 260 characters, a junction that leads out, and a start from `IIS:\`), the port guard, the registry copy of the config and `uninstall.ps1` (with the functions of `live-checks.ps1`).

## Inputs

1. The latest successful CI build of a push to `main`, checked against its build provenance
   attestation. `--event push` keeps out pull request runs (a fork can name its branch `main`), and
   the `SHA256SUMS` in the artifact proves nothing on its own because it ships with the DLLs. Do not
   go on if either DLL fails to verify:

   ```powershell
   $id = gh run list --repo DustyStudy/cs-iis-bouncer --workflow ci --branch main --event push --status success --limit 1 --json databaseId -q '.[0].databaseId'
   if (-not $id) { throw 'no successful push run of ci on main' }
   if (Test-Path artifact) { Remove-Item -Recurse -Force artifact }   # gh will not overwrite old files
   gh run download $id --repo DustyStudy/cs-iis-bouncer -n crowdsec-iis-bouncer -D artifact
   if ($LASTEXITCODE) { throw "download of run $id failed" }
   foreach ($dll in 'artifact/x64/crowdsec-iis-bouncer.dll', 'artifact/x86/crowdsec-iis-bouncer.dll') {
       gh attestation verify $dll --repo DustyStudy/cs-iis-bouncer --signer-workflow DustyStudy/cs-iis-bouncer/.github/workflows/ci.yml --source-ref refs/heads/main --deny-self-hosted-runners
       if ($LASTEXITCODE) { Remove-Item -Recurse -Force artifact; throw "attestation check failed: $dll" }
   }
   ```

   The proof uploads `scripts/install.ps1` from this working tree, not from the artifact. To test the
   installer that shipped with these DLLs, check out the run's commit (clean working tree) before
   planning:

   ```powershell
   git switch --detach (gh run view $id --repo DustyStudy/cs-iis-bouncer --json headSha -q .headSha)
   if ($LASTEXITCODE) { throw 'checkout of the run commit failed' }
   ```

2. `testapps.zip` (gitignored): `./build-apps.ps1` with a .NET 10 SDK on PATH (or `-Dotnet <path>`).
   It publishes the ASP.NET Core app and pulls the MVC 5 DLLs from nuget.org (SHA256-pinned).

3. `terraform.tfvars` (gitignored), from `terraform.tfvars.example`: account ID, region, your public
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

Run the live tests (about 20 minutes) and read the table. SSM cuts the output at 24,000 characters; the whole table is at the
end of `results.txt`:

```powershell
$iid = terraform output -raw instance_id
./ssm-files.ps1   # writes setup-check.json, reinstall.json (new build onto a running box), fetch-runner.json and run-tests.json
$cid = aws ssm send-command --instance-ids $iid --document-name AWS-RunPowerShellScript --parameters file://run-tests.json --timeout-seconds 600 --query Command.CommandId --output text
aws ssm get-command-invocation --instance-id $iid --command-id $cid --query '[Status,StandardOutputContent]' --output text
```

Repeat the last command until the status is `Success` (or `Failed`).

`./ssm-files.ps1 -Skip431` and `./ssm-files.ps1 -Only '23d,24a,27'` put the same options of `run-tests.ps1` into
`run-tests.json`: skip test 22, or run only the blocks that hold these test ids. Keep the quotes: unquoted, PowerShell
reads `23d` as the number 23. For `40j` or `39za`, ask for `40a` or `39a`: those two ids are not in their blocks' lists.

When done:

```powershell
terraform destroy
```

The KMS key is scheduled for deletion (7 days); everything else goes at once. Both buckets use
`force_destroy`.
