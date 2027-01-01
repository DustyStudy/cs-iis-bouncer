---
name: verify
description: Check a bouncer change by building the DLLs and running the request decision against a stand-in AppSec on 127.0.0.1, on one request that must pass and one that must be blocked. Use after changing anything under src/, scripts/, tests/ or build.cmd, before opening a PR.
---

# Verify a change

Everything here runs from the repo root in Git Bash on Windows and changes nothing on the machine's IIS, features or services. Never run `scripts/install.ps1` or `scripts/uninstall.ps1` here: they are tested on throwaway runners.

Needs the Visual Studio C++ build tools, Python and PowerShell 7. Skip the setup if you have them. The output goes to `out/`, which git ignores.

## Build and binary (`src/`, `build.cmd`)

```bash
./build.cmd; echo "exit $?"                                        # builds x64 and x86, runs the unit tests: "Build OK", exit 0
pwsh -NoProfile -File tests/check-binary.ps1; echo "exit $?"       # hardening flags, imports, version: "all binary checks passed", exit 0
e=$(mktemp -d); pwsh -NoProfile -File tests/check-binary.ps1 -OutDir "$(cygpath -w "$e")"; echo "exit $?"; rm -rf "$e"   # no DLLs there: FAIL lines, exit 1
```

A unit test failure prints `FAIL <file>:<line>` and the build exits non-zero. Add a check to `tests/test_logic.cpp` or `tests/test_appsec.cpp` for the behavior you changed.

## The decision on a request (`src/logic.*`, `src/appsec_client.*`)

The DLL only runs inside IIS, so this probe links the same sources and does what the module does with AppSec: read the config, build the headers, call, decide. The stand-in AppSec blocks `/.env` and refuses a wrong key. Edit the config, URI or stand-in to fit your change. The probe does not run the module's local checks (charset, encoding, multipart and so on).

```bash
p=$(mktemp -d)
cat > "$p/probe.cpp" <<'EOF'
#include <cstdio>
#include <memory>
#include <string>
#include "appsec_client.h"
#include "logic.h"

// probe CONFIG PORT URI: config -> AppSec headers -> call -> verdict -> block or pass, as module.cpp decides it.
int main(int, char** argv) {
    FILE* f = std::fopen(argv[1], "rb");
    char text[4096] = {};
    std::fread(text, 1, sizeof(text) - 1, f);
    std::vector<std::string> errors;
    csb::Config c = csb::ParseConfig(text, &errors);
    for (auto& e : errors) std::printf("config: %s\n", e.c_str());
    csb::RequestInfo r;
    r.ip = "203.0.113.7", r.uri = argv[3], r.host = "localhost", r.verb = "GET";
    std::string h = csb::BuildAppsecHeaders(r, {}, c.api_key);
    HINTERNET s = WinHttpOpen(L"probe", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, WINHTTP_FLAG_ASYNC);
    HINTERNET con = WinHttpConnect(s, L"127.0.0.1", static_cast<INTERNET_PORT>(std::stoi(argv[2])), 0);
    DWORD err = 0;
    unsigned status = csb::CallAppsec(con, L"/", false, std::wstring(h.begin(), h.end()), nullptr, 0,
                                      GetTickCount64() + c.appsec_timeout_ms, &err);
    csb::Verdict v = csb::MapStatus(status);
    bool block = !c.log_only && (v == csb::Verdict::Block ||
        (v == csb::Verdict::Failure && csb::FailureBlocks(c, h.size(), err == ERROR_WINHTTP_TIMEOUT)));
    std::printf("status=%u err=%lu verdict=%d -> %s\n", status, err, static_cast<int>(v), block ? "BLOCKED" : "passed");
    return block ? 1 : 0;
}
EOF
cat > "$p/build.cmd" <<'EOF'
@echo off
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do set VS=%%i
call "%VS%\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul 2>&1 || exit /b 1
cd /d "%~dp0"
cl /nologo /W3 /D_CRT_SECURE_NO_WARNINGS /EHsc /MT /std:c++17 /DUNICODE /D_UNICODE /I"%SRC%" probe.cpp "%SRC%\logic.cpp" "%SRC%\appsec_client.cpp" /Fe:probe.exe /link winhttp.lib ws2_32.lib advapi32.lib
EOF
SRC="$(cygpath -w "$PWD/src")" cmd //c "$(cygpath -w "$p/build.cmd")"; echo "build exit $?"
cat > "$p/appsec.py" <<'EOF'
from http.server import BaseHTTPRequestHandler, HTTPServer

class AppSec(BaseHTTPRequestHandler):  # stand-in: blocks /.env, refuses a wrong key
    def do_GET(self):
        h = self.headers
        code = 401 if h["X-Crowdsec-Appsec-Api-Key"] != "testkey" else 403 if "/.env" in h["X-Crowdsec-Appsec-Uri"] else 200
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

HTTPServer(("127.0.0.1", 17422), AppSec).serve_forever()
EOF
python "$p/appsec.py" 2>"$p/appsec.log" & appsec=$!
curl -s -o /dev/null --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:17422/   # wait until it listens
printf 'api_key: testkey\nlog_only: false\n' > "$p/enforce.yaml"
printf 'api_key: testkey\n' > "$p/default.yaml"
printf 'api_key: wrong\nlog_only: false\n' > "$p/badkey.yaml"
printf 'api_key: testkey\nlog_only: false\nappsec_failure_action: passthrough\n' > "$p/passthrough.yaml"
probe() { "$p/probe.exe" "$p/$1.yaml" "${3-17422}" "$2"; echo "exit $?"; }   # probe CONFIG URI [PORT]
probe enforce /index.aspx             # status=200 passed, exit 0
probe enforce /.env                   # status=403 BLOCKED, exit 1
probe default /.env                   # status=403 passed: log_only is the default, exit 0
probe badkey /index.aspx              # status=401, fails closed: BLOCKED, exit 1
probe enforce /index.aspx 17999       # nothing listens: BLOCKED, exit 1
probe passthrough /index.aspx 17999   # nothing listens, passthrough: passed, exit 0
kill $appsec; sleep 1; rm -rf "$p"
```

## Install scripts (`scripts/`)

```bash
pwsh -NoProfile -File tests/check-scripts.ps1 -Lint; echo "exit $?"   # "all script checks passed", exit 0; takes a few minutes
```

No admin, IIS or CrowdSec needed: the checks run the scripts' functions against stand-ins, including the refusals. `-Lint` installs PSScriptAnalyzer 1.25.0 for the current user if it is missing. Add a case to `tests/check-scripts.ps1` for the behavior you changed.

## Request parsing (`src/logic.cpp`)

Fuzz when you changed how request bytes are read. Needs the AddressSanitizer component of the build tools.

```bash
./tests/fuzz/fuzz.cmd; echo "exit $?"   # "Fuzz build OK", exit 0
c=$(mktemp -d); cp -r tests/fuzz/corpus "$c/run"
./out/fuzz/fuzz_logic.exe -dict=tests/fuzz/fuzz.dict -max_total_time=60 -timeout=10 "-artifact_prefix=$(cygpath -m "$c")/" "$c/run" 2>"$c/log"; echo "exit $?"; tail -1 "$c/log"   # "Done ... runs", exit 0
```

A crash exits non-zero and leaves `crash-<hash>` in `$c`; pass that file to `fuzz_logic.exe` to reproduce it. Remove `$c` when done.

## What can't be checked locally

- Anything that needs real IIS and CrowdSec: module registration and order, request reading, event log, install and uninstall. `.github/workflows/live-test.yml` covers it on Windows Server 2022 and 2025, on pull requests that change `src/`, `scripts/`, `build.cmd` or the test kit. Read its `Live test result`.
- The port guard on real Windows filters: `check-binary.ps1` skips it outside CI.
- CodeQL (`codeql.yml`) and the secret scan (`secrets` job in `ci.yml`).
- Load, memory growth and latency: `load-test.yml`.

## Report

Finish with `bash scripts/check.sh` (actionlint and shellcheck; no output and exit 0 on success). It does not build or test the module. Give the commands with their real output and exit codes, and name what wasn't run.
