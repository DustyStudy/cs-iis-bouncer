@echo off
rem Builds x64 and x86 DLLs (static CRT) and runs the unit tests. Output: out\x64, out\x86.
rem build.cmd x64 or build.cmd x86 builds and tests only that one, so the two can run at the same time.
setlocal
set ARCHS=x64 x86
if not "%~1"=="" (
  set ARCHS=%~1
  if not "%~1"=="x64" if not "%~1"=="x86" (echo Usage: build.cmd [x64 ^| x86] & exit /b 1)
)
set ROOT=%~dp0
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSDIR=%%i
if not defined VSDIR (echo Visual Studio C++ build tools not found & exit /b 1)
for %%a in (%ARCHS%) do call :build %%a || exit /b 1
echo Build OK
exit /b 0

:build
setlocal
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %1 >nul || exit /b 1
rem cl adds the options in CL and _CL_ to every compile, and link those in LINK and _LINK_, so inherited values could switch off the hardening below.
set "CL="
set "_CL_="
set "LINK="
set "_LINK_="
set OUT=%ROOT%out\%1
if not exist "%OUT%\obj" mkdir "%OUT%\obj"
rem _WIN32_WINNT 0x0603 = Windows 8.1 / Server 2012 R2: no newer Windows APIs get used by accident.
rem Hardening (checked by tests\check-binary.ps1): CFG, Spectre v1 mitigation, SDL checks; on x64 also
rem EH continuation metadata, high-entropy ASLR and CET shadow-stack compatibility (x64-only features).
set CFLAGS=/nologo /O2 /MT /EHsc /W4 /WX /std:c++17 /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0603 /GS /sdl /guard:cf /Qspectre /Fo"%OUT%\obj\\"
set LFLAGS=/DYNAMICBASE /NXCOMPAT /GUARD:CF
if "%1"=="x64" (
  set CFLAGS=%CFLAGS% /guard:ehcont
  set LFLAGS=%LFLAGS% /HIGHENTROPYVA /CETCOMPAT /guard:ehcont
)
rem Explicit /SAFESEH makes the x86 link fail instead of silently dropping the SafeSEH table.
if "%1"=="x86" set LFLAGS=%LFLAGS% /SAFESEH
rc /nologo /fo "%OUT%\obj\version.res" "%ROOT%src\version.rc" || exit /b 1
rem For the SBOM (scripts\make-sbom.ps1): the toolset and SDK this build really used.
>"%OUT%\obj\toolchain.txt" echo %VCToolsVersion% %WindowsSDKVersion%
rem fwpuclnt.dll (port_guard.cpp) is delay-loaded: only install.ps1 needs it, so no worker process loads it.
cl %CFLAGS% /LD "%ROOT%src\module.cpp" "%ROOT%src\logic.cpp" "%ROOT%src\appsec_client.cpp" "%ROOT%src\port_guard.cpp" "%OUT%\obj\version.res" /Fe"%OUT%\crowdsec-iis-bouncer.dll" /link /DEF:"%ROOT%src\module.def" %LFLAGS% /DELAYLOAD:fwpuclnt.dll delayimp.lib winhttp.lib ws2_32.lib advapi32.lib || exit /b 1
cl %CFLAGS% "%ROOT%tests\test_logic.cpp" "%ROOT%src\logic.cpp" /Fe"%OUT%\test_logic.exe" || exit /b 1
echo [%1] unit tests:
"%OUT%\test_logic.exe" || exit /b 1
cl %CFLAGS% "%ROOT%tests\test_appsec.cpp" "%ROOT%src\appsec_client.cpp" "%ROOT%src\logic.cpp" /Fe"%OUT%\test_appsec.exe" /link winhttp.lib ws2_32.lib || exit /b 1
echo [%1] AppSec client tests (local stand-ins: slow, stuck, refused, unreachable):
"%OUT%\test_appsec.exe" || exit /b 1
endlocal & exit /b 0
