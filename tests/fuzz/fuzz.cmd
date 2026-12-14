@echo off
rem Builds the libFuzzer + ASan harness for src\logic.cpp (x64 only). Output: out\fuzz\fuzz_logic.exe.
rem Run: out\fuzz\fuzz_logic.exe -dict=tests\fuzz\fuzz.dict -max_total_time=60 -timeout=10 <copy of tests\fuzz\corpus>
setlocal
for %%r in ("%~dp0..\..") do set ROOT=%%~fr\
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSDIR=%%i
if not defined VSDIR (echo Visual Studio C++ build tools not found & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" x64 >nul || exit /b 1
set OUT=%ROOT%out\fuzz
if not exist "%OUT%\obj" mkdir "%OUT%\obj"
cl /nologo /fsanitize=address /fsanitize=fuzzer /Zi /O1 /MT /EHsc /W4 /WX /std:c++17 /Fo"%OUT%\obj\\" /Fd"%OUT%\obj\\" "%ROOT%tests\fuzz\fuzz_logic.cpp" "%ROOT%src\logic.cpp" /Fe"%OUT%\fuzz_logic.exe" || exit /b 1
rem The MSVC ASan runtime is a DLL: copy it next to the exe so it runs outside a VS prompt.
for %%d in (clang_rt.asan_dynamic-x86_64.dll) do copy /y "%%~$PATH:d" "%OUT%\" >nul || (echo %%d not found on PATH & exit /b 1)
echo Fuzz build OK: %OUT%\fuzz_logic.exe
