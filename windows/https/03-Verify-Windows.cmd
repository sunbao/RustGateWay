@echo off
setlocal
title RustGateway - Local verification
pushd "%~dp0"
if errorlevel 1 exit /b 1
echo Read-only Windows diagnostics. No driver or filter installation.
"bin\WorkBuddy-Local.exe" check
if errorlevel 1 goto failed
"bin\WorkBuddy-Local.exe" verify-source
if errorlevel 1 goto failed
"bin\WorkBuddy-Local.exe" verify-foreign
if errorlevel 1 goto failed
"bin\WorkBuddy-Local.exe" verify
if errorlevel 1 goto failed
echo.
echo PASS - local check only. Agent model traffic is not protected by this test.
set "result=0"
goto done
:failed
echo.
echo INCOMPLETE - see README.txt. This session has not established protection.
set "result=1"
:done
popd
if /i not "%~1"=="--no-pause" pause
exit /b %result%
