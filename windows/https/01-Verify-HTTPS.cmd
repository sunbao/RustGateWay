@echo off
setlocal
title RustGateway - Local verification
pushd "%~dp0"
if errorlevel 1 exit /b 1
echo Private hosts file, HTTPS and WSS. No system configuration changes.
"bin\RustGateway.exe" verify-https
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
