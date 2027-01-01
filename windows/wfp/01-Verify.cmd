@echo off
setlocal
title RustGateway - WorkBuddy - Read only
pushd "%~dp0"
if errorlevel 1 exit /b 1
if not exist "bin\workbuddy-wfp.exe" goto missing
if not exist "bin\wfp-host-tests.exe" goto missing
echo [A] Local Windows checks. No live redirection.
"bin\workbuddy-wfp.exe"
if errorlevel 1 goto failed
echo.
echo [B] Offline WFP callback tests. Simulated kernel services.
"bin\wfp-host-tests.exe" --quiet --test-threads=1
if errorlevel 1 goto failed
echo.
echo Checks finished. No driver was installed. Live interception is NOT verified.
set "result=0"
goto done
:missing
echo Please extract the full archive including the bin directory.
:failed
echo Verification failed. This is not a protection session.
set "result=1"
:done
popd
if /i not "%~1"=="--no-pause" pause
exit /b %result%
