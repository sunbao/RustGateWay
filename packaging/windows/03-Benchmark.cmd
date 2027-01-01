@echo off
setlocal
title RustGateway - Loopback benchmark
echo Synthetic loopback only. Run on an idle desktop.
echo Checking the review engine and the full local entry separately.
"%~dp0RustGateway.exe" bench
set "result=%ERRORLEVEL%"
if not "%result%"=="0" echo FAILED - Do not use partial results.
if /i not "%~1"=="--no-pause" pause
exit /b %result%
