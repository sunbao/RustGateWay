@echo off
setlocal
title RustGateway - Codex CLI isolated check
echo Synthetic conversations with a temporary empty home and local provider.
echo The installed Codex CLI may retry a blocked request. Please wait.
"%~dp0RustGateway.exe" verify-codex
set "result=%ERRORLEVEL%"
if not "%result%"=="0" echo FAILED - Requires one compatible local Codex CLI under OpenAI\Codex\bin.
if /i not "%~1"=="--no-pause" pause
exit /b %result%
