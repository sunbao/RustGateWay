@echo off
setlocal
title RustGateway - Local verification
echo Synthetic data only. No system traffic is redirected.
echo The popup check briefly opens a card at the bottom right.
if not exist "%~dp0ocr\onnxruntime.dll" goto missing
if not exist "%~dp0ocr\ch_PP-OCRv4_rec_infer.onnx" goto missing
"%~dp0RustGateway.exe" verify --desktop
set "result=%ERRORLEVEL%"
goto done
:missing
echo FAILED - Extract the full folder including the ocr subfolder.
set "result=1"
:done
if not "%result%"=="0" echo FAILED - Do not count this run as a pass.
if /i not "%~1"=="--no-pause" pause
exit /b %result%
