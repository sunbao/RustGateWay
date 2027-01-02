@echo off
setlocal EnableExtensions DisableDelayedExpansion
title RustGateway - Isolated checks
echo RustGateway ^| Windows x64 ^| Synthetic loopback only
echo This is an isolated test. Device-level model protection is NOT active.
echo No installed model application is invoked.
set "RUSTGATEWAY_TEST_REPLACED_LISTENER="
set "RUSTGATEWAY_FIXTURE_TOOL_CHILD="
set "RUSTGATEWAY_SYNTHETIC_PEER="
set "RUSTGATEWAY_TEST_CODEX="
set "RUSTGATEWAY_INTERRUPTED_FIXTURE="
set "RUSTGATEWAY_CHECK_LOCAL_OCR=1"
set "RUST_BACKTRACE=0"
set "tool=%~dp0GatewayChecks.exe"
set "peerunit=%~dp0PeerUnitChecks.exe"
set "peerintegration=%~dp0PeerIntegrationChecks.exe"
set "direct=gateway::serve::tests::content::preupload::storage::an_out_of_gateway_put_before_send_is_a_first_hop_protection_failure"
set "shared=gateway::serve::tests::steering::a_shared_tls_connection_is_an_uncovered_control_for_a_gateway_alone"
set "context=gateway::serve::tests::steering::automatic_project_rules_and_compressed_history_on_a_shared_path"
if not exist "%tool%" goto fail
if not exist "%peerunit%" goto fail
if not exist "%peerintegration%" goto fail
if not exist "%~dp0ocr\onnxruntime.dll" goto fail
if not exist "%~dp0ocr\ch_PP-OCRv4_rec_infer.onnx" goto fail
set "temp=%~dp0scratch"
set "tmp=%temp%"
if not exist "%temp%\" mkdir "%temp%"
if not exist "%temp%\" goto fail
set "log=%temp%\check-%RANDOM%-%RANDOM%.log"
if exist "%log%" goto fail

echo.
echo 1/6  Windows peer identity unit tests
"%peerunit%" --test-threads=1 --quiet > "%log%" 2>&1
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /B /L /C:"test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;" "%log%"
if errorlevel 1 goto diagnostic

echo.
echo 2/6  Windows peer identity integration tests
"%peerintegration%" --test-threads=1 --quiet > "%log%" 2>&1
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /B /L /C:"test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;" "%log%"
if errorlevel 1 goto diagnostic

echo.
echo 3/6  Local gateway, identity, recipe, forwarding and rejection
"%tool%" "gateway::" --test-threads=4 --skip "::steering::" --skip "%direct%" --quiet > "%log%" 2>&1
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"test result: ok. 248 passed; 0 failed; 4 ignored; 0 measured; 4 filtered out;" "%log%"
if errorlevel 1 goto diagnostic
echo      Includes old replies after a failure and a gateway child process exit.
echo      Includes first-hop batch refusals, chunks and recipient checks.
echo      Includes draft snapshots, unverified increments and policy loss.
echo      Includes cancellation, caller loss and stale denial evidence.
echo      Includes separate model and storage entries, and withdrawal before TLS replies.
echo      Includes idle checks, application changes and late replies across evidence periods.
echo      Includes per-route configuration faults and zero-byte upstream failures.
echo      Includes simulated login changes during upload and streamed replies.
echo      Includes private unread receipts, caller checks during capture and worker loss.
echo      Desktop windows and real account switching are outside this script.
echo      The Files adapter is available only in these isolated tests.
echo      Two timing tests are separate. OCR and corpus follow below.

echo.
echo 4/6  Offline OCR, retained history, mixed requests and Word header image
"%tool%" --ignored --exact gateway::serve::tests::content::offline_ocr_checks_pasted_images_word_headers_and_retained_history_over_tls --test-threads=1 > "%log%" 2>&1
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"test result: ok. 1 passed; 0 failed" "%log%"
if errorlevel 1 goto diagnostic

echo.
echo 5/6  Five families of synthetic input, history and tool output
"%tool%" --ignored --exact gateway::serve::tests::content::corpus::tls_corpus_five_families_one_hundred_pairs_each --nocapture --test-threads=1 > "%log%" 2>&1
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"test result: ok. 1 passed; 0 failed" "%log%"
if errorlevel 1 goto diagnostic
echo      500 risk requests denied with zero upstream connections.
echo      500 controls delivered once with matching body and credential.

echo.
echo 6/6  Independent shared TLS paths and storage ^(expected protection failures^)
"%tool%" --exact "%shared%" "%context%" "%direct%" --nocapture --test-threads=1 > "%log%" 2>&1
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"test result: ok. 3 passed; 0 failed" "%log%" > nul
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"protection=FAIL uncovered" "%log%"
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"protection=FAIL automatic_context_bytes" "%log%"
if errorlevel 1 goto diagnostic
"%SystemRoot%\System32\findstr.exe" /L /C:"PROTECTION_FAILURE before_send" "%log%"
if errorlevel 1 goto diagnostic
echo      12 synthetic model submissions reached a shared TLS receiver without review.
echo      Separately, 6 automatic project and history inputs reached a shared path.
echo      A pre-send upload reached storage even though the model endpoint got zero bytes.
echo      Ordinary login, query and sync controls completed.
echo.
echo Local gateway and peer identity checks passed. Full protection FAILED ^(AC-007, AC-009, AC-081, NFR-005^).
echo NOT DEPLOYABLE. Only synthetic loopback tests were run.
set "result=2"
goto done

:diagnostic
echo Check evidence is incomplete. Only the test summary follows.
"%SystemRoot%\System32\findstr.exe" /B /L /C:"test result:" "%log%"
:fail
echo FAILED - Do not interpret incomplete results as protection.
set "result=1"
:done
if /i not "%~1"=="--no-pause" pause
exit /b %result%
