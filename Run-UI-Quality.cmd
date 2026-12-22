@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if errorlevel 1 exit /b 2
echo AEGIS M25: UI compile and strict Clippy preflight (ENGINEERING ONLY)
echo If Cargo.lock is missing, a local UNREVIEWED development lockfile will be generated.
echo Production release validation still requires independent dependency review and G0-G7 acceptance.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Invoke-UI-Quality.ps1" -GenerateDevelopmentLockfile -ApplyFormatting %*
set "CHECK_EXIT=%ERRORLEVEL%"
if not "%CHECK_EXIT%"=="0" echo ERROR: UI quality failed with exit %CHECK_EXIT%.
exit /b %CHECK_EXIT%
