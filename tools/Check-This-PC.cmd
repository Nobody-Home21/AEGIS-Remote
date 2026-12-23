@echo off
setlocal
set "PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not exist "%PWSH%" (
  echo PowerShell 7.2 or later is needed for package verification.
  echo You can also run Test this PC directly in AEGIS after verifying the ZIP.
  pause
  exit /b 1
)
"%PWSH%" -NoLogo -NoProfile -File "%~dp0Check-This-PC.ps1" -Root "%~dp0." -OfferReport
set "code=%ERRORLEVEL%"
if not "%code%"=="0" echo Check stopped. Read the message above before proceeding.
pause
exit /b %code%
