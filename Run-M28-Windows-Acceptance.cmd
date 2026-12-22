@echo off
setlocal EnableExtensions
cd /d "%~dp0"
where pwsh.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: PowerShell 7 is required for Windows acceptance reporting.
  exit /b 1
)
if "%~1"=="" (
  echo Usage: Run-M28-Windows-Acceptance.cmd -Role Host ^| Full [-ClientConfig path]
  exit /b 2
)
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Invoke-M28-TwoPC-Acceptance.ps1" %*
exit /b %ERRORLEVEL%
