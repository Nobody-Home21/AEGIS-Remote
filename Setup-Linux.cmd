@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
if errorlevel 1 exit /b 2
set "AEGIS_PWSH="
where pwsh.exe >nul 2>&1
if not errorlevel 1 set "AEGIS_PWSH=pwsh.exe"
if not defined AEGIS_PWSH if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "AEGIS_PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined AEGIS_PWSH (
  echo ERROR: PowerShell 7 x64 is required. Use pwsh.exe, not powershell.exe.
  exit /b 2
)
"%AEGIS_PWSH%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Setup-Linux.ps1" %*
exit /b %ERRORLEVEL%
