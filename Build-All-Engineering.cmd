@echo off
setlocal EnableExtensions
cd /d "%~dp0"
where pwsh.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: PowerShell 7 is required for the complete AEGIS engineering build.
  exit /b 1
)
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-All-Engineering.ps1" %*
exit /b %ERRORLEVEL%
