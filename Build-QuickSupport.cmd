@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if errorlevel 1 exit /b 2
where pwsh.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: PowerShell 7 is required for the Rust engineering build.
  exit /b 1
)
REM This uses verified source and an isolated temporary Cargo workspace.
REM Rust formatting runs ONLY inside the staging tree, never in the distribution.
pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-Verified-Isolated.ps1" -Component QuickSupport %*
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" echo ERROR: AEGIS QuickSupport build failed with exit %RESULT%.
exit /b %RESULT%
