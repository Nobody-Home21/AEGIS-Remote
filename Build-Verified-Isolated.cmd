@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
if errorlevel 1 exit /b 2
set "AEGIS_PWSH="
where pwsh.exe >nul 2>&1
if not errorlevel 1 set "AEGIS_PWSH=pwsh.exe"
if not defined AEGIS_PWSH if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "AEGIS_PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined AEGIS_PWSH (
  echo ERROR: PowerShell 7 x64 is required; Windows PowerShell 5.1 is not supported.
  echo Install PowerShell 7 and use pwsh.exe, not powershell.exe.
  exit /b 1
)
if "%~1"=="" (
  "%AEGIS_PWSH%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-Verified-Isolated.ps1" -Component All
) else (
  "%AEGIS_PWSH%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-Verified-Isolated.ps1" %*
)
set "AEGIS_BUILD_EXIT=%ERRORLEVEL%"
if not "%AEGIS_BUILD_EXIT%"=="0" echo ERROR: AEGIS build failed with exit %AEGIS_BUILD_EXIT%.
exit /b %AEGIS_BUILD_EXIT%
