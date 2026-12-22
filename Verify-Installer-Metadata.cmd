@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0installer\Build-Windows.ps1" -Edition All -PreflightOnly -Strict
exit /b %ERRORLEVEL%
