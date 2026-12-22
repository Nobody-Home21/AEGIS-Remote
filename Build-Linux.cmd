@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
if errorlevel 1 exit /b 2
call "%~dp0Build-Verified-Isolated.cmd" -Component Linux %*
exit /b %ERRORLEVEL%
