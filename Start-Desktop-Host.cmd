@echo off
setlocal
call "%~dp0Start-AEGIS.cmd" host %*
exit /b %ERRORLEVEL%
