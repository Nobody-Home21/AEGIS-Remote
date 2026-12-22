@echo off
setlocal
cd /d "%~dp0"
echo ===========================================================
echo AEGIS M23 - EXPERIMENTAL ISOLATED ATTENDED LAN LAB ONLY
echo This does NOT install an AEGIS service or enable access.
echo Use ONLY disposable Windows VMs on an isolated test VLAN.
echo ===========================================================
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\installer\Build-Attended-Lab.ps1" -ConfirmIsolatedPrivateLab -GenerateDevelopmentLockfile -ApplyFormatting -Strict
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" echo AEGIS attended lab build FAILED with exit %RC%
if "%RC%"=="0" echo AEGIS research bundle under dist\AEGIS-M23-Isolated-Attended-Lab.zip
pause
exit /b %RC%
