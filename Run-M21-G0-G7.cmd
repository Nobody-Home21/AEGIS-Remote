@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if errorlevel 1 exit /b 2
echo AEGIS M21: native G0 build/security audit, then independent G0-G7 gate assessment.
echo Commercial release remains NO-GO unless externally verified and authorized.
call "%~dp0Run-Full-Sanity.cmd"
set "G0_RESULT=%ERRORLEVEL%"
where py.exe >nul 2>nul
if not errorlevel 1 (
  py -3 "%~dp0tools\m21_gatekeeper.py" --evidence "%~dp0quality\gate-evidence" --output "%~dp0quality\gate-assessment-m21.json"
) else (
  where python.exe >nul 2>nul
  if errorlevel 1 exit /b 2
  python.exe "%~dp0tools\m21_gatekeeper.py" --evidence "%~dp0quality\gate-evidence" --output "%~dp0quality\gate-assessment-m21.json"
)
set "GATES_RESULT=%ERRORLEVEL%"
echo Native G0 result: %G0_RESULT% ; independent acceptance result: %GATES_RESULT%
echo Read quality\gate-assessment-m21.json and quality\audit-evidence logs.
if not "%G0_RESULT%"=="0" exit /b %G0_RESULT%
exit /b %GATES_RESULT%
