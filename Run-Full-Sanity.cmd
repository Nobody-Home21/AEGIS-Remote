@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if errorlevel 1 (
  echo ERROR: Failed to open AEGIS source directory.
  exit /b 1
)
echo AEGIS M67 - Full native Rust + WASM + Hub sanity validation
if exist "Cargo.lock" (
  echo Cargo.lock: present - human dependency review still required.
) else (
  echo STOP: Extract a fresh M67 package to restore Cargo.lock.
  echo Run-UI-Quality.cmd can generate an UNREVIEWED development lock only.
  exit /b 2
)
where py.exe >nul 2>nul
if not errorlevel 1 (
  py -3 -B "%~dp0tools\release_sanity.py" --mode full %*
) else (
  where python.exe >nul 2>nul
  if errorlevel 1 (
    echo ERROR: Python 3.11+ required for machine-readable consolidated audit.
    exit /b 1
  )
  python.exe -B "%~dp0tools\release_sanity.py" --mode full %*
)
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" echo SANITY DID NOT PASS ALL REQUIRED NATIVE GATES - REVIEW dist\audit-evidence.
if "%RESULT%"=="0" echo Engineering G0 evidence collected; G1-G7 remain NOT ACCEPTED and production NO-GO.
exit /b %RESULT%
