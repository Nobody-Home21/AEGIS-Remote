@echo off
setlocal
set "SCRIPT=%~dp0AEGIS_M27_HF4_TLS_SOURCE_RECONCILE.py"
if not exist "%SCRIPT%" (
    echo ERROR: AEGIS TLS repair Python source is missing beside this CMD file.
    exit /b 1
)
where py.exe >nul 2>&1
if not errorlevel 1 (
    py -3 -B "%SCRIPT%" --root "%~dp0" %*
    exit /b %ERRORLEVEL%
)
where python.exe >nul 2>&1
if not errorlevel 1 (
    python.exe -B "%SCRIPT%" --root "%~dp0" %*
    exit /b %ERRORLEVEL%
)
echo ERROR: Python 3 was not found. Use AEGIS_M27_TLS_SOURCE_AUDIT.ps1 to diagnose,
echo then extract the verified HF4 complete ZIP into a NEW directory and re-run Cargo.
exit /b 1
