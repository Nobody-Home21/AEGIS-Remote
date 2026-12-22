@echo off
setlocal EnableExtensions EnableDelayedExpansion
pushd "%~dp0" || (echo ERROR: Cannot enter the AEGIS source directory. & exit /b 1)
if not exist "Cargo.toml" (
  echo ERROR: Place this repair launcher beside Cargo.toml at the extracted AEGIS M28 project root.
  popd
  exit /b 1
)
where py.exe >nul 2>&1
if not errorlevel 1 (
  py.exe -3 -B "Repair-M28-HF3-UI-Clippy.py" %*
  set "result=!ERRORLEVEL!"
  popd
  exit /b !result!
)
where python.exe >nul 2>&1
if not errorlevel 1 (
  python.exe -B "Repair-M28-HF3-UI-Clippy.py" %*
  set "result=!ERRORLEVEL!"
  popd
  exit /b !result!
)
echo ERROR: Python 3 is required for this narrow repair. Native Rust builds still require Cargo.
popd
exit /b 1
