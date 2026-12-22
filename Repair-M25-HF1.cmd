@echo off
setlocal
rem Guarded in-place repair: requires Python 3. Preserves Cargo.lock.
where py >nul 2>&1
if not errorlevel 1 goto use_py
where python >nul 2>&1
if not errorlevel 1 goto use_python
echo ERROR: Python 3 not found. Download the complete HF1 source ZIP instead.
exit /b 1
:use_py
py -3 "%~dp0Repair-M25-HF1-StrictClippy.py" --root "%~dp0" %*
exit /b %errorlevel%
:use_python
python "%~dp0Repair-M25-HF1-StrictClippy.py" --root "%~dp0" %*
exit /b %errorlevel%
