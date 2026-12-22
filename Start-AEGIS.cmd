@echo off
setlocal EnableExtensions DisableDelayedExpansion
where.exe py.exe >nul 2>nul
if errorlevel 1 goto :python
py.exe -3.12 -c "import sys" >nul 2>nul
if errorlevel 1 goto :defaultpy
py.exe -3.12 -I -B "%~dp0assist\bootstrap.py" %*
goto :finished
:defaultpy
py.exe -3 -I -B "%~dp0assist\bootstrap.py" %*
goto :finished
:python
python.exe -I -B "%~dp0assist\bootstrap.py" %*
:finished
set "rc=%ERRORLEVEL%"
if not "%rc%"=="0" (
  echo AEGIS stopped. Check the error above and verify Python 3.12 with Tk is available.
  pause
)
exit /b %rc%
