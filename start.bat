@echo off
setlocal
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"

where py >nul 2>&1
if %errorlevel%==0 (
  py -3 "%~dp0session_login.py" %*
  if errorlevel 1 pause
  goto :eof
)

where python >nul 2>&1
if %errorlevel%==0 (
  python "%~dp0session_login.py" %*
  if errorlevel 1 pause
  goto :eof
)

echo Python 3 not found. Please install Python 3.
pause
