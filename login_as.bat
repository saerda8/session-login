@echo off
setlocal
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"

where py >nul 2>&1
if %errorlevel%==0 (
  py -3 "%~dp0session_login.py" --pick
  goto :end
)

where python >nul 2>&1
if %errorlevel%==0 (
  python "%~dp0session_login.py" --pick
  goto :end
)

echo Python 3 not found. Please install Python 3.

:end
pause
