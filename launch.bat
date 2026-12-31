@echo off
title Pre-action Guard Server
cd /d "%~dp0"

set "PY=C:\Users\A\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
if not exist "%PY%" set "PY=python"

for /f "tokens=5" %%a in ('netstat -ano ^| findstr :8765 ^| findstr LISTENING') do taskkill /f /pid %%a >nul 2>&1

echo Starting Pre-action Guard ...
ping -n 4 127.0.0.1 >nul
start "" http://127.0.0.1:8765/
"%PY%" -m pre_action_guard.webapp
echo.
echo Server stopped. Close this window.
pause
