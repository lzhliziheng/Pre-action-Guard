@echo off
setlocal
title Pre-action Guard - Demo Server

cd /d "%~dp0"

rem ---------------------------------------------------------------
rem  Resolve a Python 3.10+ interpreter
rem  1) project-local virtualenv  .venv\Scripts\python.exe
rem  2) system PATH
rem ---------------------------------------------------------------
set "PY="
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
if not defined PY (
    for /f "delims=" %%i in ('where python 2^>nul') do (
        if not defined PY set "PY=%%i"
    )
)
if not defined PY (
    echo [Pre-action Guard] Python 3.10+ was not found.
    echo Install it from python.org, add it to PATH, then re-run this file.
    pause
    exit /b 1
)

echo [Pre-action Guard] Using interpreter: %PY%

rem ---------------------------------------------------------------
rem  Release port 8765 if a previous demo instance is still running
rem ---------------------------------------------------------------
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8765" ^| findstr "LISTENING"') do (
    taskkill /f /pid %%a >nul 2>&1
)

echo.
echo   Pre-action Guard demo  ->  http://127.0.0.1:8765/
echo   Press Ctrl+C to stop.
echo.

rem  Open the browser shortly after the server starts booting
start "" /min cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8765/"

"%PY%" -m pre_action_guard.webapp

echo.
echo [Pre-action Guard] Server stopped.
pause
