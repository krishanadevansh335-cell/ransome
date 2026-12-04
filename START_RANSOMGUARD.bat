@echo off
setlocal
cd /d "%~dp0"
echo Starting RansomGuard AI Services...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run_all.ps1"
if %ERRORLEVEL% neq 0 (
    echo.
    echo Launcher encountered an error. Press any key to close...
    pause >nul
)
