@echo off
setlocal
cd /d "%~dp0"
echo Starting RansomGuard AI Client Setup...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_client.ps1"
echo.
pause
