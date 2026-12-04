@echo off
setlocal
cd /d "%~dp0"
echo Stopping RansomGuard AI Services...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\stop_all.ps1"
echo.
pause
