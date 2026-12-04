@echo off
setlocal
cd /d "%~dp0"
echo Running RansomGuard AI Installation Verification...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\verify_installation.ps1"
echo.
pause
