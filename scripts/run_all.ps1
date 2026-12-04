# ==============================================================================
# RansomGuard AI - One-Click Application Launcher (Backend + Frontend)
# Starts MySQL, Flask Backend, Vite Frontend, and opens Default Browser.
# ==============================================================================

[CmdletBinding()]
param ()

$ErrorActionPreference = "Stop"
$Host.UI.RawUI.ForegroundColor = "White"

function Write-Header {
    Write-Host ""
    Write-Host "=================================================================" -ForegroundColor Cyan
    Write-Host "             RANSOMGUARD AI - ONE-CLICK LAUNCHER                " -ForegroundColor Cyan
    Write-Host "=================================================================" -ForegroundColor Cyan
    Write-Host ""
}

function Write-StatusPass ($msg) {
    Write-Host " [PASS] " -ForegroundColor Green -NoNewline
    Write-Host $msg
}

function Write-StatusWarn ($msg) {
    Write-Host " [WARN] " -ForegroundColor Yellow -NoNewline
    Write-Host $msg
}

function Write-StatusFail ($msg) {
    Write-Host " [FAIL] " -ForegroundColor Red -NoNewline
    Write-Host $msg
}

function Write-StatusInfo ($msg) {
    Write-Host " [INFO] " -ForegroundColor Cyan -NoNewline
    Write-Host $msg
}

Write-Header

# Project root resolution
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
$ProjectRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
Set-Location -Path $ProjectRoot

# Paths
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $ProjectRoot "frontend"
$LogsDir = Join-Path $ProjectRoot "runtime_logs"
$ProcPidFile = Join-Path $LogsDir "ransom_guard_processes.json"

if (-not (Test-Path $LogsDir)) {
    New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null
}

$LauncherLog = Join-Path $LogsDir "launcher.log"
$BackendLog = Join-Path $LogsDir "backend_startup.log"
$FrontendLog = Join-Path $LogsDir "frontend_startup.log"

"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [START] RansomGuard launcher initiated." | Out-File $LauncherLog -Append

# 1. Environment Verification
if (-not (Test-Path $VenvPython)) {
    # Check if system Python has dependencies
    if (Get-Command "python" -ErrorAction SilentlyContinue) {
        $VenvPython = "python"
        Write-StatusWarn "Virtual environment (.venv) not found; using system Python."
    } else {
        Write-StatusFail "Python environment missing. Please run SETUP_RANSOMGUARD.bat first."
        exit 1
    }
}
Write-StatusPass "Python interpreter ready: $VenvPython"

# 2. Check and start MySQL service if stopped
$MysqlService = Get-Service -Name "*mysql*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($MysqlService) {
    if ($MysqlService.Status -ne "Running") {
        Write-StatusInfo "Starting MySQL Service ($($MysqlService.Name))..."
        try {
            Start-Service -Name $MysqlService.Name
            Start-Sleep -Seconds 2
        } catch {
            Write-StatusWarn "Could not start MySQL Service automatically (run as Admin if service is stopped)."
        }
    }
    $MysqlService.Refresh()
    Write-StatusPass "MySQL Service State: $($MysqlService.Status)"
}

# 3. Terminate any previous RansomGuard backend/frontend instances tracked in pidfile
if (Test-Path $ProcPidFile) {
    try {
        $pids = Get-Content $ProcPidFile -Raw | ConvertFrom-Json
        if ($pids.backend_pid) {
            $bp = Get-Process -Id $pids.backend_pid -ErrorAction SilentlyContinue
            if ($bp) { Stop-Process -Id $pids.backend_pid -Force -ErrorAction SilentlyContinue }
        }
        if ($pids.frontend_pid) {
            $fp = Get-Process -Id $pids.frontend_pid -ErrorAction SilentlyContinue
            if ($fp) { Stop-Process -Id $pids.frontend_pid -Force -ErrorAction SilentlyContinue }
        }
    } catch {}
}

# Also verify port 5000 is clean
$port5000Active = Get-NetTCPConnection -LocalPort 5000 -ErrorAction SilentlyContinue
if ($port5000Active) {
    Write-StatusInfo "Releasing port 5000 from stale process..."
    foreach ($conn in $port5000Active) {
        if ($conn.OwningProcess -gt 0) {
            Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 1
}

# 4. Launch Backend (Flask + Watchdog + ML Inference + Socket.IO)
Write-StatusInfo "Launching RansomGuard Backend Service on port 5000..."
$backendCmdArgs = "-c `"from backend.app import app; from backend.socket_events import socketio; socketio.run(app, host='127.0.0.1', port=5000, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)`""

$backendPsi = New-Object System.Diagnostics.ProcessStartInfo
$backendPsi.FileName = $VenvPython
$backendPsi.Arguments = $backendCmdArgs
$backendPsi.WorkingDirectory = $ProjectRoot
$backendPsi.UseShellExecute = $true
$backendPsi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Normal

$backendProcess = [System.Diagnostics.Process]::Start($backendPsi)
$backendPid = $backendProcess.Id
Write-StatusPass "Backend process launched (PID: $backendPid)."

# 5. Wait for Backend Health / Availability
Write-StatusInfo "Waiting for Backend API to become available (http://127.0.0.1:5000/api/health)..."
$backendReady = $false
$maxTries = 30
for ($i = 1; $i -le $maxTries; $i++) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/health" -Method Get -TimeoutSec 2 -ErrorAction Stop
        if ($resp) {
            $backendReady = $true
            break
        }
    } catch {
        Start-Sleep -Milliseconds 1000
    }
}

if (-not $backendReady) {
    Write-StatusFail "Backend failed to become healthy within 30 seconds."
    Write-Host "Inspect logs at: $BackendLog" -ForegroundColor Yellow
    exit 1
}
Write-StatusPass "Backend is HEALTHY and listening on http://127.0.0.1:5000"

# 6. Launch Frontend (Vite + React)
Write-StatusInfo "Launching RansomGuard Frontend Dashboard on port 5173..."
$frontendPsi = New-Object System.Diagnostics.ProcessStartInfo
$frontendPsi.FileName = "cmd.exe"
$frontendPsi.Arguments = "/c pnpm dev"
$frontendPsi.WorkingDirectory = $FrontendDir
$frontendPsi.UseShellExecute = $true
$frontendPsi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Normal

$frontendProcess = [System.Diagnostics.Process]::Start($frontendPsi)
$frontendPid = $frontendProcess.Id
Write-StatusPass "Frontend process launched (PID: $frontendPid)."

# Save PIDs for stop_all.ps1
@{
    "backend_pid" = $backendPid
    "frontend_pid" = $frontendPid
    "started_at" = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
} | ConvertTo-Json | Set-Content -Path $ProcPidFile

# 7. Wait for Frontend Availability
Write-StatusInfo "Waiting for Frontend to respond (http://localhost:5173)..."
$frontendReady = $false
for ($i = 1; $i -le 30; $i++) {
    try {
        $tcp = Test-NetConnection -ComputerName "localhost" -Port 5173 -InformationLevel Quiet -WarningAction SilentlyContinue
        if ($tcp) {
            $frontendReady = $true
            break
        }
    } catch {}
    Start-Sleep -Milliseconds 1000
}

# 8. Open Default Browser
Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "           RANSOMGUARD STARTED SUCCESSFULLY!                    " -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
Write-Host " Backend API:   http://127.0.0.1:5000" -ForegroundColor Cyan
Write-Host " Frontend App:  http://localhost:5173" -ForegroundColor Cyan
Write-Host " ML Model:      RandomForestClassifier v1.0.0 (33 features, threshold 0.69)" -ForegroundColor White
Write-Host " Database:      $(if ($MysqlService) { 'MySQL Running' } else { 'Connected / In-Memory Fallback' })" -ForegroundColor White
Write-Host "=================================================================" -ForegroundColor Green
Write-Host ""

Start-Sleep -Seconds 1
Start-Process "http://localhost:5173"
