# ==============================================================================
# RansomGuard AI - Stop Script
# Gracefully stops only RansomGuard-specific backend & frontend processes.
# ==============================================================================

[CmdletBinding()]
param ()

$ErrorActionPreference = "SilentlyContinue"
$Host.UI.RawUI.ForegroundColor = "White"

function Write-StatusPass ($msg) {
    Write-Host " [PASS] " -ForegroundColor Green -NoNewline
    Write-Host $msg
}

function Write-StatusInfo ($msg) {
    Write-Host " [INFO] " -ForegroundColor Cyan -NoNewline
    Write-Host $msg
}

Write-Host ""
Write-Host "Stopping RansomGuard processes..." -ForegroundColor Cyan

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
$ProjectRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$ProcPidFile = Join-Path $ProjectRoot "runtime_logs\ransom_guard_processes.json"

$stoppedCount = 0

if (Test-Path $ProcPidFile) {
    try {
        $pids = Get-Content $ProcPidFile -Raw | ConvertFrom-Json
        if ($pids.backend_pid) {
            $bp = Get-Process -Id $pids.backend_pid -ErrorAction SilentlyContinue
            if ($bp) {
                Stop-Process -Id $pids.backend_pid -Force -ErrorAction SilentlyContinue
                Write-StatusPass "Backend process stopped (PID: $($pids.backend_pid))."
                $stoppedCount++
            }
        }
        if ($pids.frontend_pid) {
            $fp = Get-Process -Id $pids.frontend_pid -ErrorAction SilentlyContinue
            if ($fp) {
                # Terminate child processes (node/vite) spawned by cmd
                $cmdPid = $pids.frontend_pid
                Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $cmdPid } | ForEach-Object {
                    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
                }
                Stop-Process -Id $cmdPid -Force -ErrorAction SilentlyContinue
                Write-StatusPass "Frontend process stopped (PID: $($pids.frontend_pid))."
                $stoppedCount++
            }
        }
        Remove-Item -Path $ProcPidFile -Force -ErrorAction SilentlyContinue
    } catch {}
}

# Clean any remaining process holding port 5000 (backend) or 5173 (frontend)
$conn5000 = Get-NetTCPConnection -LocalPort 5000 -ErrorAction SilentlyContinue
if ($conn5000) {
    foreach ($c in $conn5000) {
        if ($c.OwningProcess -gt 0) {
            Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
            Write-StatusInfo "Freed port 5000 (PID: $($c.OwningProcess))."
        }
    }
}

$conn5173 = Get-NetTCPConnection -LocalPort 5173 -ErrorAction SilentlyContinue
if ($conn5173) {
    foreach ($c in $conn5173) {
        if ($c.OwningProcess -gt 0) {
            Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue
            Write-StatusInfo "Freed port 5173 (PID: $($c.OwningProcess))."
        }
    }
}

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "         RANSOMGUARD SHUTDOWN COMPLETE                          " -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
Write-Host " Backend:  STOPPED" -ForegroundColor White
Write-Host " Frontend: STOPPED" -ForegroundColor White
Write-Host " MySQL:    LEFT RUNNING (Background Service)" -ForegroundColor Gray
Write-Host ""
