# ARGUS Unified Launcher — Starts Backend (Flask + Socket.IO) and Frontend (Vite)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$PythonExe = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment not found at $PythonExe. Create it first with 'python -m venv .venv'."
    exit 1
}

$FrontendDir = Join-Path $Root "frontend"
if (-not (Test-Path (Join-Path $FrontendDir "node_modules\typescript"))) {
    Write-Host "[ARGUS] Installing frontend dependencies (pnpm install)..." -ForegroundColor Yellow
    pnpm --dir $FrontendDir install
}

Write-Host "[ARGUS] Starting Flask Backend on http://127.0.0.1:5000 ..." -ForegroundColor Cyan
$BackendProc = Start-Process -FilePath $PythonExe `
    -ArgumentList "-m", "backend.app" `
    -WorkingDirectory $Root `
    -PassThru

Write-Host "[ARGUS] Starting Agent Worker (Stages 3-8) ..." -ForegroundColor Cyan
$WorkerProc = Start-Process -FilePath $PythonExe `
    -ArgumentList "-m", "backend.agent_worker" `
    -WorkingDirectory $Root `
    -PassThru

Write-Host "[ARGUS] Starting Vite Frontend on http://localhost:5173 (and /argus) ..." -ForegroundColor Cyan
$FrontendProc = Start-Process -FilePath "cmd.exe" `
    -ArgumentList "/c", "pnpm --dir `"$FrontendDir`" dev" `
    -WorkingDirectory $Root `
    -PassThru

Write-Host ""
Write-Host "==================================================" -ForegroundColor Green
Write-Host "  ARGUS is running!" -ForegroundColor Green
Write-Host "  Backend API : http://127.0.0.1:5000/api/health" -ForegroundColor White
Write-Host "  Frontend UI : http://localhost:5173" -ForegroundColor White
Write-Host "  ARGUS View  : http://localhost:5173/argus" -ForegroundColor White
Write-Host "==================================================" -ForegroundColor Green
Write-Host "Press Ctrl+C or close this window to stop both servers." -ForegroundColor Gray

try {
    Wait-Process -Id $BackendProc.Id, $FrontendProc.Id, $WorkerProc.Id
} finally {
    foreach ($p in @($BackendProc, $FrontendProc, $WorkerProc)) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host "[ARGUS] Stopped backend and frontend." -ForegroundColor Yellow
}
