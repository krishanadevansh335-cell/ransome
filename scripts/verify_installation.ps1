# ==============================================================================
# RansomGuard AI - Environment & Installation Diagnostic Verifier
# Non-destructive test of Python, Node, MySQL, ML Artifacts, API & Ports.
# ==============================================================================

[CmdletBinding()]
param ()

$ErrorActionPreference = "Continue"
$Host.UI.RawUI.ForegroundColor = "White"

function Write-Header {
    Write-Host ""
    Write-Host "=================================================================" -ForegroundColor Cyan
    Write-Host "         RANSOMGUARD AI - INSTALLATION VERIFIER                 " -ForegroundColor Cyan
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

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
$ProjectRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
Set-Location -Path $ProjectRoot

$allPassed = $true
$failedChecks = @()

# 1. Check Python & Virtual Environment
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (Test-Path $VenvPython) {
    $pyVer = & $VenvPython --version 2>&1
    Write-StatusPass "Virtual Environment Python ($VenvPython): $pyVer"
} elseif (Get-Command "python" -ErrorAction SilentlyContinue) {
    $VenvPython = "python"
    $pyVer = python --version 2>&1
    Write-StatusWarn "Virtual Environment not found; system Python available: $pyVer"
} else {
    Write-StatusFail "Python interpreter not found."
    $allPassed = $false
    $failedChecks += "Python Interpreter"
}

# 2. Check ML Artifacts & Feature Order
$ModelFile = Join-Path $ProjectRoot "ml_model\models\layer3_model.joblib"
$MetaFile = Join-Path $ProjectRoot "ml_model\models\layer3_metadata.json"
$PipelineFile = Join-Path $ProjectRoot "ml_model\processed\layer3_prepared\preprocessing_pipeline.joblib"

if ((Test-Path $ModelFile) -and (Test-Path $MetaFile) -and (Test-Path $PipelineFile)) {
    $mlCheckScript = @"
import json, joblib, sys, os
root = r'$ProjectRoot'
sys.path.insert(0, root)
sys.path.insert(0, os.path.join(root, 'ml_model'))
from feature_extraction.feature_schema import FEATURE_NAMES

meta = json.load(open(os.path.join(root, 'ml_model', 'models', 'layer3_metadata.json'), 'r'))
model = joblib.load(os.path.join(root, 'ml_model', 'models', 'layer3_model.joblib'))
pipe = joblib.load(os.path.join(root, 'ml_model', 'processed', 'layer3_prepared', 'preprocessing_pipeline.joblib'))

assert len(FEATURE_NAMES) == 33
model_type = meta.get('model', {}).get('type', '')
threshold = float(meta.get('decision', {}).get('threshold', 0))
assert model_type == 'RandomForestClassifier'
assert abs(threshold - 0.69) < 0.001
assert getattr(model, 'n_estimators', 0) == 500
print('ML_VERIFIED')
"@
    $res = $mlCheckScript | & $VenvPython - 2>&1
    if ($res -match "ML_VERIFIED") {
        Write-StatusPass "ML Model & Preprocessing Pipeline: RandomForestClassifier 1.0.0 (33 features, threshold 0.69)"
    } else {
        Write-StatusFail "ML Model verification failed: $res"
        $allPassed = $false
        $failedChecks += "ML Model Integrity"
    }
} else {
    Write-StatusFail "One or more ML artifacts missing in ml_model/."
    $allPassed = $false
    $failedChecks += "ML Artifact Files"
}

# 3. Check Backend Module Compilation
$compRes = & $VenvPython -m py_compile "$ProjectRoot\backend\app.py" "$ProjectRoot\backend\monitor.py" "$ProjectRoot\backend\predict.py" "$ProjectRoot\backend\socket_events.py" "$ProjectRoot\backend\report_generator.py" 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-StatusPass "Backend Python Modules syntax & compilation: 0 errors."
} else {
    Write-StatusFail "Backend Python compilation failed: $compRes"
    $allPassed = $false
    $failedChecks += "Backend Compilation"
}

# 4. Check Node.js & pnpm
if (Get-Command "node" -ErrorAction SilentlyContinue) {
    $nVer = node --version
    Write-StatusPass "Node.js: $nVer"
} else {
    Write-StatusFail "Node.js not installed."
    $allPassed = $false
    $failedChecks += "Node.js"
}

if (Get-Command "pnpm" -ErrorAction SilentlyContinue) {
    $pVer = pnpm --version
    Write-StatusPass "pnpm Package Manager: $pVer"
} else {
    Write-StatusFail "pnpm not installed."
    $allPassed = $false
    $failedChecks += "pnpm"
}

# 5. Check Frontend node_modules & TypeScript
$FrontendDir = Join-Path $ProjectRoot "frontend"
if (Test-Path (Join-Path $FrontendDir "node_modules")) {
    Push-Location $FrontendDir
    $tsCheck = pnpm check 2>&1
    Pop-Location
    if ($LASTEXITCODE -eq 0) {
        Write-StatusPass "Frontend TypeScript compilation (pnpm check): 0 errors."
    } else {
        Write-StatusFail "Frontend TypeScript check reported errors: $tsCheck"
        $allPassed = $false
        $failedChecks += "Frontend TypeScript"
    }
} else {
    Write-StatusFail "Frontend node_modules missing. Run SETUP_RANSOMGUARD.bat."
    $allPassed = $false
    $failedChecks += "Frontend node_modules"
}

# 6. Check MySQL Service & Connectivity
$MysqlService = Get-Service -Name "*mysql*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($MysqlService) {
    Write-StatusPass "MySQL Windows Service: $($MysqlService.Name) ($($MysqlService.Status))"
} else {
    Write-StatusWarn "MySQL Windows Service not registered locally (external MySQL or in-memory fallback will be used)."
}

$dbCheckScript = @"
import os, sys, logging
logging.disable(logging.CRITICAL)
root = r'$ProjectRoot'
sys.path.insert(0, root)
from backend.database import get_db_config, get_db_connection
try:
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute('SHOW TABLES;')
        tables = [list(r.values())[0] if isinstance(r, dict) else r[0] for r in cur.fetchall()]
    conn.close()
    print('DB_OK:' + ','.join(tables))
except Exception as e:
    err_str = str(e).splitlines()[-1] if str(e) else 'Connection refused'
    print('DB_NOTE:' + err_str)
"@
$dbCheckRes = $dbCheckScript | & $VenvPython - 2>&1
if ($dbCheckRes -match "DB_OK:(.*)") {
    $tbls = $Matches[1]
    Write-StatusPass "MySQL Database connected. Tables: $tbls"
} else {
    Write-StatusWarn "MySQL database not connected (using default .env password). Set MYSQL_PASSWORD in .env if using MySQL persistence; otherwise in-memory telemetry is active."
}

# 7. Check Ports Availability / Live Status
$port5000 = Get-NetTCPConnection -LocalPort 5000 -ErrorAction SilentlyContinue
if ($port5000) {
    try {
        $apiResp = Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/health" -Method Get -TimeoutSec 2 -ErrorAction Stop
        Write-StatusPass "Backend API is currently running and healthy (http://127.0.0.1:5000/api/health)."
    } catch {
        Write-StatusWarn "Port 5000 is occupied by process PID: $($port5000.OwningProcess)."
    }
} else {
    Write-StatusPass "Port 5000 (Backend) is FREE and available for launch."
}

$port5173 = Get-NetTCPConnection -LocalPort 5173 -ErrorAction SilentlyContinue
if ($port5173) {
    Write-StatusPass "Port 5173 (Frontend) is currently active."
} else {
    Write-StatusPass "Port 5173 (Frontend) is FREE and available for launch."
}

# 8. Check Portability / Settings
$SettingsFile = Join-Path $ProjectRoot "monitoring\settings.json"
if (Test-Path $SettingsFile) {
    $st = Get-Content $SettingsFile -Raw | ConvertFrom-Json
    $dirs = $st.monitored_directories
    if ($dirs -and $dirs.Count -gt 0) {
        Write-StatusPass "Monitored Directory: $($dirs[0])"
    } else {
        Write-StatusPass "Monitored Directory: [None configured - ready for client selection in Settings]."
    }
}

Write-Host ""
Write-Host "=================================================================" -ForegroundColor $(if ($allPassed) { "Green" } else { "Red" })
if ($allPassed) {
    Write-Host "         VERIFICATION RESULT: READY FOR CLIENT DEPLOYMENT        " -ForegroundColor Green
} else {
    Write-Host "         VERIFICATION RESULT: NOT READY                          " -ForegroundColor Red
    Write-Host " Failed components: $($failedChecks -join ', ')" -ForegroundColor Yellow
}
Write-Host "=================================================================" -ForegroundColor $(if ($allPassed) { "Green" } else { "Red" })
Write-Host ""
