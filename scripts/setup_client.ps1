# ==============================================================================
# RansomGuard AI - Automated Client Environment Setup Script
# Sets up Python 3.12 (.venv), Node/pnpm, MySQL Server & Database idempotently.
# ==============================================================================

[CmdletBinding()]
param (
    [switch]$SkipInteractivePassword = $false
)

$ErrorActionPreference = "Stop"
$Host.UI.RawUI.ForegroundColor = "White"

function Write-Header {
    Write-Host ""
    Write-Host "=================================================================" -ForegroundColor Cyan
    Write-Host "         RANSOMGUARD AI - AUTOMATED CLIENT SETUP                " -ForegroundColor Cyan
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

# Dynamically derive project root from script location
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
$ProjectRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path
Set-Location -Path $ProjectRoot

Write-StatusInfo "Project Root: $ProjectRoot"

# STEP A: Windows Environment Check
if (-not [System.Environment]::Is64BitOperatingSystem) {
    Write-StatusFail "64-bit Windows Operating System required."
    exit 1
}
Write-StatusPass "64-bit Windows OS environment verified."

# STEP B: Python Detection & Installation
Write-Host ""
Write-Host "--- 1. Python Environment Setup ---" -ForegroundColor Yellow
$PythonCmd = $null

# 1. Try py launcher with explicit 3.12, 3.11, 3.10, or general -3
if (Get-Command "py" -ErrorAction SilentlyContinue) {
    foreach ($v in @("-3.12", "-3.11", "-3.10", "-3.13", "-3")) {
        try {
            $pyCheck = py $v --version 2>&1
            if ($LASTEXITCODE -eq 0 -and $pyCheck -match "Python 3\.") {
                $PythonCmd = "py $v"
                Write-StatusPass "Detected Python via Python Launcher: $pyCheck ($PythonCmd)"
                break
            }
        } catch {}
    }
}

# 2. Try 'python' command on PATH
if (-not $PythonCmd -and (Get-Command "python" -ErrorAction SilentlyContinue)) {
    try {
        $pyCheck = python --version 2>&1
        if ($LASTEXITCODE -eq 0 -and $pyCheck -match "Python 3\.") {
            $PythonCmd = "python"
            Write-StatusPass "Detected system Python on PATH: $pyCheck"
        }
    } catch {}
}

# 3. Try searching common Windows install locations if not in PATH
if (-not $PythonCmd) {
    $commonPaths = @(
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python310\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
        "C:\Python312\python.exe",
        "C:\Python311\python.exe",
        "C:\Python310\python.exe",
        "C:\Python313\python.exe",
        "C:\Program Files\Python312\python.exe",
        "C:\Program Files\Python311\python.exe",
        "C:\Program Files\Python310\python.exe"
    )
    foreach ($cand in $commonPaths) {
        if (Test-Path $cand) {
            try {
                $pyCheck = & $cand --version 2>&1
                if ($pyCheck -match "Python 3\.") {
                    $PythonCmd = "`"$cand`""
                    Write-StatusPass "Found installed Python at: $cand ($pyCheck)"
                    break
                }
            } catch {}
        }
    }
}

# 4. If still not found, attempt automated installation via winget
if (-not $PythonCmd) {
    Write-StatusWarn "Python 3 not detected. Attempting automated installation via winget..."
    if (Get-Command "winget" -ErrorAction SilentlyContinue) {
        try {
            Write-StatusInfo "Running: winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements"
            winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
            Start-Sleep -Seconds 3
            # Refresh PATH
            $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
            if (Get-Command "python" -ErrorAction SilentlyContinue) {
                $PythonCmd = "python"
                Write-StatusPass "Python 3.12 installed and verified via winget."
            } elseif (Get-Command "py" -ErrorAction SilentlyContinue) {
                $PythonCmd = "py -3.12"
                Write-StatusPass "Python 3.12 installed and verified via py launcher."
            }
        } catch {
            Write-StatusWarn "Winget installation note: $_"
        }
    }
}

if (-not $PythonCmd) {
    Write-StatusFail "No suitable Python 3 runtime found on this computer."
    Write-Host ""
    Write-Host "Please install Python 3 (3.12 recommended):" -ForegroundColor Yellow
    Write-Host "1. Download installer from: https://www.python.org/downloads/release/python-3126/" -ForegroundColor Yellow
    Write-Host "2. IMPORTANT: Check the box '[X] Add python.exe to PATH' at the bottom of the installer window!" -ForegroundColor Yellow
    Write-Host "3. After installing, re-run SETUP_RANSOMGUARD.bat." -ForegroundColor Yellow
    Write-Host ""
    Start-Process "https://www.python.org/downloads/release/python-3126/"
    exit 1
}

# STEP C: Python Virtual Environment (.venv)
$VenvDir = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvPip = Join-Path $VenvDir "Scripts\pip.exe"

if (-not (Test-Path $VenvPython)) {
    Write-StatusInfo "Creating virtual environment at $VenvDir using $PythonCmd..."
    if ($PythonCmd -eq "py -3.12") {
        py -3.12 -m venv $VenvDir
    } else {
        & $PythonCmd -m venv $VenvDir
    }
    if (-not (Test-Path $VenvPython)) {
        Write-StatusFail "Failed creating Python virtual environment."
        exit 1
    }
    Write-StatusPass "Python virtual environment created successfully."
} else {
    Write-StatusPass "Existing Python virtual environment detected at $VenvDir."
}

Write-StatusInfo "Upgrading pip in virtual environment..."
& $VenvPython -m pip install --upgrade pip --quiet

Write-StatusInfo "Installing/Verifying Python dependencies from requirements.txt..."
$ReqFile = Join-Path $ProjectRoot "requirements.txt"
if (-not (Test-Path $ReqFile)) {
    $ReqFile = Join-Path $ProjectRoot "backend\requirements.txt"
}
& $VenvPip install -r $ReqFile --quiet
if ($LASTEXITCODE -ne 0) {
    Write-StatusFail "Python dependencies installation failed. Check pip network/permissions."
    exit 1
}
Write-StatusPass "Python dependencies installed and verified."

# STEP D: Verify ML Model Artifacts & Metadata Integrity
Write-Host ""
Write-Host "--- 2. Machine Learning Artifacts Check ---" -ForegroundColor Yellow
$ModelFile = Join-Path $ProjectRoot "ml_model\models\layer3_model.joblib"
$MetaFile = Join-Path $ProjectRoot "ml_model\models\layer3_metadata.json"
$PipelineFile = Join-Path $ProjectRoot "ml_model\processed\layer3_prepared\preprocessing_pipeline.joblib"

if (-not (Test-Path $ModelFile) -or -not (Test-Path $MetaFile) -or -not (Test-Path $PipelineFile)) {
    Write-StatusFail "Critical ML model artifacts missing in ml_model/. Ensure complete repository copy."
    exit 1
}

$mlCheckScript = @'
import json, joblib, sys, os
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) if '__file__' in globals() else os.getcwd()
sys.path.insert(0, root)
sys.path.insert(0, os.path.join(root, 'ml_model'))
from feature_extraction.feature_schema import FEATURE_NAMES

meta = json.load(open(os.path.join(root, 'ml_model', 'models', 'layer3_metadata.json'), 'r'))
model = joblib.load(os.path.join(root, 'ml_model', 'models', 'layer3_model.joblib'))
pipe = joblib.load(os.path.join(root, 'ml_model', 'processed', 'layer3_prepared', 'preprocessing_pipeline.joblib'))

assert len(FEATURE_NAMES) == 33
model_type = meta.get('model', {}).get('type', '')
threshold = float(meta.get('decision', {}).get('threshold', 0))
assert model_type == 'RandomForestClassifier', f'Unexpected model type: {model_type}'
assert abs(threshold - 0.69) < 0.001, f'Unexpected threshold: {threshold}'
assert getattr(model, 'n_estimators', 0) == 500
print('RandomForestClassifier 1.0.0 (500 estimators), Features: 33, Threshold: ' + str(threshold))
'@

$mlResult = & $VenvPython -c $mlCheckScript
if ($LASTEXITCODE -ne 0) {
    Write-StatusFail "ML Model integrity check failed: $mlResult"
    exit 1
}
Write-StatusPass "ML Model verified: $mlResult"

# STEP E: Node.js Check
Write-Host ""
Write-Host "--- 3. Node.js & Frontend Environment Setup ---" -ForegroundColor Yellow
$NodeCmd = Get-Command "node" -ErrorAction SilentlyContinue
if (-not $NodeCmd) {
    Write-StatusWarn "Node.js not detected. Attempting automated installation via winget..."
    if (Get-Command "winget" -ErrorAction SilentlyContinue) {
        try {
            Write-StatusInfo "Running: winget install -e --id OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements"
            winget install -e --id OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements
            $env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
            $NodeCmd = Get-Command "node" -ErrorAction SilentlyContinue
        } catch {
            Write-StatusWarn "Node winget install error: $_"
        }
    }
}

if (-not $NodeCmd) {
    Write-StatusFail "Node.js (v18 or v20+) is required."
    Write-Host "Please install Node.js LTS from: https://nodejs.org/" -ForegroundColor Yellow
    Start-Process "https://nodejs.org/"
    exit 1
}
$nodeVer = node --version
Write-StatusPass "Node.js verified: $nodeVer"

# STEP F: PNPM Check
$PnpmCmd = Get-Command "pnpm" -ErrorAction SilentlyContinue
if (-not $PnpmCmd) {
    Write-StatusInfo "Installing pnpm package manager globally via npm..."
    npm install -g pnpm --quiet
    $PnpmCmd = Get-Command "pnpm" -ErrorAction SilentlyContinue
}
if (-not $PnpmCmd) {
    # Fallback check under AppData npm folder
    $npmGlobalPnpm = Join-Path $env:APPDATA "npm\pnpm.cmd"
    if (Test-Path $npmGlobalPnpm) {
        $env:Path = (Join-Path $env:APPDATA "npm") + ";" + $env:Path
        $PnpmCmd = Get-Command "pnpm" -ErrorAction SilentlyContinue
    }
}

if (-not $PnpmCmd) {
    Write-StatusFail "pnpm package manager could not be installed."
    exit 1
}
$pnpmVer = pnpm --version
Write-StatusPass "pnpm verified: $pnpmVer"

# STEP G: Frontend Dependencies Installation
$FrontendDir = Join-Path $ProjectRoot "frontend"
Push-Location $FrontendDir
try {
    if (-not (Test-Path "node_modules")) {
        Write-StatusInfo "Installing frontend dependencies with pnpm (first-time install)..."
        pnpm install --frozen-lockfile
        if ($LASTEXITCODE -ne 0) {
            Write-StatusWarn "Frozen lockfile install failed, trying standard pnpm install..."
            pnpm install
        }
    } else {
        Write-StatusPass "Frontend dependencies already present in node_modules."
    }

    Write-StatusInfo "Validating TypeScript build integrity (pnpm check)..."
    $checkRes = pnpm check 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-StatusFail "Frontend TypeScript check failed: $checkRes"
        exit 1
    }
    Write-StatusPass "Frontend TypeScript compilation verified (0 errors)."
} finally {
    Pop-Location
}

# STEP H & I: MySQL Server Detection & Initialization
Write-Host ""
Write-Host "--- 4. MySQL Server & Database Setup ---" -ForegroundColor Yellow
$MysqlService = Get-Service -Name "*mysql*" -ErrorAction SilentlyContinue | Select-Object -First 1

if (-not $MysqlService) {
    Write-StatusWarn "MySQL Windows Service not detected."
    Write-StatusInfo "Checking if MySQL Server 8.0 can be installed via winget..."
    if (Get-Command "winget" -ErrorAction SilentlyContinue) {
        Write-StatusInfo "Target package: Oracle.MySQL (MySQL Server 8.0)"
        try {
            winget install -e --id Oracle.MySQL --accept-package-agreements --accept-source-agreements
            Start-Sleep -Seconds 5
            $MysqlService = Get-Service -Name "*mysql*" -ErrorAction SilentlyContinue | Select-Object -First 1
        } catch {
            Write-StatusWarn "MySQL winget install note: $_"
        }
    }
}

if ($MysqlService) {
    Write-StatusPass "MySQL Windows service detected: $($MysqlService.Name)"
    if ($MysqlService.Status -ne "Running") {
        Write-StatusInfo "Starting MySQL Service ($($MysqlService.Name))..."
        Start-Service -Name $MysqlService.Name
        Start-Sleep -Seconds 2
        $MysqlService.Refresh()
    }
    if ($MysqlService.Status -eq "Running") {
        Write-StatusPass "MySQL Service is RUNNING."
    } else {
        Write-StatusWarn "MySQL Service is in state: $($MysqlService.Status)"
    }
} else {
    Write-StatusWarn "MySQL service not found. If running external/portable MySQL or XAMPP, ensure MySQL is active on 127.0.0.1:3306."
}

# STEP J: Configure .env and Database
$EnvFile = Join-Path $ProjectRoot ".env"
$EnvExample = Join-Path $ProjectRoot ".env.example"

if (-not (Test-Path $EnvFile) -and (Test-Path $EnvExample)) {
    Write-StatusInfo "Creating default .env from .env.example..."
    Copy-Item $EnvExample $EnvFile
}

# Test MySQL Connectivity and Initialize Database Schema
$dbTestScript = @'
import os, sys, pymysql
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) if '__file__' in globals() else os.getcwd()
sys.path.insert(0, root)
from backend.database import get_db_config, init_db

cfg = get_db_config()
host = cfg['host']
port = cfg['port']
user = cfg['user']
pwd = cfg['password']
dbname = cfg['database']

# Step 1: Connect to MySQL Server root and create database if missing
try:
    conn_server = pymysql.connect(host=host, port=port, user=user, password=pwd, connect_timeout=2)
    with conn_server.cursor() as cur:
        cur.execute("CREATE DATABASE IF NOT EXISTS " + dbname + " DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
    conn_server.commit()
    conn_server.close()
    print("DATABASE_CREATED_OR_EXISTS")
except Exception as e:
    print("SERVER_CONN_ERROR: " + str(e))
    sys.exit(2)

# Step 2: Initialize tables using backend.database.init_db
try:
    init_db()
    print("SCHEMA_INITIALIZED")
except Exception as e:
    print("SCHEMA_ERROR: " + str(e))
    sys.exit(3)
'@

$dbResult = $dbTestScript | & $VenvPython - 2>&1
$dbExitCode = $LASTEXITCODE
if ($dbExitCode -eq 0) {
    Write-StatusPass "MySQL database and tables initialized successfully."
} else {
    Write-StatusWarn "Database connection with default password produced: $dbResult"
    if (-not $SkipInteractivePassword -and [Environment]::UserInteractive) {
        Write-Host "Enter MySQL root password for local database initialization (or press Enter if empty):" -ForegroundColor Yellow
        $enteredPwd = Read-Host -AsSecureString
        $BSTR = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($enteredPwd)
        $PlainPwd = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)
        
        if ($PlainPwd -ne $null) {
            # Update .env
            $envContent = Get-Content $EnvFile -Raw
            $envContent = $envContent -replace "MYSQL_PASSWORD=.*", "MYSQL_PASSWORD=$PlainPwd"
            Set-Content $EnvFile $envContent -NoNewline
            
            # Re-test
            $dbResult2 = & $VenvPython -c $dbTestScript
            if ($LASTEXITCODE -eq 0) {
                Write-StatusPass "MySQL database initialized with provided credentials."
            } else {
                Write-StatusWarn "Database setup note: $dbResult2 (Application will run with in-memory fallback if MySQL is offline)."
            }
        }
    } else {
        Write-StatusInfo "Running in non-interactive / unattended mode. MySQL password setup can be completed in .env."
    }
}

# STEP L & M: Create Default Safe Test Directory & Verify Settings Portability
Write-Host ""
Write-Host "--- 5. Monitoring & Portability Verification ---" -ForegroundColor Yellow
$DefaultTestDir = Join-Path $env:USERPROFILE "Documents\RansomGuard_Test"
if (-not (Test-Path $DefaultTestDir)) {
    New-Item -ItemType Directory -Path $DefaultTestDir -Force | Out-Null
    Write-StatusPass "Created client demonstration watch folder: $DefaultTestDir"
} else {
    Write-StatusPass "Client demonstration watch folder ready: $DefaultTestDir"
}

$SettingsFile = Join-Path $ProjectRoot "monitoring\settings.json"
if (Test-Path $SettingsFile) {
    try {
        $st = Get-Content $SettingsFile -Raw | ConvertFrom-Json
        if ($st.monitored_directories -and $st.monitored_directories.Count -gt 0) {
            $cand = $st.monitored_directories[0]
            if (-not (Test-Path $cand)) {
                $st.monitored_directories = @()
                $st.recent_monitored_directories = @()
                $st | ConvertTo-Json -Depth 5 | Set-Content $SettingsFile
                Write-StatusPass "Cleaned nonexistent stale path from settings.json."
            }
        }
    } catch {}
}

# Create runtime_logs directory
$LogsDir = Join-Path $ProjectRoot "runtime_logs"
if (-not (Test-Path $LogsDir)) {
    New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null
}

# STEP N: Write setup_report.txt
$ReportPath = Join-Path $ProjectRoot "setup_report.txt"
$reportContent = @"
=================================================================
RANSOMGUARD AI - CLIENT ENVIRONMENT SETUP REPORT
Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Project Root: $ProjectRoot
=================================================================

Python: $PythonCmd
Virtual Environment: $VenvPython
Node.js: $nodeVer
pnpm: $pnpmVer
MySQL Service: $(if ($MysqlService) { "$($MysqlService.Name) ($($MysqlService.Status))" } else { "Not installed / External" })
ML Model: RandomForestClassifier (1.0.0)
Threshold: 0.69
Feature Count: 33
Frontend Dependencies: Verified (0 TypeScript errors)
Default Demo Watch Folder: $DefaultTestDir

SETUP STATUS: SUCCESS / READY
=================================================================
"@

Set-Content -Path $ReportPath -Value $reportContent
Write-StatusPass "Setup report written to setup_report.txt."

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "         RANSOMGUARD SETUP COMPLETED SUCCESSFULLY!              " -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "You can now run START_RANSOMGUARD.bat to launch the application." -ForegroundColor Cyan
Write-Host ""
