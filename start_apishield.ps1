# Smart, idempotent launcher for APIShield AI
# Checks ports 8000 (FastAPI) and 5173 (Vite React) before starting so it never duplicates servers.
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$backendDir = Join-Path $root "backend"
$frontendDir = Join-Path $root "frontend"
$uvicornExe = Join-Path $root ".venv\Scripts\uvicorn.exe"

if (-not (Test-Path $uvicornExe)) {
    Write-Error "Virtual environment not found at $uvicornExe"
    exit 1
}

function Test-PortOpen([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return $null -ne $conn
}

if (Test-PortOpen 8000) {
    Write-Host "[OK] FastAPI Backend is already running on http://127.0.0.1:8000" -ForegroundColor Green
} else {
    Write-Host "Starting APIShield AI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
    Start-Process powershell -WorkingDirectory $backendDir -ArgumentList "-NoExit", "-Command", "& '$uvicornExe' app.main:app --reload --host 127.0.0.1 --port 8000"
}

Start-Sleep -Seconds 2

if (Test-PortOpen 5173) {
    Write-Host "[OK] React Dashboard is already running on http://localhost:5173" -ForegroundColor Green
} else {
    Write-Host "Starting APIShield AI React Dashboard on http://localhost:5173 ..." -ForegroundColor Cyan
    Start-Process powershell -WorkingDirectory $frontendDir -ArgumentList "-NoExit", "-Command", "npm run dev -- --port 5173 --host"
}

Write-Host ""
Write-Host "APIShield AI URLs:" -ForegroundColor Green
Write-Host "  SOC Dashboard : http://localhost:5173"
Write-Host "  Swagger Docs  : http://127.0.0.1:8000/docs"
Write-Host "  Health Check  : http://127.0.0.1:8000/health"
