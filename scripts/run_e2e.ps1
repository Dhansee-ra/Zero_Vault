$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

$BackendLog = "$Root\scripts\e2e_backend.log"
$BackendErr = "$Root\scripts\e2e_backend.err.log"
$FrontendLog = "$Root\scripts\e2e_frontend.log"
$FrontendErr = "$Root\scripts\e2e_frontend.err.log"

Write-Host "[ZeroVault E2E] Starting local S3 + FastAPI stack..."
$BackendProc = Start-Process -FilePath "python" -ArgumentList "$Root\scripts\run_local_stack.py" -WorkingDirectory $Root -RedirectStandardOutput $BackendLog -RedirectStandardError $BackendErr -PassThru -WindowStyle Hidden

Write-Host "[ZeroVault E2E] Starting Vite frontend on :5173..."
$FrontendProc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c npm run dev -- --port 5173" -WorkingDirectory "$Root\frontend" -RedirectStandardOutput $FrontendLog -RedirectStandardError $FrontendErr -PassThru -WindowStyle Hidden

try {
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 1
        try {
            $h = Invoke-WebRequest -Uri "http://127.0.0.1:8000/health" -UseBasicParsing -TimeoutSec 2
            $f = Invoke-WebRequest -Uri "http://127.0.0.1:5173" -UseBasicParsing -TimeoutSec 2
            if ($h.StatusCode -eq 200 -and $f.StatusCode -eq 200) {
                $ready = $true
                break
            }
        } catch {
            # keep polling
        }
    }

    if (-not $ready) {
        throw "Backend or frontend did not become ready within 40s"
    }

    Write-Host "[ZeroVault E2E] Running Playwright E2E script against live stack..."
    Push-Location "$Root\frontend"
    node tests/e2e/run_e2e.mjs
    $exitCode = $LASTEXITCODE
    Pop-Location
    if ($exitCode -ne 0) {
        exit $exitCode
    }
} finally {
    Write-Host "[ZeroVault E2E] Cleaning up background processes..."
    if ($FrontendProc -and -not $FrontendProc.HasExited) {
        Stop-Process -Id $FrontendProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
    Get-NetTCPConnection -LocalPort 8000,9000,5173 -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue
    }
}
