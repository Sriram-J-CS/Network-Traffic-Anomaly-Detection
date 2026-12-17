Set-Location -Path $PSScriptRoot

Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "   NetSentinel AI - PowerShell Application Launcher" -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host ""

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    $pythonCmd = Get-Command py -ErrorAction SilentlyContinue
}

if (-not $pythonCmd) {
    Write-Host "[ERROR] Python was not found in PATH." -ForegroundColor Red
    Write-Host "Please install Python 3.9+ and check 'Add Python to PATH'." -ForegroundColor Yellow
    Read-Host -Prompt "Press Enter to exit..."
    exit 1
}

Write-Host "Found Python executable: $($pythonCmd.Source)" -ForegroundColor Green
Write-Host "Running environment check and launching NetSentinel AI..." -ForegroundColor Yellow
Write-Host ""

& $pythonCmd.Source check_env.py
