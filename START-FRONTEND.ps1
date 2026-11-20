$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "frontend")
if (-not (Test-Path ".env.local")) { Copy-Item ".env.example" ".env.local" }
if (-not (Test-Path "node_modules")) {
  Write-Host "Frontend dependencies topilmadi. npm install bajarilmoqda..." -ForegroundColor Yellow
  npm install
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
Write-Host "XAVFSIZ - DA - QALQON frontend: http://localhost:3000" -ForegroundColor Cyan
npm run dev
