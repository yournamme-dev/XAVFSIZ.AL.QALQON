$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "backend")

if (-not (Test-Path ".venv")) {
  Write-Host "Python virtual environment yaratilmoqda..." -ForegroundColor Yellow
  py -m venv .venv
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& ".\.venv\Scripts\Activate.ps1"

if (-not (Test-Path ".env")) {
  Copy-Item ".env.example" ".env"
  Write-Host "backend\.env yaratildi." -ForegroundColor Yellow
  Write-Host "DATABASE_URL ichidagi CHANGE_ME o'rniga PostgreSQL parolingizni kiriting, keyin scriptni qayta ishga tushiring." -ForegroundColor Yellow
  exit 2
}

$envText = Get-Content ".env" -Raw
if ($envText -match "CHANGE_ME") {
  Write-Host "backend\.env hali sozlanmagan: DATABASE_URL ichida CHANGE_ME mavjud." -ForegroundColor Red
  Write-Host "PostgreSQL parolini .env fayliga kiriting. Parolni frontend/public ichiga yozmang." -ForegroundColor Yellow
  exit 2
}

if (-not (Test-Path ".venv\.deps-installed")) {
  Write-Host "Backend dependencies o'rnatilmoqda..." -ForegroundColor Yellow
  python -m pip install -r requirements.txt
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  New-Item -ItemType File -Path ".venv\.deps-installed" -Force | Out-Null
}

Write-Host "Database migration bajarilmoqda..." -ForegroundColor Cyan
python -m alembic upgrade head
if ($LASTEXITCODE -ne 0) {
  Write-Host "Migration muvaffaqiyatsiz. PostgreSQL va backend\.env DATABASE_URL ni tekshiring." -ForegroundColor Red
  exit $LASTEXITCODE
}

Write-Host "XAVFSIZ DA QALQON API: http://127.0.0.1:8000/docs" -ForegroundColor Cyan
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
