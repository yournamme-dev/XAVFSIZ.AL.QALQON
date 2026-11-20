$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host ""; Write-Host "XAVFSIZ DA QALQON - Windows Native PostgreSQL tekshiruvi" -ForegroundColor Cyan

# Docker talab qilinmaydi. Lokal PostgreSQL 17 asosiy development database hisoblanadi.
$service = Get-Service -Name "postgresql-x64-17" -ErrorAction SilentlyContinue
if (-not $service) {
  $service = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "postgresql*x64*17*" -or $_.DisplayName -like "PostgreSQL*17*" } | Select-Object -First 1
}
if (-not $service) {
  Write-Host "PostgreSQL 17 Windows service topilmadi." -ForegroundColor Red
  Write-Host "PostgreSQL 17 ni Windows service sifatida o'rnating. Docker kerak emas." -ForegroundColor Yellow
  exit 1
}

if ($service.Status -ne "Running") {
  try {
    Start-Service $service.Name
    Start-Sleep 3
  } catch {
    Write-Host "PostgreSQL 17 ni ishga tushirib bo'lmadi. PowerShellni Administrator sifatida ishga tushiring." -ForegroundColor Red
    exit 1
  }
}

if (-not (Test-NetConnection 127.0.0.1 -Port 5432 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
  Write-Host "PostgreSQL 17 ishlayapti, ammo 127.0.0.1:5432 javob bermayapti." -ForegroundColor Red
  Write-Host "postgresql.conf ichidagi port qiymatini tekshiring." -ForegroundColor Yellow
  exit 1
}

Write-Host "PostgreSQL 17 :5432 tayyor." -ForegroundColor Green
Write-Host "Database nomi: xavfsiz_da_qalqon" -ForegroundColor Green
Write-Host "Redis optional: core API va scannerlar Redis bo'lmasa ham ishlaydi." -ForegroundColor DarkGray
exit 0
