$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Write-Host "`n=== XAVFSIZ DA QALQON - WINDOWS NATIVE ===" -ForegroundColor Cyan
Write-Host "Docker talab qilinmaydi." -ForegroundColor Green

& (Join-Path $root 'START-DATABASE.ps1')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

function Test-Port([int]$Port) {
  Test-NetConnection 127.0.0.1 -Port $Port -InformationLevel Quiet -WarningAction SilentlyContinue
}

if (Test-Port 8000) {
  try {
    $h = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/health' -TimeoutSec 3
    if (-not $h.ok) { throw 'not-api' }
    Write-Host 'Backend allaqachon ishlayapti :8000' -ForegroundColor Green
  } catch {
    Write-Host '8000 port band, lekin XAVFSIZ API emas.' -ForegroundColor Red
    exit 1
  }
} else {
  Start-Process powershell -ArgumentList @('-NoExit','-ExecutionPolicy','Bypass','-File',(Join-Path $root 'START-BACKEND.ps1'))
  Write-Host 'Backend oynasi ochildi.' -ForegroundColor Green

  $backendReady = $false
  for ($i=0; $i -lt 30; $i++) {
    Start-Sleep 1
    try {
      $h = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/health' -TimeoutSec 1
      if ($h.ok) { $backendReady = $true; break }
    } catch { }
  }
  if (-not $backendReady) {
    Write-Host "Backend 30 soniyada tayyor bo'lmadi. Backend PowerShell oynasidagi xatoni tekshiring." -ForegroundColor Yellow
  }
}

if (Test-Port 3000) {
  try {
    $r = Invoke-WebRequest 'http://localhost:3000' -UseBasicParsing -TimeoutSec 3
    if ($r.StatusCode -ne 200) { throw 'not-web' }
    Write-Host 'Frontend allaqachon ishlayapti :3000' -ForegroundColor Green
  } catch {
    Write-Host '3000 port band, lekin frontend javob bermadi.' -ForegroundColor Red
    exit 1
  }
} else {
  Start-Process powershell -ArgumentList @('-NoExit','-ExecutionPolicy','Bypass','-File',(Join-Path $root 'START-FRONTEND.ps1'))
  Write-Host 'Frontend oynasi ochildi.' -ForegroundColor Green
}

Write-Host 'PostgreSQL :5432 | Backend :8000 | Frontend :3000' -ForegroundColor Cyan
Write-Host 'Docker: OPTIONAL (faqat deployment/container workflow uchun)' -ForegroundColor DarkGray
