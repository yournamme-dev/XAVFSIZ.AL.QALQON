# XAVFSIZ · DA · QALQON — Windows Native

Lokal development uchun **Docker talab qilinmaydi**.

Asosiy oqim:

`Next.js :3000 → FastAPI :8000 → PostgreSQL 17 :5432 → Evidence Layer → Risk Engine → PostgreSQL → Frontend`

Redis hozirgi core scanner/API oqimi uchun optional. `docker-compose.yml` va Dockerfile'lar faqat container/deployment varianti sifatida saqlangan.

## Windows talablari

- Windows 10/11
- PostgreSQL 17 Windows service, port `5432`
- Python 3.11+
- Node.js 20.9+
- npm
- `xavfsiz_da_qalqon` database

## Birinchi ishga tushirish

1. Backend konfiguratsiyasini yarating:

```powershell
Copy-Item .\backend\.env.example .\backend\.env
notepad .\backend\.env
```

`DATABASE_URL` ichidagi `CHANGE_ME` o'rniga lokal PostgreSQL parolingizni kiriting. Secretlarni GitHub yoki `frontend/public` ichiga joylamang.

2. Hammasini ishga tushiring:

```powershell
powershell -ExecutionPolicy Bypass -File .\START-ALL.ps1
```

Script PostgreSQL 17 Windows service va `5432` portni tekshiradi, backend migrationni bajaradi, FastAPI va Next.js oynalarini ochadi.

- Frontend: `http://localhost:3000`
- Backend docs: `http://127.0.0.1:8000/docs`
- Health: `http://127.0.0.1:8000/api/v1/health`
- Readiness: `http://127.0.0.1:8000/api/v1/ready`

## Alohida ishga tushirish

```powershell
.\START-DATABASE.ps1
.\START-BACKEND.ps1
.\START-FRONTEND.ps1
```

## Docker

Docker lokal Windows development uchun majburiy emas. `docker-compose.yml`, backend/frontend Dockerfile va deployment fayllari keyinchalik container hosting kerak bo'lsa ishlatiladi.

## Tashqi providerlar

VirusTotal, Google Safe Browsing, generativ AI va payment provider kabi xizmatlar tegishli backend API keylari bo'lmasa real tashqi natija bermasligi kerak. Kalitlar faqat backend environment variables orqali ulanadi.
