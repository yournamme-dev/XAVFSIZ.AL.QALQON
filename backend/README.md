# XAVFSIZ · DA · QALQON — Backend V5.1.1

Startup-grade modular FastAPI foundation. This release intentionally implements a safe, non-intrusive URL scanner, Evidence objects and Risk Engine. PostgreSQL/Redis configuration is reserved but persistence is intentionally deferred to the next backend stage.

## Windows PowerShell
```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m pytest -q
python -m uvicorn app.main:app --reload --port 8000
```
Open `http://127.0.0.1:8000/docs` in development. Health: `GET /api/v1/health`. URL scan: `POST /api/v1/scans/url`.

## Security boundary
V5.1.1 does not exploit targets, port-scan, bypass access controls, or fetch arbitrary internal URLs. Network URL checks are disabled by default. The result is evidence-first and explicitly exposes limitations.
