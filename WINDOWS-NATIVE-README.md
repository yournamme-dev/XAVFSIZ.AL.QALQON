# Windows Native startup

This release does not require Docker for local development.

1. Install/use PostgreSQL 17 as a Windows service on port 5432.
2. Copy `backend/.env.example` to `backend/.env` and set DATABASE_URL and SECRET_KEY.
3. From the project root run `./START-ALL.ps1` in PowerShell.
4. Backend health: http://127.0.0.1:8000/api/v1/health
5. Backend readiness: http://127.0.0.1:8000/api/v1/ready
6. Frontend: http://localhost:3000

`START-BACKEND.ps1` applies Alembic migrations before Uvicorn. Docker files remain optional deployment helpers.
