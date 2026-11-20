# XAVFSIZ · DA · QALQON — Production deployment

## Target topology
Internet -> Vercel (Next.js frontend) -> HTTPS -> FastAPI backend -> PostgreSQL

Recommended initial deployment: frontend and backend as separate Render web services (or frontend on Vercel), with PostgreSQL and Redis managed services. The frontend service uses the public HTTPS backend URL at build time.

## GitHub
Push the repository root (the directory containing `frontend/`, `backend/`, `.github/`). Never commit `.env`, `.env.local`, database passwords, API keys, or `.venv`/`node_modules`.

## Backend
Use `backend/Dockerfile`. Production startup automatically runs `alembic upgrade head`, then starts Uvicorn on `$PORT`.
Required production variables: `ENVIRONMENT`, `APP_VERSION`, `FRONTEND_ORIGINS`, `TRUSTED_HOSTS`, `FORWARDED_ALLOW_IPS`, `DATABASE_URL`, `REDIS_URL`, and `SECRET_KEY`.
Set `FRONTEND_ORIGINS` to the final HTTPS frontend origin and `TRUSTED_HOSTS` to the backend hostname. Do not include paths in either value.
Use a PostgreSQL URL with `sslmode=require` (or stricter) and never use the local Docker Compose database in production. `FORWARDED_ALLOW_IPS` must contain only the trusted proxy address/range; never use `*`.

## Frontend / Render or Vercel
For Render, create a separate Docker web service using `frontend/Dockerfile`. For Vercel, set the Root Directory to `frontend`. In either case set:
`NEXT_PUBLIC_API_URL=https://YOUR-BACKEND-DOMAIN/api/v1`
Then deploy. After the frontend URL is known, update backend `FRONTEND_ORIGINS` and redeploy the backend.

## External APIs
Place provider secrets only in backend environment variables. The release contains placeholders for OpenAI, VirusTotal, Google Safe Browsing and AbuseIPDB so they can be connected later without exposing keys to the browser. A placeholder does not mean the provider is already integrated.

## Release verification
1. Backend `/api/v1/health` returns 200.
2. Run database migration successfully.
3. Frontend opens over HTTPS.
4. URL, Message, Email, Universal and File scan flows reach the production API.
5. Scan history persists after restart.
6. Browser console has no CORS errors.
7. No `.env` or secrets are present in GitHub.

## Local preflight
Backend: `python -m pytest -q`
Frontend: `npm ci` then `npm run build`
