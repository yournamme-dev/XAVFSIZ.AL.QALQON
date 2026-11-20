# Browser proxy fix — 2026-09-20

The previous browser hotfix still called `http://127.0.0.1:8000` directly from the browser. The UI therefore still depended on cross-origin CORS/preflight behavior.

This release changes local browser traffic to same-origin:

`Browser http://localhost:3000/api/v1/... -> Next.js rewrite -> http://127.0.0.1:8000/api/v1/...`

Changes:
- `frontend/lib/api.js`: default API base is now `/api/v1`.
- `frontend/next.config.mjs`: proxies `/api/v1/*` to FastAPI.
- `frontend/.env.example`: only server-side `BACKEND_INTERNAL_URL`; no public direct backend URL required locally.

Important: if an old `frontend/.env.local` contains `NEXT_PUBLIC_API_URL=...`, delete that file or remove the `NEXT_PUBLIC_API_URL` line before starting the frontend, otherwise the old direct-browser path overrides the proxy.
