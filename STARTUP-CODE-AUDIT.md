# XAVFSIZ · DA · QALQON — Startup Code Audit

Release: FINAL STARTUP RELEASE 1.0 — SOURCE HARDENED
Date: 2026-09-19

## What was hardened

- Backend source was reviewed for production structure, request validation, persistence boundaries, file handling, readiness, error behavior and security headers.
- Scan routes are explicit and typed; uploaded files are closed after processing and raw uploaded file bytes are not persisted.
- Database repository operations rollback on failed writes/deletes.
- `/api/v1/ready` now verifies the primary database with `SELECT 1` instead of returning a placeholder readiness response.
- Assistant explanation remains evidence-grounded and does not claim an external AI verdict when no provider is connected.
- Frontend API client now has a typed `ApiError`, timeout handling, network-error normalization, request-id propagation and readiness support.
- Production containers run as non-root users.
- Backend production startup runs Alembic before Uvicorn and supports `WEB_CONCURRENCY`.
- GitHub Actions backend compile/tests and frontend build workflow were corrected so the frontend job does not require a missing lockfile cache.
- Production metadata and deployment configuration remain included.

## Verification performed in this build environment

- `python -m compileall -q backend` — PASS
- `python -m pytest -q` — PASS: 16/16
- ZIP integrity — verify after packaging

## Verification still required on the target machine / CI

Frontend dependencies could not finish installing within this environment's execution time limit, so `npm run build` is intentionally NOT marked PASS here. GitHub Actions is configured to run `npm install` and `npm run build` on every push/PR. Before public launch, require the CI frontend job to pass.

## External providers

OPENAI, VirusTotal, Google Safe Browsing and AbuseIPDB keys are configuration slots only until real credentials/providers are connected and acceptance-tested. No provider-dependent feature should be represented as live before that step.

## Product boundary

Several large product areas shown in the navigation (for example full malware sandboxing, threat feeds, team/billing/auth and continuous monitoring workers) require dedicated backend services or third-party providers. Their UI presence does not by itself mean those services are live. This package hardens the current implemented source; it does not falsify unfinished modules as complete.
