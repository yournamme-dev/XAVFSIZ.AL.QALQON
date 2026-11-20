# XAVFSIZ · DA · QALQON — Integration Audit

## Verified in this package
- FastAPI backend Python compilation: PASS
- Backend pytest suite: 20/20 PASS
- URL, message, email, universal and file scan API flows remain wired to Evidence/Risk/PostgreSQL.
- Frontend authentication modal now calls real `/auth/register`, `/auth/login`, `/auth/me` and stores the bearer token locally.
- Team UI now calls authenticated team list/create/delete endpoints.
- Monitoring UI now calls PostgreSQL-backed target list/create/delete/manual-check endpoints instead of localStorage placeholders.
- Monitoring API associates targets with authenticated users when a bearer token is supplied.
- Billing UI reads the real backend plan/provider status and does not fake checkout.
- Threat Intelligence UI reads provider status and invokes URL/SHA-256 adapters; absent provider keys remain visibly unavailable.
- Existing founder image/design/navigation retained.

## Intentionally not falsely claimed as complete
These require external services or additional product decisions and are not represented as working when they are not configured: generative LLM provider, OCR/image vision provider, isolated malware detonation sandbox, payment checkout/webhooks, external threat feeds without API keys. Generic UI-only modules explicitly say when a backend provider is not configured instead of showing fake success.

## Environment verification note
The frontend production build could not be executed in the packaging sandbox because npm dependency installation timed out and `next` was therefore unavailable. Run `npm install`, `npm audit`, and `npm run build` on the target Windows machine before deployment.
