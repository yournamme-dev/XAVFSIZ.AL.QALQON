# XAVFSIZ · DA · QALQON Frontend

Next.js frontend. Browser API calls use same-origin `/api/v1` and Next.js rewrites to FastAPI.

Verified/implemented product behavior in this package:
- Guest and authenticated scan flows; PostgreSQL-backed history.
- URL local heuristic analysis with explicit reputation/network limitations.
- Message/email/profile-offer heuristics.
- File static analysis; PDF/DOCX/TXT text-layer extraction where available.
- Image static-only semantics; OCR/Vision is marked provider-required.
- Malware/YARA/Sandbox pages are marked static/provider-required rather than claiming malware clearance.
- Monitoring create/check/delete.
- Account auth, teams, members, API keys, webhooks, settings.
- Threat-intelligence provider status and provider-backed URL/hash/IP lookup adapters.
- Dashboard metrics and activity use real current-scope scan history instead of hardcoded demo values.
- Education pages are local content.
- Paid billing remains disabled until a payment provider is selected.
- Free-form generative AI remains provider-required; evidence-grounded scan explanation works locally.

External provider keys belong only in backend `.env`. Never put secrets in frontend/public.
