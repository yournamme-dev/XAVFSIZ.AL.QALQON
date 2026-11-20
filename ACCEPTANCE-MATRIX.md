# XAVFSIZ · DA · QALQON — Acceptance Matrix

Audit date: 2026-09-20

## Verified core chain

| Area | Frontend | FastAPI | PostgreSQL | Isolation | Status |
|---|---|---|---|---|---|
| URL scan | yes | yes | scans | user / guest session | PASS |
| Message scan | yes | yes | scans | user / guest session | PASS |
| Email scan | yes | yes | scans | user / guest session | PASS |
| Universal scan | yes | yes | scans | user / guest session | PASS |
| File static scan | yes | yes | scans (metadata/evidence only) | user / guest session | PASS |
| Scan history/detail/delete | yes | yes | scans | user / guest session | PASS |
| Evidence explanation | yes | yes | reads scans | user / guest session | PASS |
| Register/login/me | yes | yes | users | account | PASS |
| Teams | yes | yes | teams/team_members | account | PASS (core) |
| Monitoring targets | yes | yes | monitoring_targets | account | PASS (core) |
| Settings | yes | yes | user_settings | account | PASS |
| API keys | yes | yes | api_keys | account | PASS |
| Webhooks registry | yes | yes | webhooks | account | PASS (delivery provider/workflow not implemented) |
| Activity | yes | yes | activity_events | account | PASS (platform events only) |
| Threat provider status/lookups | yes | yes | no fabricated cache | n/a | PROVIDER REQUIRED |
| Billing plans | yes | yes | subscription model available | account | PROVIDER REQUIRED for payments |

## Provider-dependent / deliberately not faked

- Generative AI conversation provider: PROVIDER REQUIRED.
- Google Safe Browsing / VirusTotal: PROVIDER REQUIRED for external reputation.
- Malware detonation sandbox: EXTERNAL ISOLATED PROVIDER REQUIRED.
- OCR / image understanding: PROVIDER OR OCR ENGINE REQUIRED.
- Payment checkout/invoices/webhooks: PAYMENT PROVIDER REQUIRED.
- YARA: YARA engine/ruleset required before claiming real YARA verdicts.

## UI modules that remain capability surfaces rather than dedicated engines

Website SSL/TLS, Security Headers, DNS, IP/IOC enrichment, education content, advanced team roles/permissions, billing invoices/usage, and some specialized malware pages do not yet have independent production engines. They must not be presented as provider-backed verdicts. The UI currently routes safe local content through the generic scan pipeline or clearly labels provider requirements.

## Windows-native acceptance

- Docker is not required for local startup.
- PostgreSQL 17 on 127.0.0.1:5432 is the primary local database.
- `START-DATABASE.ps1`, `START-BACKEND.ps1`, `START-FRONTEND.ps1`, `START-ALL.ps1` are the primary Windows workflow.
- Redis is optional for the current core API.
- Docker/Render/Vercel files are deployment alternatives only.

## Verification in build environment

- Backend tests: 25 passed.
- Python compileall: PASS.
- CORS methods include GET/POST/PUT/PATCH/DELETE/OPTIONS.
- Guest scan isolation regression test: PASS.
- ZIP integrity: verify after packaging.
- Frontend production build: NOT VERIFIED in this environment because npm dependency installation timed out. Run `npm install`, `npm audit`, `npm run build` on the target Windows machine before production deployment.
