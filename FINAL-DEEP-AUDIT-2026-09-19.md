# XAVFSIZ · DA · QALQON — Deep integration audit

Date: 2026-09-19

## Verified in this build
- Backend Python compilation: PASS.
- Backend automated tests: 20/20 PASS.
- URL, message, email, universal and file scanner API clients remain wired to FastAPI.
- Scan persistence/history path remains PostgreSQL-backed.
- Auth, teams, monitoring, threat-intelligence provider status and billing plan routes remain present.
- Monitoring categories are now persisted and queried separately (`alerts`, `domain`, `certificate`, `threat`, `activity`) instead of every sidebar monitoring page sharing an indistinguishable list.
- Monitoring add/list/check/delete remain wired through frontend -> FastAPI -> PostgreSQL.
- External provider adapters remain fail-closed/configuration-aware: no API key means no claim of a real provider verdict.

## Intentionally not claimed as complete
- External generative AI provider is not active until credentials/provider are configured.
- VirusTotal / Google Safe Browsing require their real API keys.
- Payment checkout/webhooks require a real payment provider configuration.
- Dynamic malware detonation requires an isolated external sandbox provider; the application does not fake detonation.
- Some secondary workspace pages are still UI placeholders and are not falsely reported as backend-complete.

## Frontend build verification
A production `npm run build` was attempted in the audit environment, but dependency installation/build exceeded the environment timeout. This report therefore does not claim a fresh frontend build PASS. Run `npm install`, `npm audit`, and `npm run build` on the target Windows machine before deployment.
