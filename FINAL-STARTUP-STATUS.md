# XAVFSIZ · DA · QALQON — FINAL STARTUP 1.0

This release turns the prior source-hardened build into a deployment-oriented startup core.

## Implemented
- PostgreSQL/Alembic persistence and scan history.
- URL, message, email, universal and file static scanners.
- Evidence -> Risk Engine -> Assistant explanation flow.
- Account register/login/me API using PBKDF2-HMAC-SHA256 password hashing and signed expiring bearer tokens.
- Team create/list/delete core API.
- Persistent monitoring targets plus on-demand checks. The HTTP API is ready for a scheduler/worker to invoke checks periodically.
- Threat-intelligence provider adapters: Google Safe Browsing URL lookup and VirusTotal SHA-256 lookup. They remain disabled until keys are configured.
- Billing boundary with safe Free default. Paid checkout is deliberately disabled until a payment provider is selected/configured; no fake payments.
- Docker, Render, Vercel, GitHub Actions and production env templates retained.

## Important production boundaries
- A real malware detonation sandbox cannot safely be invented inside this web service. File scanning is static; VirusTotal hash reputation is supported when configured. A dedicated sandbox provider can be attached behind the provider layer.
- Continuous monitoring requires a deployed scheduler/worker to call the monitoring check operation on schedule. The persistent target/check API is implemented.
- Generative AI is not silently simulated. Evidence-grounded local explanation remains available; OPENAI_API_KEY is reserved for the provider integration.
- Paid billing remains off until a payment processor and webhook secrets are deliberately configured.

These boundaries prevent the UI/API from claiming security capabilities that are not actually operating.
