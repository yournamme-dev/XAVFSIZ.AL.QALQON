# XAVFSIZ · DA · QALQON — completion pass 2026-09-21

This pass extends the existing project without rebuilding the UI.

Implemented in code:
- Generative AI assistant provider path (OpenAI-compatible Chat Completions; evidence-grounded fallback when unconfigured).
- Image OCR/Vision provider path for PNG/JPEG/WebP via configured OpenAI vision model.
- Malware engine path via ClamAV daemon; explicit unconfigured state otherwise.
- Real local YARA execution path when `yara-python` + `YARA_RULES_PATH` are installed/configured.
- External isolated sandbox submission adapter; untrusted files are never executed inside the API process.
- TOTP 2FA setup/enable/disable, otpauth URI and one-time recovery codes.
- Session records, listing, logout/revocation and device/user-agent audit metadata.
- Stripe Checkout, signed Stripe webhook handling and invoice retrieval.
- Monitoring worker ownership plus high/critical alert webhook dispatch.
- Real signed webhooks (`X-Qalqon-Signature`), public-HTTPS SSRF guard, 3 delivery attempts and delivery logs.
- API-key auth and usage metering retained from previous hardening pass.
- Team-specific audit event storage + endpoint.
- Threat-intelligence adapters retained for VirusTotal, Google Safe Browsing and AbuseIPDB.
- Alembic migration `20260921_0007_security_platform.py`.

Provider-dependent features intentionally fail closed / report unconfigured until environment variables and infrastructure are supplied. No fake malware, sandbox, billing or AI result is generated.

Required production configuration as applicable:
`OPENAI_API_KEY`, `OPENAI_MODEL`, `CLAMAV_HOST`, `CLAMAV_PORT`, `YARA_RULES_PATH`, `SANDBOX_API_URL`, `SANDBOX_API_KEY`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRO_PRICE_ID`, `STRIPE_TEAM_PRICE_ID`, `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `ABUSEIPDB_API_KEY`.

Validation in this environment:
- Python compileall: PASS
- Backend pytest: 32/32 PASS
- Frontend production build: not rerun because `frontend/node_modules` is absent and this environment has no package-registry network access. No frontend source was structurally rebuilt in this pass.

Still deployment/configuration work rather than source-code defects:
- Run Alembic migration in production.
- Provision ClamAV/YARA rules and a genuinely isolated sandbox service if those features are enabled.
- Add provider secrets only through hosting environment variables; never commit them.
- Configure Stripe webhook URL to `/api/v1/billing/stripe-webhook`.
- Run the monitoring worker as a persistent worker process.
- Full eight-language UI copy remains a content/localization project; the existing language preference control is retained, but selecting a language does not yet translate every hard-coded Uzbek string.
