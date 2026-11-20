# XAVFSIZ · DA · QALQON — Completion pass

## Implemented/wired
- Generative defensive AI chat endpoint with OpenAI provider and explicit local fallback.
- Vision/OCR path for images through configured OpenAI Vision-capable model; document text extraction retained.
- ClamAV, YARA and external isolated sandbox endpoints; frontend routes each dedicated malware page to the correct engine.
- TOTP 2FA setup/enable/disable + recovery codes, and frontend controls.
- Session/device audit + per-session revoke UI.
- Stripe Checkout, subscription status, invoices, usage endpoint and webhook lifecycle handling.
- Monitoring worker ownership + high/critical alert webhook delivery.
- Signed webhook delivery with retry and delivery history UI.
- API-key authentication and usage metering retained.
- Team-specific audit endpoint now rendered in the Team activity UI.
- Threat-intelligence adapters retained for VirusTotal, Google Safe Browsing and AbuseIPDB.
- 8-language localization runtime added for the navigation/module taxonomy and high-frequency UI controls (Uzbek, English, French, German, Hebrew, Arabic, Korean, Chinese), including RTL direction for Hebrew/Arabic.
- Production env template expanded for all provider variables.

## Verification
- Python compileall: PASS.
- Backend automated tests: 35 passed.
- Frontend production build could not be executed in this isolated environment because npm dependency installation timed out; source changes are included for Vercel/CI build verification.

## External infrastructure required for live provider results
The application code is wired, but live third-party functionality requires environment credentials/services. Missing credentials are reported as provider-not-configured; no fake security verdict is produced.
- OPENAI_API_KEY (+ OPENAI_MODEL)
- VIRUSTOTAL_API_KEY
- GOOGLE_SAFE_BROWSING_API_KEY
- ABUSEIPDB_API_KEY
- CLAMAV_HOST / CLAMAV_PORT
- YARA_RULES_PATH and yara-python on the backend runtime
- SANDBOX_API_URL / SANDBOX_API_KEY (isolated external sandbox)
- STRIPE_SECRET_KEY / STRIPE_WEBHOOK_SECRET / STRIPE_PRO_PRICE_ID / STRIPE_TEAM_PRICE_ID

Do not commit real secrets to GitHub. Configure them in the deployment environment.
