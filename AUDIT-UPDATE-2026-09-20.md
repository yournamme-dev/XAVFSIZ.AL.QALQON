# Audit update — 2026-09-20

Source: user supplied DOCUMENT-CONTENT-HOTFIX ZIP.

Changes in this package:
- Kept same-origin `/api/v1` browser proxy architecture.
- Confirmed Profile/Offer regression coverage for urgency, money, reward and Telegram/off-platform signals.
- Replaced generic Settings labels with page-specific settings copy while preserving FastAPI → PostgreSQL persistence.
- Added explicit 2FA provider-required disclosure; no fake 2FA success.
- Replaced Education placeholders with useful local Cyber Academy, guides, scam library and safety-test content. These pages no longer claim a missing backend provider for static educational content.
- Existing URL reputation, image OCR/Vision, generative AI, payment checkout and external threat providers remain provider-dependent and must not be presented as active unless configured.

Verification in this environment:
- Backend pytest: 30 passed.
- Frontend production build could not be re-run because dependency installation did not complete within the execution time limit; therefore this package does not claim a fresh frontend build PASS from this environment.
