# Logic hotfix — 2026-09-20

Verified backend regression suite: **28 passed**.

Changes:
- Profile/Offer scam heuristics now detect `now`, `send $`, `reward`, and Telegram/off-platform contact signals.
- Added regression test for the exact scam sample found during browser acceptance testing.
- Image/Screenshot and Document results are explicitly marked **STATIC API / CONTENT PROVIDER REQUIRED** and no longer present a static-only zero as a complete safety score.
- URL results are marked **LOCAL API / REPUTATION NOT CHECKED** until an external reputation provider is configured.
- Scanner result UI surfaces backend limitations.
- Next.js development indicator is disabled. The black `N` was Next.js Dev Tools, not the XAVFSIZ brand; production never needs it and it is hidden in development rather than impersonated as a DA logo.

External-provider capabilities remain provider-required and are not claimed active: generative AI, OCR/Vision/document content extraction, external URL/hash reputation.
