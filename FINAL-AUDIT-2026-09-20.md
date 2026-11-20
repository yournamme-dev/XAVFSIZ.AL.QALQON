# Final audit — 2026-09-20

This package was re-audited after the browser acceptance session.

## Verified in this build environment
- Backend automated suite: **31 passed**.
- Exact profile/offer regression phrase detects urgency, money, prize/reward and Telegram/off-platform signals.
- DOCX content extraction regression passes.
- Unreadable/scanned PDF is not falsely presented as content-analyzed.
- AbuseIPDB IP adapter returns transparent `configured:false` when no key exists.

## Corrected in this pass
- Dashboard hardcoded security numbers and fake recent activity removed; current guest/account scan history drives metrics.
- Top search now routes URL/domain, email and message input into the corresponding scanner.
- Threat Intelligence IP/domain/URL/hash/IOC pages no longer fall through to message heuristics.
- Added AbuseIPDB IP adapter; URL uses Safe Browsing, hash uses VirusTotal when configured.
- Website/TLS/header/DNS pages use local URL evidence and explicitly state network/reputation checks are not complete.
- Malware Detection/YARA/Sandbox no longer display a full REAL API safety verdict from static file metadata; provider-required/static semantics are shown.
- Team A’zolar page now supports team selection and member add/remove against FastAPI/PostgreSQL. Roles/permissions display real stored roles. Team-specific audit log remains explicitly unavailable rather than fabricated.
- Billing subpages no longer repeat the same plan list as if subscription/usage/invoices existed. Provider-dependent areas are explicit.
- Reports no longer fall back to fabricated/local demo history when backend history fails.
- Language choice is persisted. Full 8-language translation of all app-owned strings is not implemented in this package and must not be represented as complete i18n.

## Provider-required by design
- Free-form generative AI.
- OCR/Vision for screenshots and scanned PDFs.
- VirusTotal / Google Safe Browsing / AbuseIPDB unless backend keys are configured.
- Dynamic malware sandbox and true YARA engine.
- Payment checkout/invoices.
- 2FA OTP/TOTP provider.

## Build note
Frontend dependency installation could not complete in the artifact environment because `npm install` hit the execution time limit before `node_modules` was created. Therefore this report does **not** claim a fresh frontend production-build PASS. Backend tests are real and passed 31/31.
