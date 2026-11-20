# XAVFSIZ · DA · QALQON — FINAL STARTUP RELEASE 1.0

Evidence-first cybersecurity startup release.

## Real backend flows
- URL scan
- Message / scam / phishing heuristic scan
- Email content scan
- Universal text/URL routing
- File static analysis (SHA-256, extension, magic signature, double-extension checks)
- Evidence Layer → Risk Engine
- PostgreSQL scan persistence, history, detail and delete
- Evidence-grounded assistant explanation
- Health/readiness endpoints

## Security principles
AI does not invent security verdicts. Scanner evidence is scored by the Risk Engine and explanations are grounded in stored evidence. Uploaded file bytes are not persisted by the scan repository. Message/email raw content is fingerprinted before persistence.

## External integrations
Threat-intelligence feeds, malware sandbox/dynamic execution, OCR and a generative-AI provider require external services/keys. The application must not label those capabilities as active until configured.
