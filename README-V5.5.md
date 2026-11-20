# XAVFSIZ · DA · QALQON V5.5
V5.5 keeps the verified V5.4 PostgreSQL/FastAPI/Next.js baseline and expands the evidence-first backend.

Real API endpoints: URL, message/scam, email/phishing-content, universal text/URL routing, static file metadata/hash scanning, scan history/filter/detail/delete, and evidence-grounded assistant explanation. Raw message/email bodies are not persisted; files are not stored. File analysis is static and does not claim antivirus/sandbox coverage. External threat intelligence and generative AI remain explicit future integrations rather than simulated verdicts.

Local Windows startup uses PostgreSQL 17 service on 5432 and does not require Docker. Set backend/.env DATABASE_URL to your local credentials before starting.
