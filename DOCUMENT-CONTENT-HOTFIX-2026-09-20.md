# Document Content Hotfix — 2026-09-20

## Implemented
- DOCX text extraction locally from OpenXML (`word/document.xml`) without executing embedded content.
- PDF text-layer extraction via `pypdf`.
- TXT/MD/CSV local text extraction.
- Extracted document text is passed through the existing scam/phishing Evidence Layer and Risk Engine.
- Frontend shows a numeric risk score only when document text was actually extracted and analyzed.
- If document text cannot be extracted (for example, image-only/scanned PDF), UI remains STATIC and states that OCR/Vision is required.
- Raw document text is not returned as the scan target and the uploaded file is not persisted by the file scanner.

## Verification in build environment
- Backend regression suite: 30 passed.
- Python compileall: passed.
- Frontend dependency install/build could not be rerun in the build environment because outbound package-network access was unavailable; the user should run `npm install && npm run build` on Windows as the acceptance check.
- `pypdf==6.0.0` was added to backend requirements; Windows setup must rerun `python -m pip install -r requirements.txt`.
