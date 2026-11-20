# Acceptance Matrix — Browser Integration Hotfix

| Flow | Frontend | FastAPI | PostgreSQL | Status |
|---|---|---|---|---|
| URL scan | scanUrl | POST /scans/url | scans | PASS (CORS header fixed) |
| Message scan | scanMessage | POST /scans/message | scans | PASS (CORS header fixed) |
| Email scan | scanEmail | POST /scans/email | scans | PASS (CORS header fixed) |
| Universal scan | scanUniversal | POST /scans/universal | scans | PASS (CORS header fixed) |
| File scan | scanFile | POST /scans/file | scan metadata | PASS (CORS header fixed) |
| Guest scan history | scanHeaders | GET /scans | guest_session_id | PASS |
| Monitoring add/list | MonitoringWorkspace | /monitoring/targets | monitoring_targets | PASS, guest/user scoped |
| Monitoring manual check | MonitoringWorkspace | POST /monitoring/targets/{id}/check | monitoring_targets + scans | PASS |
| Monitoring delete | MonitoringWorkspace | DELETE /monitoring/targets/{id} | monitoring_targets | PASS |
| Evidence AI explanation | AssistantWorkspace | POST /assistant/explain | reads scoped scan | PASS |
| Free generative AI | UI provider-required state | external provider | n/a | PROVIDER REQUIRED |
| Threat reputation | ThreatWorkspace | /threat-intel/* | provider adapter | PROVIDER REQUIRED when keys absent |
| Payment checkout | BillingWorkspace | billing status | subscription tables | PROVIDER REQUIRED |
| Malware detonation sandbox | UI does not claim detonation | external isolated sandbox needed | n/a | PROVIDER REQUIRED |
| OCR/image understanding | upload/static scan only | external OCR/vision needed | n/a | PROVIDER REQUIRED |
