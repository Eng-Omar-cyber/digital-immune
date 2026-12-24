# MT-1 Batch 2: company onboarding (Windows)
Prerequisite: Batch 1 installed and integration DB successfully migrated; operator bootstrapped. No database migration, seeding, password reset, or modification to existing dashboard required. The existing Company_Invitation table is used. Keep working on feature/multi-tenant. Stop Uvicorn (Ctrl+C).

Copy only these complete replacement/new files from the ZIP into the project root:
- main.py (replacement of Batch 1 main)
- invitation_mail.py (new)
- invitations_api.py (new)
- test_mt1_batch2.py (new)
- backend_integration_contract.md and backend_config_example.json (updated)
- openapi_mt1_batch2.json, mt1_batch2_test_results.txt, mt1_batch2_regression_results.txt (evidence)
- APPLY_MT1_BATCH2.md (this file)

Back up source files being replaced outside Git before copying. Do not copy any database, .env, dashboard, or existing tests from another version.

Run from project root:
```powershell
$env:DIGITAL_IMMUNE_DB_MODE = "integration"
.\.venv\Scripts\python.exe test_mt1_batch2.py
if ($LASTEXITCODE -ne 0) { throw "Batch 2 test failed" }
.\.venv\Scripts\python.exe test_mt1_batch1.py
if ($LASTEXITCODE -ne 0) { throw "Batch 1 regression failed" }
```
The tests override DB and SMTP with synthetic test fixtures, never send email and never write the existing integration DB. Expect both ALL MT-1 ... TESTS PASSED summaries. No need to rerun migrate_mt1.py, seed_integration_devices.py or create_admin.py. Do not run older test_recovery.py/test_device_identity.py yet: they use superseded contracts.

## Real delivery, only after the local test
Configure an authorized SMTP sender and team-owned test recipient outside source code. Set environment variables for the same PowerShell session that will launch Uvicorn; see backend_config_example.json. Do not use placeholder values. Port 587 with starttls or 465 with ssl, depending on your provider. The public origin must be trusted and reachable. HTTP 127.0.0.1 is accepted only for a local demo opened on the same machine. Provider credentials are not included; do not share them in chat or screenshots. Yazan's activation page is not included; integrate it before the full email-link demonstration. A browser using the email's local URL on a different device cannot reach your loopback server.

Test actual invite via Swagger after authenticating as the operator and configuring email. Use a fresh company/email on which the team has consent. A 201 with delivery_status Failed means company and invitation are persisted, but email did not send; fix configuration and use resend for that invitation ID. Never create a duplicate to retry. Verify delivery in the authorized inbox; Sent is SMTP acceptance, not proof of inbox receipt. Do not screenshot the token or password. Real SMTP and frontend integration remain unverified as of this batch.

If you need to revert source only, stop server and restore backed-up files. Keep database unchanged; Batch 2 creates no new tables and the existing schema supports invitations. Preserve history of any invitations that have already been created.
