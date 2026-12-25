# MT-1 Batch 3: signed Controller integration (Windows)
Prerequisites: Batch 1 + 2 installed, integration database migrated, on feature/multi-tenant. Stop Uvicorn. Keep actual database, .env, dashboard, and previous migration test Windows fix unchanged. Copy only archive files over current source, after backing up existing files outside the repository.

1. Check that the environment has cryptography and PyJWT; if needed install PyJWT[crypto] in the existing venv.
2. Run tests, separately:
```powershell
$env:DIGITAL_IMMUNE_DB_MODE = "integration"
.\.venv\Scripts\python.exe test_mt1_batch3.py
.\.venv\Scripts\python.exe test_mt1_batch1.py
.\.venv\Scripts\python.exe test_mt1_batch2.py
```
Each must report ALL MT-1 BATCH ... TESTS PASSED. Tests use separate synthetic DB, generated temporary key pair and mock Controller/SMTP. They do not send actual MQTT commands or email. Batch 1 regression now expects 409 rather than 503 for authenticated result before issuance, since real result route exists; still expects 503 for the pull without configured signing key.
3. Only after passing, add the new table to the integration DB:
```powershell
.\.venv\Scripts\python.exe migrate_mt1_batch3.py
```
It creates Controller_Command only, checks foreign keys and integrity, backs up before change. Expected MT-1 BATCH 3 MIGRATION SUCCESS. An already compatible table is left untouched. Do not run migrate_mt1.py again. If error, stop and retain backup without overwriting the source DB.
4. Generate a real local key pair once after tests/migration:
```powershell
.\.venv\Scripts\python.exe generate_controller_keys.py
```
Keep private key in your local profile, restrict permissions; share only the public PEM with Awn over a trusted channel. Set DIGITAL_IMMUNE_CONTROLLER_PRIVATE_KEY_FILE to printed private PEM path in your runtime shell. No credentials stored in examples. No key is included in this package. All service tokens and scopes remain as in prior agreements. Configure trusted HTTPS when connecting different devices. No MQTT isolation at the network level.

The Controller needs to implement signature verification, fresh approval retrieval, durable action ledger and durable result delivery; the local test simulates those calls, never executes Mosquitto operations. Actual verification requires Awn's service. Backend retains Pending after an uncertain, previously authorized command without result; no automatic re-execution or fake result. A recovery blocked by additional unresolved high/critical incidents remains blocked for manual investigation.

Rollback: stop service, restore backed-up source files. If no new operation records are needed, restore the exact pre-Batch-3 verified DB backup only after ensuring no process is using it; do not delete the original data. If operations have been recorded since migration, preserve the new DB and review reconciliation instead of discarding history. The old test_device_identity.py and test_recovery.py are superseded by current regression suites and should not be treated as passed.
