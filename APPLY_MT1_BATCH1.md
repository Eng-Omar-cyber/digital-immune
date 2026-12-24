# MT-1 Batch 1 application (Windows)
Files are complete replacements or new files, not truncated excerpts. database.py and security.py unchanged and excluded from the transfer. Stop Uvicorn. Stay on feature/multi-tenant. Before copying, back up every replaced source file outside the repository and retain your previous DB backups. This batch expects the previously migrated integration database containing Company, company_id on Admin_User and IoT_Device, and the eight remaining old tables. It does not migrate local/production DB and does not assign arbitrary companies to records.

1. Copy package .py files and documents into project root; do not replace .env, requirements, dashboard, or DB files.
2. In PowerShell from project root:
   ```powershell
   $env:DIGITAL_IMMUNE_DB_MODE = "integration"
   .\.venv\Scripts\python.exe test_mt1_migration.py
   .\.venv\Scripts\python.exe test_mt1_batch1.py
   .\.venv\Scripts\python.exe migrate_mt1.py
   .\.venv\Scripts\python.exe seed_integration_devices.py
   ```
   Stop on error, do not force or rerun the migration if already migrated. The first two commands use independent synthetic/in-memory databases. Migration writes only the existing integration DB in a single transaction after a validated backup in $HOME\DigitalImmune-backups. Restore the exact printed before_mt1 backup only while no process is using the database if rollback is necessary; do not delete or overwrite original local DB. If source schema or ownership differs, migration rejects; send output without secrets.
3. Existing demo admin accounts A/B/C and their assigned devices are preserved. Legacy device IDs remain fixed, known old type mappings use the agreed five device registry IDs. All pre-MT-1 devices intentionally Pending until real provisioning verifies new ACLs. Seeder adds missing five types for A and B only; it preserves any existing matching type. Existing Company C from earlier test is preserved: use a fresh named company when demonstrating invitation, or a fresh empty test DB for the final A/B/C scripted demo; do not delete existing data.
4. `create_admin.py` now bootstraps a limited platform operator locally, not a Company Admin. Real new company administration will be through the invitation endpoints in batch 2.
5. Configure separate secrets and scopes before starting actual service integration. Don't paste secrets into chat. The test scripts set ephemeral test-only credentials internally. Never put .env or tokens in Git.
6. Startup only in integration mode after migration: ` .\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 `. Old test_device_identity.py and test_recovery.py are for superseded contracts, not current regression tests. No controller result/SMTP claims; batch 1 is a data/identity/detection/tenant bridge, not full delivery.
