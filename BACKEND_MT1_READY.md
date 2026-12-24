# Digital Immune — Omar S1 integration-ready checklist

Release MT-1, 2026-12-24. See backend_integration_contract.md and OpenAPI. The code and local smoke checks reached the integration stage, not completed end-to-end integration.

## Local operation, Windows
- Project branch: feature/multi-tenant. Keep original DB untouched. Use digital_immune_test.db only.
- Existing operator and 3 companies from early tests were preserved, Company D was onboarded through real SMTP and activation API, new device #11 accepted and a foreign device rejected. Real email test passed on Windows; link activation screen remains Yazan's frontend responsibility.
- 18 runtime settings encrypted under the Windows account in $HOME\DigitalImmune-keys\integration_settings.clixml. No real secrets inside repository or this handoff. Keep private PEM outside repo and accessible to the Backend account only. Do not send the CLIXML file.
- Service endpoints for actual host credentials: detection profiles 200, provisioning profiles 200, controller pull 200, using local TestClient. Actual physical MQTT integration remains pending.
- Start the same-machine backend with `.\start_integration.ps1`. This launcher restores the 18 settings, then starts Uvicorn on loopback 127.0.0.1:8000. It does not configure remote access. The new launcher is authored for the demonstrated Windows setup; run it on the host to confirm. If your terminal policy blocks a trusted locally extracted .ps1, set process-only RemoteSigned and inspect/unblock only the trusted script. No disabling permanent execution policy. The server intentionally refuses company operations outside integration mode.
- Open http://127.0.0.1:8000/docs for Swagger. Across computers use a team-controlled reachable HTTPS endpoint with certificate validation, not another PC's 127.0.0.1. Configure an appropriate activation origin before sending invites for remote recipients.
- Run `.\.venv\Scripts\python.exe verify_integration_db.py` with DIGITAL_IMMUNE_DB_MODE=integration. The verification opens DB read-only. Does not print passwords or tokens.
- Regression suites: test_mt1_batch1.py, test_mt1_batch2.py, test_mt1_batch3.py and test_mt1_migration.py. Tests isolated from live database; never rerun actual migrations once applied. Previous legacy test_device_identity.py and test_recovery.py use superseded contracts and are not claimed passing. Use new suites. Before handoff check python -m pip check and requirements for FastAPI, SQLAlchemy, Pydantic, Uvicorn, pwdlib[argon2], PyJWT[crypto], python-multipart, httpx (test). Don't replace existing requirements blindly.
- Keep .env, .db and backup copies, .pem private keys, .clixml secrets, .venv, __pycache__, and credential screenshots out of Git. Inspect staged filenames and diff privately before committing; don't share diffs containing secrets.
- Invite real SMTP test proves receipt and API activation, not actual Yazan UI; screenshots must exclude email token and Curl authorization header. Used invite token shown previously was rotated with resend.

## Credential delivery (not in package)
- Ahmed: ONLY DIGITAL_IMMUNE_DETECTION_TOKEN via private trusted channel.
- Awn: ONLY DIGITAL_IMMUNE_PROVISIONING_TOKEN, DIGITAL_IMMUNE_CONTROLLER_TOKEN, and controller_public.pem; verify public key fingerprint using Get-FileHash -Algorithm SHA256. Separate MQTT credentials are Awn's work. Never share private signing PEM.
- Yazan: no service token, no JWT secret. Use frontend login and returned user JWT (operator or company admin). Provide an authorized demo account method, not real personal credentials.
- All share common public technical documents and approved contracts. Current scopes '*' for trusted central services only; roles still limited. No network-level isolation. No real passwords or API keys included in files.

## Final E2E order
1. Start Backend + broker + authorized service processes on accessible test network or one machine. Validate identities and communication.
2. Awn gets device profiles, provisions only Pending devices, confirms Ready; no bypass of quarantine state.
3. Ahmed receives company-scoped eight-field MQTT telemetry observations; posts all 14-field detection results with X-Company-ID; verify one new, one identical replay, conflict rejection, separate company.
4. Yazan views a company admin dashboard and confirms company isolation; test invitation link page from authorized inbox. New company/device registration must work without hardcoded company lists.
5. Approved HIGH/CRITICAL incident -> Backend Pending action -> Controller pulls and verifies RS256 and live approval -> executes MQTT Dynamic Security and verifies -> result POST -> Quarantined / Contained. Confirm another company's devices unaffected.
6. Recovery requires a new explicit approval, no blocking other high/critical incidents. Verified success changes real state; failure/pending leaves prior state. Persist/replay result and prove no repeated physical execution. Do not bypass blocked/ambiguous action. Run wrong-tenant, invalid signature and duplicate tests.
7. Capture sanitized evidence and complete integration report. The current work is locally tested and ready to coordinate, not a claim that detection, live MQTT or frontend are already connected.
