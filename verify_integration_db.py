"""Read-only verification of the actual Windows integration DB, without credentials."""
import os
import sqlite3
from contextlib import closing
from pathlib import Path


def main():
    if os.getenv("DIGITAL_IMMUNE_DB_MODE") != "integration":
        raise SystemExit("Integration mode required")
    path = Path(__file__).resolve().parent / "digital_immune_test.db"
    if not path.is_file():
        raise SystemExit("Integration DB missing")
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        integrity = db.execute("PRAGMA integrity_check").fetchall()
        violations = db.execute("PRAGMA foreign_key_check").fetchall()
        if integrity != [("ok",)] or violations:
            raise SystemExit("DATABASE INTEGRITY CHECK FAILED")
        names = ("Company","Admin_User","IoT_Device","Company_Invitation","Traffic_Observation",
                 "Detection_Result","Security_Incident","Detection_Event","Detection_Result_Event",
                 "Response_Action","Action_Approval","Controller_Command")
        for name in names:
            print(f"{name}: {db.execute(f'SELECT COUNT(*) FROM {name}').fetchone()[0]}")
        print("\nDevices per company:")
        for row in db.execute("""SELECT c.company_id,c.company_name,COUNT(d.device_id)
                               FROM Company c LEFT JOIN IoT_Device d ON c.company_id=d.company_id
                               GROUP BY c.company_id,c.company_name ORDER BY c.company_id"""):
            print(*row, sep=" | ")
        print("\nProvisioning states:")
        for row in db.execute("SELECT provisioning_status, COUNT(*) FROM IoT_Device GROUP BY provisioning_status"):
            print(*row, sep=" | ")
        print("\nAccounts per role:")
        for row in db.execute("SELECT role,account_status,COUNT(*) FROM Admin_User GROUP BY role,account_status"):
            print(*row, sep=" | ")
    print("INTEGRATION DATABASE CHECK PASSED (read-only)")


if __name__ == "__main__":
    main()
