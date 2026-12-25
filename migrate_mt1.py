"""MT-1 migration. Only an already company-owned integration DB is accepted."""
import os
import sqlite3
from pathlib import Path
from datetime import datetime
from contextlib import closing
from sqlalchemy.dialects import sqlite
from sqlalchemy.schema import CreateTable, CreateIndex
from database import Base
import models
from device_profiles import PROFILES, LEGACY_DEMO_TYPES

EXPECTED = {
    "Company", "Admin_User", "IoT_Device", "Traffic_Observation",
    "Security_Incident", "Detection_Event", "Response_Action",
    "Recovery_Approval", "Detection_Result", "Detection_Result_Event",
}


def migrate(path, backup_dir):
    path = Path(path).resolve()
    if not path.is_file():
        raise RuntimeError("Database does not exist")
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup = backup_dir / ("before_mt1_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f") + ".db")
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if tables != EXPECTED:
            raise RuntimeError(f"Unexpected or already migrated schema: {sorted(tables)}")
        if db.execute("SELECT 1 FROM sqlite_schema WHERE type IN ('view','trigger')").fetchone():
            raise RuntimeError("Custom views/triggers need manual migration review")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("Source contains foreign key violations")
        with closing(sqlite3.connect(backup)) as dst:
            db.backup(dst)
            if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Backup integrity check failed")
        print("Backup:", backup)
        db.execute("PRAGMA foreign_keys=OFF")
        db.execute("BEGIN IMMEDIATE")
        try:
            old = {t: [dict(r) for r in db.execute(f'SELECT * FROM "{t}"')] for t in EXPECTED}
            companies = {r["company_id"] for r in old["Company"]}
            devices = {r["device_id"]: r for r in old["IoT_Device"]}
            incidents = {r["incident_id"]: r for r in old["Security_Incident"]}
            actions = {r["action_id"]: r for r in old["Response_Action"]}
            results = {r["result_id"]: r for r in old["Detection_Result"]}
            # No ownership is guessed or defaulted. Prior migration established ownership.
            for r in old["Admin_User"]:
                if r.get("company_id") not in companies:
                    raise RuntimeError("Unassigned admin; map ownership explicitly")
                r["role"] = "company_admin"
                r["account_status"] = "Active" if r["is_active"] else "Disabled"
            for r in old["IoT_Device"]:
                if r.get("company_id") not in companies:
                    raise RuntimeError("Unassigned device; map ownership explicitly")
                if r["device_type"] not in PROFILES:
                    mapped = LEGACY_DEMO_TYPES.get(r["external_device_id"])
                    if mapped is None:
                        raise RuntimeError(f"Device {r['device_id']} needs an explicit type mapping")
                    r["device_type"] = mapped
                # Legacy devices were not provisioned for the MT-1 broker namespace.
                r["provisioning_status"] = "Pending"
            for name in ("Traffic_Observation", "Security_Incident", "Detection_Event", "Detection_Result"):
                for r in old[name]:
                    r["company_id"] = devices[r["device_id"]]["company_id"]
                    if name == "Security_Incident":
                        r["legacy_severity"] = r["severity"]
                        r["severity"] = r["severity"].upper()
            for r in old["Response_Action"]:
                r["is_legacy"] = True
                incident = incidents[r["incident_id"]]
                r["device_id"] = incident["device_id"]
                r["company_id"] = devices[r["device_id"]]["company_id"]
            for r in old["Recovery_Approval"]:
                r["company_id"] = actions[r["action_id"]]["company_id"]
            for r in old["Detection_Result_Event"]:
                result = results[r["result_id"]]
                r["device_id"] = result["device_id"]
                r["company_id"] = result["company_id"]
            # Rebuild on the same file in one transaction. Source data retained in memory and verified backup.
            for name in ["Detection_Result_Event", "Recovery_Approval", "Response_Action",
                         "Detection_Event", "Detection_Result", "Traffic_Observation",
                         "Security_Incident", "IoT_Device", "Admin_User", "Company"]:
                db.execute(f'DROP TABLE "{name}"')
            dialect = sqlite.dialect()
            for table in (t for t in Base.metadata.sorted_tables if t.name != "Controller_Command"):
                db.execute(str(CreateTable(table).compile(dialect=dialect)))
            rows = dict(old)
            rows["Action_Approval"] = rows.pop("Recovery_Approval")
            rows["Company_Invitation"] = []
            for table in (t for t in Base.metadata.sorted_tables if t.name != "Controller_Command"):
                for r in rows[table.name]:
                    columns = list(r)
                    if set(columns) != set(table.columns.keys()):
                        raise RuntimeError(f"Unexpected columns: {table.name}: {columns}")
                    names = ", ".join(f'"{c}"' for c in columns)
                    placeholders = ", ".join("?" for _ in columns)
                    db.execute(f'INSERT INTO "{table.name}" ({names}) VALUES ({placeholders})',
                               tuple(r[c] for c in columns))
                actual = db.execute(f'SELECT COUNT(*) FROM "{table.name}"').fetchone()[0]
                if actual != len(rows[table.name]):
                    raise RuntimeError(f"Row count mismatch: {table.name}")
            for table in (t for t in Base.metadata.sorted_tables if t.name != "Controller_Command"):
                for idx in table.indexes:
                    db.execute(str(CreateIndex(idx).compile(dialect=dialect)))
            errors = db.execute("PRAGMA foreign_key_check").fetchall()
            if errors:
                raise RuntimeError(f"MT-1 foreign key validation failed: {list(map(tuple, errors))}")
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("MT-1 integrity check failed")
            db.execute("COMMIT")
            print("MT-1 ownership migration committed; historical rows preserved.")
            for table in (t for t in Base.metadata.sorted_tables if t.name != "Controller_Command"):
                print(table.name, len(rows[table.name]))
        except BaseException:
            db.execute("ROLLBACK")
            raise
        finally:
            db.execute("PRAGMA foreign_keys=ON")
    return backup


if __name__ == "__main__":
    if os.getenv("DIGITAL_IMMUNE_DB_MODE") != "integration":
        raise SystemExit("Integration mode is required")
    migrate(Path(__file__).resolve().parent / "digital_immune_test.db",
            Path.home() / "DigitalImmune-backups")
