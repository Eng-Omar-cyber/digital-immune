import sqlite3

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "digital_immune.db"


def migrate():
    if not DB_PATH.is_file():
        raise SystemExit("Database file not found")

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    backup_path = BASE_DIR / (
        f"digital_immune_backup_{timestamp}.db"
    )

    with closing(sqlite3.connect(DB_PATH)) as db:

        columns = db.execute(
            'PRAGMA table_info("IoT_Device")'
        ).fetchall()

        if not columns:
            raise SystemExit("IoT_Device table not found")

        with closing(sqlite3.connect(backup_path)) as backup:
            db.backup(backup)

        print(f"Backup created: {backup_path.name}")

        column_names = [column[1] for column in columns]

        before = db.execute(
            'SELECT COUNT(*) FROM "IoT_Device"'
        ).fetchone()[0]

        try:
            db.execute("BEGIN IMMEDIATE")

            if "external_device_id" not in column_names:
                db.execute(
                    '''
                    ALTER TABLE "IoT_Device"
                    ADD COLUMN external_device_id VARCHAR(100)
                    '''
                )

                print("External device ID column added")

            else:
                print("External device ID column already exists")

            db.execute(
                '''
                CREATE UNIQUE INDEX IF NOT EXISTS
                uq_iot_device_external_id
                ON "IoT_Device" (external_device_id)
                '''
            )

            after = db.execute(
                'SELECT COUNT(*) FROM "IoT_Device"'
            ).fetchone()[0]

            if before != after:
                raise RuntimeError("Device count mismatch")

            db.commit()

        except Exception:
            db.rollback()
            raise

        print(f"Devices before migration: {before}")
        print(f"Devices after migration: {after}")
        print("Migration completed successfully")


if __name__ == "__main__":
    migrate()