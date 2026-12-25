"""Add controller ledger only, preserving existing MT-1 test database."""
import os
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from sqlalchemy.dialects import sqlite
from sqlalchemy.schema import CreateTable
from database import Base
from models import ControllerCommand

TABLE = ControllerCommand.__table__
EXPECTED = set(Base.metadata.tables) - {TABLE.name}


def migrate(path, backup_dir):
    path = Path(path).resolve()
    if not path.is_file():
        raise RuntimeError("Integration database not found")
    with closing(sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, isolation_level=None)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if not EXPECTED.issubset(names):
            raise RuntimeError("Batch 1 migration must be completed first")
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Existing database integrity check failed")
        if TABLE.name in names:
            columns = {r[1] for r in db.execute("PRAGMA table_info(Controller_Command)")}
            if columns != set(TABLE.columns.keys()):
                raise RuntimeError("Incompatible existing Controller_Command table")
            fks = list(db.execute("PRAGMA foreign_key_list(Controller_Command)"))
            action_fks = [r for r in fks if r[2]=="Response_Action"]
            if {(r[3],r[4]) for r in action_fks} != {("company_id","company_id"),("action_id","action_id")} or len({r[0] for r in action_fks})!=1:
                raise RuntimeError("Controller command ownership constraint missing")
            print("Batch 3 table already exists; no changes made.")
            return None
        backup_dir=Path(backup_dir)
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup=backup_dir/("before_mt1_batch3_"+datetime.now().strftime("%Y%m%d_%H%M%S_%f")+".db")
        with closing(sqlite3.connect(backup)) as dst:
            db.backup(dst)
            if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("Backup integrity check failed")
        print("Backup:", backup)
        db.execute("BEGIN IMMEDIATE")
        try:
            counts={n:db.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0] for n in EXPECTED}
            db.execute(str(CreateTable(TABLE).compile(dialect=sqlite.dialect())))
            for n, count in counts.items():
                assert db.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0]==count
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchone():
                raise RuntimeError("Batch 3 migration integrity check failed")
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
    print("MT-1 BATCH 3 MIGRATION SUCCESS: Controller_Command created; existing records preserved.")
    return backup


if __name__ == "__main__":
    if os.getenv("DIGITAL_IMMUNE_DB_MODE") != "integration":
        raise SystemExit("Integration mode required")
    migrate(Path(__file__).resolve().parent/"digital_immune_test.db", Path.home()/"DigitalImmune-backups")
