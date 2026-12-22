import os

from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


BASE_DIR = Path(__file__).resolve().parent

DATABASE_MODE = os.getenv(
    "DIGITAL_IMMUNE_DB_MODE",
    "local",
)

if DATABASE_MODE == "local":
    DB_PATH = BASE_DIR / "digital_immune.db"

elif DATABASE_MODE == "integration":
    DB_PATH = BASE_DIR / "digital_immune_test.db"

else:
    raise RuntimeError("Invalid database mode")


DATABASE_URL = f"sqlite:///{DB_PATH.as_posix()}"


engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)


@event.listens_for(engine, "connect")
def enable_foreign_keys(
    dbapi_connection,
    connection_record,
):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()