"""Local bootstrap for a platform operator with NO company-operation rights."""
from getpass import getpass
import re

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from database import SessionLocal, DATABASE_MODE
from models import AdminUser
from security import hash_password


def main():
    if DATABASE_MODE != "integration":
        raise SystemExit("Bootstrap restricted to integration mode in batch 1")
    email = input("Platform operator email: ").strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise SystemExit("Invalid email")
    password = getpass("Password (12-128 characters): ")
    if not 12 <= len(password) <= 128 or password != getpass("Confirm password: "):
        raise SystemExit("Invalid or unmatched password")
    with SessionLocal() as db:
        if db.scalar(select(AdminUser).where(AdminUser.username == email)):
            raise SystemExit("Username already exists")
        db.add(AdminUser(username=email, password_hash=hash_password(password),
                         role="platform_operator", account_status="Active",
                         is_active=True, company_id=None))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise SystemExit("Account creation conflict")
    print("Platform operator created (no company operational access).")


if __name__ == "__main__":
    main()
