from getpass import getpass
from sqlalchemy import select
from database import SessionLocal
from models import AdminUser
from security import hash_password


def create_admin():
    username = input("Enter admin username: ").strip()

    if not username or len(username) > 100:
        print("Invalid username")
        return

    with SessionLocal() as db:
        existing_admin = db.scalar(
            select(AdminUser).where(
                AdminUser.username == username
            )
        )

        if existing_admin is not None:
            print("Admin already exists")
            return

        password = getpass("Enter admin password: ")
        confirm_password = getpass("Confirm admin password: ")

        if password != confirm_password:
            print("Passwords do not match")
            return

        if not 12 <= len(password) <= 128:
            print("Password must contain 12 to 128 characters")
            return

        new_admin = AdminUser(
            username=username,
            password_hash=hash_password(password),
            is_active=True,
        )

        db.add(new_admin)
        db.commit()

        print("Admin account created successfully")


if __name__ == "__main__":
    create_admin()