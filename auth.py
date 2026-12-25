import os
import jwt

from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Response,
)

from fastapi.security import (
    OAuth2PasswordBearer,
    OAuth2PasswordRequestForm,
)

from sqlalchemy import select
from sqlalchemy.orm import Session
from pydantic import BaseModel

from database import get_db
from models import AdminUser, Company
from security import hash_password, verify_password


router = APIRouter(prefix="/auth", tags=["Authentication"])

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="auth/login"
)

DUMMY_HASH = hash_password("DummyPasswordForVerification")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str


class AdminProfile(BaseModel):
    admin_id: int
    username: str
    is_active: bool
    role: str
    company_id: int | None
    company_code: str | None = None
    company_name: str | None = None


def get_secret_key():
    secret = os.getenv("DIGITAL_IMMUNE_JWT_SECRET")

    if not secret or len(secret) < 32:
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration unavailable",
        )

    return secret


def create_access_token(admin_id: int, company_id: int | None, role: str = 'company_admin'):
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(admin_id),
        "company_id": company_id,
        "role": role,
        "token_use": "dis_user",
        "iat": now,
        "exp": now + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        ),
    }

    return jwt.encode(
        payload,
        get_secret_key(),
        algorithm=ALGORITHM,
    )


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: Annotated[Session, Depends(get_db)],
):
    credentials_exception = HTTPException(
        status_code=401,
        detail="Invalid or expired access token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    secret = get_secret_key()

    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            options={"require": ["sub", "iat", "exp", "role", "token_use"]},
        )

        admin_id = int(payload["sub"])
        company_id = payload["company_id"]
        role = payload["role"]
        if admin_id <= 0 or payload["token_use"] != "dis_user":
            raise credentials_exception
        if role == "company_admin":
            if type(company_id) is not int or company_id <= 0:
                raise credentials_exception
        elif role == "platform_operator":
            if company_id is not None:
                raise credentials_exception
        else:
            raise credentials_exception

    except (jwt.InvalidTokenError, ValueError, TypeError, KeyError):
        raise credentials_exception

    admin = db.get(AdminUser, admin_id)

    if (admin is None or not admin.is_active or admin.account_status != "Active"
            or admin.role != role or admin.company_id != company_id):
        raise credentials_exception
    if role == "company_admin":
        company = db.get(Company, company_id)
        if company is None or not company.is_active:
            raise credentials_exception
    return admin


def get_current_admin(
    user: Annotated[AdminUser, Depends(get_current_user)],
):
    if user.role != "company_admin":
        raise HTTPException(403, "Company admin required")
    return user


def get_platform_operator(
    user: Annotated[AdminUser, Depends(get_current_user)],
):
    if user.role != "platform_operator":
        raise HTTPException(403, "Platform operator required")
    return user


@router.post("/login", response_model=TokenResponse)
def login(
    form_data: Annotated[
        OAuth2PasswordRequestForm, Depends()
    ],
    db: Annotated[Session, Depends(get_db)],
    response: Response,
):
    invalid_credentials = HTTPException(
        status_code=401,
        detail="Incorrect username or password",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if len(form_data.password) > 128 or len(form_data.username) > 254:
        raise invalid_credentials

    admin = db.scalar(
        select(AdminUser).where(
            AdminUser.username == (form_data.username.strip().lower() if "@" in form_data.username else form_data.username)
        )
    )

    if admin is None:
        verify_password(form_data.password, DUMMY_HASH)
        raise invalid_credentials

    if not verify_password(
        form_data.password,
        admin.password_hash or DUMMY_HASH,
    ):
        raise invalid_credentials

    if not admin.is_active or admin.account_status != "Active" or not admin.password_hash:
        raise invalid_credentials
    if admin.role == "company_admin":
        company = db.get(Company, admin.company_id)
        if company is None or not company.is_active:
            raise invalid_credentials
    elif admin.role != "platform_operator" or admin.company_id is not None:
        raise invalid_credentials

    access_token = create_access_token(admin.admin_id, admin.company_id, admin.role)

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@router.get("/me", response_model=AdminProfile)
def get_admin_profile(
    admin: Annotated[
        AdminUser, Depends(get_current_user)
    ],
    db: Annotated[Session, Depends(get_db)],
):
    company = db.get(Company, admin.company_id) if admin.company_id is not None else None
    return {
        "admin_id": admin.admin_id,
        "username": admin.username,
        "is_active": admin.is_active,
        "role": admin.role,
        "company_id": admin.company_id,
        "company_code": company.company_code if company else None,
        "company_name": company.company_name if company else None,
    }