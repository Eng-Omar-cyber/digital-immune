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
from models import AdminUser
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


def get_secret_key():
    secret = os.getenv("DIGITAL_IMMUNE_JWT_SECRET")

    if not secret or len(secret) < 32:
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration unavailable",
        )

    return secret


def create_access_token(admin_id: int):
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(admin_id),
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


def get_current_admin(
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
            options={"require": ["sub", "iat", "exp"]},
        )

        admin_id = int(payload["sub"])

    except (jwt.InvalidTokenError, ValueError, TypeError):
        raise credentials_exception

    admin = db.get(AdminUser, admin_id)

    if admin is None or not admin.is_active:
        raise credentials_exception

    return admin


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

    if len(form_data.password) > 128:
        raise invalid_credentials

    admin = db.scalar(
        select(AdminUser).where(
            AdminUser.username == form_data.username
        )
    )

    if admin is None:
        verify_password(form_data.password, DUMMY_HASH)
        raise invalid_credentials

    if not verify_password(
        form_data.password,
        admin.password_hash,
    ):
        raise invalid_credentials

    if not admin.is_active:
        raise invalid_credentials

    access_token = create_access_token(admin.admin_id)

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@router.get("/me", response_model=AdminProfile)
def get_admin_profile(
    admin: Annotated[
        AdminUser, Depends(get_current_admin)
    ],
):
    return {
        "admin_id": admin.admin_id,
        "username": admin.username,
        "is_active": admin.is_active,
    }