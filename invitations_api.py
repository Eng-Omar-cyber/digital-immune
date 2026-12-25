"""MT-1 company onboarding. No public signup; invitation secrets are never returned."""
from datetime import timedelta
import hashlib
import secrets
import smtplib
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from auth import get_platform_operator
from database import get_db
from models import AdminUser, Company, CompanyInvitation, utcnow
from security import hash_password
import invitation_mail


router = APIRouter(tags=["Company onboarding"])
Db = Annotated[Session, Depends(get_db)]
Operator = Annotated[AdminUser, Depends(get_platform_operator)]


class InvitationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    company_name: Annotated[StrictStr, Field(min_length=1, max_length=150)]
    admin_email: Annotated[StrictStr, Field(min_length=3, max_length=254)]

    @field_validator("company_name")
    @classmethod
    def name(cls, value):
        value = value.strip()
        if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Invalid company name")
        return value

    @field_validator("admin_email")
    @classmethod
    def email(cls, value):
        return invitation_mail.normalize_email(value)


class InvitationRead(BaseModel):
    invitation_id: int
    company_id: int
    company_name: str
    admin_email: str
    status: Literal["Pending", "Active", "Expired", "Revoked"]
    delivery_status: Literal["Pending", "Sent", "Failed"]


class ActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: Annotated[StrictStr, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
    password: Annotated[StrictStr, Field(min_length=12, max_length=128)]


class ActivateResponse(BaseModel):
    status: Literal["Active"]


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def new_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, token_digest(token)


def effective_status(row: CompanyInvitation):
    if row.status == "Pending" and row.expires_at <= utcnow():
        return "Expired"
    return row.status


def as_response(row: CompanyInvitation, company: Company):
    return InvitationRead(invitation_id=row.invitation_id, company_id=row.company_id,
                          company_name=company.company_name, admin_email=row.admin_email,
                          status=effective_status(row), delivery_status=row.delivery_status)


def fetch_invitation(db: Session, invitation_id: int):
    result = db.execute(
        select(CompanyInvitation, Company).join(Company, Company.company_id == CompanyInvitation.company_id)
        .where(CompanyInvitation.invitation_id == invitation_id)
    ).one_or_none()
    if result is None:
        raise HTTPException(404, "Invitation not found")
    return result


def lock_write(db: Session):
    # get_platform_operator may already have opened a read transaction.
    # SQLite write reservation serializes creation, resends and activation.
    db.rollback()
    db.execute(text("BEGIN IMMEDIATE"))


def check_operator(db: Session, operator_id: int):
    user = db.get(AdminUser, operator_id)
    if (user is None or user.role != "platform_operator" or user.company_id is not None
            or user.account_status != "Active" or not user.is_active):
        raise HTTPException(403, "Platform operator required")


def ttl():
    try:
        return invitation_mail.invitation_ttl_hours()
    except (ValueError, TypeError):
        raise HTTPException(503, "Invitation validity configuration unavailable") from None


def deliver(db, invitation_id, digest, token, email, name, hours):
    # The invitation is committed first, so SMTP failure never loses the account.
    # No transaction is held during external IO. Only update the matching token
    # version, so an overlapping resend cannot be marked Sent by an old attempt.
    try:
        invitation_mail.send_invitation(email=email, company_name=name, token=token, ttl_hours=hours)
        status = "Sent"
    except (smtplib.SMTPException, OSError, ValueError):
        status = "Failed"
    db.execute(update(CompanyInvitation).where(
        CompanyInvitation.invitation_id == invitation_id,
        CompanyInvitation.token_hash == digest
    ).values(delivery_status=status))
    db.commit()
    return as_response(*fetch_invitation(db, invitation_id))


@router.post("/companies/invitations", status_code=201, response_model=InvitationRead,
             responses={200: {"model": InvitationRead, "description": "Existing identical invitation"}})
def create_invitation(body: InvitationCreate, db: Db, operator: Operator, response: Response):
    operator_id = operator.admin_id
    lock_write(db)
    try:
        check_operator(db, operator_id)
        existing = db.scalar(select(AdminUser).where(AdminUser.username == body.admin_email))
        if existing:
            prior = db.scalar(select(CompanyInvitation).where(
                CompanyInvitation.admin_id == existing.admin_id))
            company = db.get(Company, existing.company_id) if existing.company_id is not None else None
            if prior is not None and company is not None and company.company_name == body.company_name:
                response.status_code = 200
                return as_response(prior, company)
            raise HTTPException(409, "Email already registered")
        hours = ttl()
        token, digest = new_token()
        company = Company(company_code="company-" + secrets.token_hex(12),
                          company_name=body.company_name)
        db.add(company)
        db.flush()
        admin = AdminUser(company_id=company.company_id, username=body.admin_email,
                          role="company_admin", account_status="Pending", is_active=False,
                          password_hash=None)
        db.add(admin)
        db.flush()
        row = CompanyInvitation(company_id=company.company_id, admin_id=admin.admin_id,
                                admin_email=body.admin_email, token_hash=digest,
                                expires_at=utcnow() + timedelta(hours=hours))
        db.add(row)
        db.flush()
        invitation_id = row.invitation_id
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Invitation creation conflict") from None
    return deliver(db, invitation_id, digest, token, body.admin_email, body.company_name, hours)


@router.get("/companies/invitations", response_model=list[InvitationRead])
def list_invitations(db: Db, operator: Operator):
    return [as_response(row, company) for row, company in db.execute(
        select(CompanyInvitation, Company).join(Company, Company.company_id == CompanyInvitation.company_id)
        .order_by(CompanyInvitation.invitation_id.desc())
    )]


@router.post("/companies/invitations/{invitation_id}/resend", response_model=InvitationRead)
def resend_invitation(invitation_id: int, db: Db, operator: Operator):
    operator_id = operator.admin_id
    lock_write(db)
    check_operator(db, operator_id)
    row, company = fetch_invitation(db, invitation_id)
    admin = db.get(AdminUser, row.admin_id)
    if (row.status not in ("Pending", "Expired") or row.used_at is not None
            or not company.is_active or admin is None or admin.company_id != company.company_id
            or admin.role != "company_admin" or admin.username != row.admin_email
            or admin.account_status != "Pending" or admin.is_active or admin.password_hash is not None):
        raise HTTPException(409, "Invitation cannot be resent")
    hours = ttl()
    token, digest = new_token()
    row.token_hash = digest
    row.expires_at = utcnow() + timedelta(hours=hours)
    row.status = "Pending"
    row.delivery_status = "Pending"
    name, email = company.company_name, row.admin_email
    db.commit()
    return deliver(db, invitation_id, digest, token, email, name, hours)


@router.post("/auth/activate", response_model=ActivateResponse)
def activate(body: ActivateRequest, db: Db):
    lock_write(db)
    row = db.scalar(select(CompanyInvitation).where(
        CompanyInvitation.token_hash == token_digest(body.token)))
    invalid = HTTPException(400, "Invalid, expired or already used invitation")
    if row is None or effective_status(row) != "Pending" or row.used_at is not None:
        raise invalid
    company = db.get(Company, row.company_id)
    admin = db.get(AdminUser, row.admin_id)
    if (company is None or not company.is_active or admin is None
            or admin.company_id != row.company_id or admin.username != row.admin_email
            or admin.role != "company_admin" or admin.is_active
            or admin.account_status != "Pending" or admin.password_hash is not None):
        raise invalid
    admin.password_hash = hash_password(body.password)
    admin.account_status = "Active"
    admin.is_active = True
    row.status = "Active"
    row.used_at = utcnow()
    db.commit()
    return {"status": "Active"}
