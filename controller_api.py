"""Approved REST controller contract; no MQTT control messages are sent by Backend."""
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from auth import get_current_user
from database import get_db
from controller_signing import sign, signing_settings
from models import (AdminUser, Company, IoTDevice, SecurityIncident, ResponseAction,
                    ActionApproval, ControllerCommand, DetectionResult, utcnow)
from schemas import ResponseActionRead, QuarantineResult, RecoveryResult
from service_auth import bearer, identify_service, get_controller_service, require_company, PREFIX
from tenant_access import get_owned_action

router = APIRouter(tags=["Controller integration"])
Db = Annotated[Session, Depends(get_db)]
Controller = Annotated[tuple, Depends(get_controller_service)]
Auth = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
HIGH = ("HIGH", "CRITICAL")


class CommandFields(BaseModel):
    action_id: int
    incident_id: int
    company_id: int
    device_id: str
    action_type: Literal["Quarantine", "Recovery"]
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    approved_by: int
    approved_at: str


class SignedCommand(CommandFields):
    command_token: str


class ControllerApproval(CommandFields):
    approved: Literal[True]


class AdminApproval(BaseModel):
    action_id: int
    admin_id: int
    username: str
    approved_at: str
    company_id: int
    incident_id: int
    action_type: Literal["Quarantine", "Recovery"]
    approved_by: int
    approved: Literal[True]


def z(value):
    return value.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def lock(db):
    db.rollback()
    db.execute(text("BEGIN IMMEDIATE"))


def action_response(row):
    return ResponseActionRead(action_id=row.action_id, incident_id=row.incident_id,
        action_type=row.action_type, action_status=row.action_status,
        verification_status=row.verification_status,
        created_at=row.created_at.replace(tzinfo=timezone.utc), details=row.details)


def other_high(db, action):
    return db.scalar(select(SecurityIncident.incident_id).where(
        SecurityIncident.company_id == action.company_id,
        SecurityIncident.device_id == action.device_id,
        SecurityIncident.incident_id != action.incident_id,
        SecurityIncident.incident_status != "Resolved",
        SecurityIncident.severity.in_(HIGH)).limit(1))


def live_fields(db, action):
    """Validate approval, ownership, account, device and current incident state."""
    if action.is_legacy or action.action_status != "Pending":
        return None
    approval = db.get(ActionApproval, action.action_id)
    device = db.get(IoTDevice, action.device_id)
    incident = db.get(SecurityIncident, action.incident_id)
    company = db.get(Company, action.company_id)
    if not approval or not device or not incident or not company or not company.is_active:
        return None
    if (approval.company_id != action.company_id or device.company_id != action.company_id
            or incident.company_id != action.company_id or incident.device_id != device.device_id
            or device.provisioning_status != "Ready" or not device.external_device_id):
        return None
    admin = db.get(AdminUser, approval.admin_id)
    if (not admin or not admin.is_active or admin.account_status != "Active"
            or admin.role != "company_admin" or admin.company_id != action.company_id
            or approval.approved_at > utcnow() or incident.severity not in HIGH):
        return None
    if action.action_type == "Quarantine":
        if incident.incident_status != "Open" or device.security_status == "Quarantined":
            return None
    elif action.action_type == "Recovery":
        if incident.incident_status != "Contained" or device.security_status != "Quarantined":
            return None
        verified = db.scalar(select(ResponseAction.action_id).where(
            ResponseAction.company_id == action.company_id,
            ResponseAction.device_id == device.device_id,
            ResponseAction.incident_id == incident.incident_id,
            ResponseAction.action_type == "Quarantine", ResponseAction.is_legacy.is_(False),
            ResponseAction.action_status == "Success",
            ResponseAction.verification_status == "Verified").limit(1))
        if not verified or other_high(db, action) is not None:
            return None
    else:
        return None
    return CommandFields(action_id=action.action_id, incident_id=incident.incident_id,
        company_id=action.company_id, device_id=device.external_device_id,
        action_type=action.action_type, risk_level=incident.severity,
        approved_by=admin.admin_id, approved_at=z(approval.approved_at)).model_dump()


def issue(db, action, fields, prior, key, ttl):
    # Align DB expiry with the JWS whole-second claim.
    now = utcnow().replace(microsecond=0)
    expiry = now + timedelta(seconds=ttl)
    jti = secrets.token_hex(24)
    token = sign(fields, key, jti, now, expiry)
    log = json.loads(prior.issuance_history_json) if prior else []
    log.append({"jti":jti, "issued_at":z(now), "expires_at":z(expiry), "fields":fields})
    if prior is None:
        prior = ControllerCommand(action_id=action.action_id, company_id=action.company_id,
                                  request_details=action.details, result_history_json="[]")
        db.add(prior)
    prior.jti = jti
    prior.command_json = canonical(fields)
    prior.command_token = token
    prior.issued_at = now
    prior.expires_at = expiry
    prior.authorized_at = None
    prior.issuance_history_json = canonical(log)
    return {**fields, "command_token":token}


@router.get("/service/controller/actions", response_model=list[SignedCommand])
def controller_actions(db: Db, controller: Controller):
    key, ttl = signing_settings()
    lock(db)
    query = select(ResponseAction).where(
        ResponseAction.action_status == "Pending", ResponseAction.is_legacy.is_(False)
    ).order_by(ResponseAction.action_id)
    if controller[1] is not None:
        query = query.where(ResponseAction.company_id.in_(controller[1]))
    output = []
    for action in db.scalars(query).all():
        fields = live_fields(db, action)
        if fields is None:
            continue
        prior = db.get(ControllerCommand, action.action_id)
        if prior is not None:
            if prior.expires_at > utcnow():
                if prior.command_json == canonical(fields):
                    output.append({**fields, "command_token":prior.command_token})
                continue
            # Once authorization was checked, controller may have executed.
            # Do not silently issue another command; await its durable result.
            if prior.authorized_at is not None:
                continue
        output.append(issue(db, action, fields, prior, key, ttl))
    db.commit()
    return output


def approval_identity(credentials, db):
    if credentials is None:
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate":"Bearer"})
    # Opaque service credentials must never be treated as user JWTs.
    for prefix in PREFIX.values():
        value = os.environ.get(prefix + "_TOKEN", "")
        if len(value) >= 32 and secrets.compare_digest(value.encode(), credentials.credentials.encode()):
            return "controller", identify_service(credentials, ("controller",))
    user = get_current_user(credentials.credentials, db)
    if user.role != "company_admin":
        raise HTTPException(403, "Company admin required")
    return "admin", user


@router.get("/response-actions/{action_id}/approval", response_model=ControllerApproval | AdminApproval)
def read_approval(action_id: int, db: Db, credentials: Auth):
    role, identity = approval_identity(credentials, db)
    if role == "admin":
        action = get_owned_action(db, identity, action_id)
        approval = db.get(ActionApproval, action_id)
        if approval is None or approval.company_id != action.company_id:
            raise HTTPException(404, "Approval not found")
        approver = db.get(AdminUser, approval.admin_id)
        return AdminApproval(action_id=action_id, admin_id=approval.admin_id,
            username=approver.username, approved_at=z(approval.approved_at),
            company_id=action.company_id, incident_id=action.incident_id,
            action_type=action.action_type, approved_by=approval.admin_id, approved=True)
    lock(db)
    action = db.get(ResponseAction, action_id)
    if action is None:
        raise HTTPException(404, "Action not found")
    require_company(identity, action.company_id)
    entry = db.get(ControllerCommand, action_id)
    fields = live_fields(db, action)
    now = utcnow()
    if (entry is None or entry.expires_at <= now or fields is None
            or entry.command_json != canonical(fields)):
        raise HTTPException(409, "No currently valid issued approval")
    if entry.authorized_at is None:
        entry.authorized_at = now
    db.commit()
    return ControllerApproval(**fields, approved=True)


def apply_verified(db, action):
    # Record verified physical outcome even if eligibility changed after
    # the controller's approval check. Never claim Normal if a threat remains.
    device = db.get(IoTDevice, action.device_id)
    incident = db.get(SecurityIncident, action.incident_id)
    if action.action_type == "Quarantine":
        device.security_status = "Quarantined"
        incident.incident_status = "Contained"
    else:
        approval = db.get(ActionApproval, action.action_id)
        newer = db.scalar(select(DetectionResult.result_id).where(
            DetectionResult.company_id == action.company_id,
            DetectionResult.device_id == action.device_id,
            DetectionResult.incident_id == action.incident_id,
            DetectionResult.threat_detected.is_(True),
            DetectionResult.risk_level.in_(HIGH),
            DetectionResult.created_at > approval.approved_at).limit(1))
        incident.incident_status = "Open" if newer is not None else "Resolved"
        other = db.scalar(select(SecurityIncident.incident_id).where(
            SecurityIncident.company_id == action.company_id,
            SecurityIncident.device_id == action.device_id,
            SecurityIncident.incident_id != action.incident_id,
            SecurityIncident.incident_status != "Resolved").limit(1))
        device.security_status = "Alert" if newer is not None or other is not None else "Normal"


def accept_result(action_id, result, db, controller, kind):
    lock(db)
    action = db.get(ResponseAction, action_id)
    if action is None:
        raise HTTPException(404, "Action not found")
    require_company(controller, action.company_id)
    if action.action_type != kind:
        raise HTTPException(409, "Result path does not match action type")
    entry = db.get(ControllerCommand, action_id)
    if (action.is_legacy or entry is None or entry.company_id != action.company_id
            or entry.authorized_at is None):
        raise HTTPException(409, "Action was not authorized for controller execution")
    body = result.model_dump(mode="json")
    history = json.loads(entry.result_history_json)
    if any(item["result"] == body for item in history):
        return action_response(action)
    # Only this monotonic change is accepted after an interim Success/Pending.
    if history:
        previous = history[-1]["result"]
        if not (previous["action_status"] == "Success"
                and previous["verification_status"] == "Pending"
                and body["action_status"] == "Success"
                and body["verification_status"] in ("Verified", "Failed")):
            raise HTTPException(409, "Conflicting or final result already recorded")
    elif action.action_status != "Pending":
        raise HTTPException(409, "Action is no longer pending")
    history.append({"received_at":z(utcnow()), "result":body})
    entry.result_history_json = canonical(history)
    action.action_status = result.action_status
    action.verification_status = result.verification_status
    action.details = result.details
    if result.action_status == "Success" and result.verification_status == "Verified":
        apply_verified(db, action)
    db.commit()
    return action_response(action)


@router.post("/response-actions/{action_id}/quarantine-result", response_model=ResponseActionRead)
def quarantine_result(action_id: int, result: QuarantineResult, db: Db, controller: Controller):
    return accept_result(action_id, result, db, controller, "Quarantine")


@router.post("/response-actions/{action_id}/recovery-result", response_model=ResponseActionRead)
def recovery_result(action_id: int, result: RecoveryResult, db: Db, controller: Controller):
    return accept_result(action_id, result, db, controller, "Recovery")
