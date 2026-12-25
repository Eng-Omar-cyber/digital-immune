import json
from datetime import timezone
from pathlib import Path
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database import get_db, DATABASE_MODE
from models import (AdminUser, Company, IoTDevice, TrafficObservation, SecurityIncident,
                    DetectionEvent, DetectionResult, ResponseAction, ActionApproval)
from schemas import (DeviceCreate, DeviceRead, DeviceExternalIdUpdate, DeviceStatusUpdate,
                     TrafficObservationCreate, TrafficObservationRead, IncidentCreate, IncidentRead,
                     IncidentStatusUpdate, DetectionEventCreate, DetectionEventRead,
                     ResponseActionCreate, ResponseActionRead, ResponseActionStatusUpdate,
                     RecoveryRequest, QuarantineResult, RecoveryResult)
from auth import get_current_admin, router as auth_router
from tenant_access import (company_id, owned_devices_query, owned_incidents_query,
                           get_owned_device, get_owned_device_by_external_id,
                           get_owned_incident, get_owned_action)
from detection_api import router as detection_router
from service_api import router as service_router
from invitations_api import router as invitations_router
from controller_api import router as controller_router

app = FastAPI(title="Digital Immune", version="MT-1-batch-3")
api = APIRouter(tags=["Company"])
Db = Annotated[Session, Depends(get_db)]
Admin = Annotated[AdminUser, Depends(get_current_admin)]
HIGH_RISKS = ("HIGH", "CRITICAL")


@app.middleware("http")
async def integration_only(request, call_next):
    if DATABASE_MODE != "integration" and request.url.path not in ("/", "/docs", "/openapi.json", "/redoc"):
        return JSONResponse(status_code=503, content={"detail": "MT-1 batch 3 requires integration mode"})
    return await call_next(request)


@app.exception_handler(RequestValidationError)
async def redact_activation_validation(request, exc):
    if request.url.path.rstrip("/") == "/auth/activate":
        return JSONResponse(status_code=422, content={"detail": "Invalid activation request"})
    return await request_validation_exception_handler(request, exc)


@app.middleware("http")
async def activation_privacy(request, call_next):
    response = await call_next(request)
    if request.url.path.rstrip("/") in (
        "/auth/activate", "/dashboard/activate.html", "/companies/invitations"
    ) or request.url.path.startswith("/companies/invitations/") or request.url.path.startswith(
        ("/service/controller/", "/response-actions/")
    ):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/")
def home():
    return {"message": "Digital Immune backend is running", "mode": DATABASE_MODE,
            "release": "MT-1 batch 3"}


def iso(value):
    return value.replace(tzinfo=timezone.utc).isoformat()


def observation_to_response(row):
    return TrafficObservationRead(observation_id=row.observation_id, device_id=row.device_id,
        window_start=row.window_start.replace(tzinfo=timezone.utc),
        window_end=row.window_end.replace(tzinfo=timezone.utc), message_count=row.message_count,
        message_rate=row.message_rate, traffic_features=row.traffic_features)


def incident_to_response(row):
    return IncidentRead(incident_id=row.incident_id, device_id=row.device_id, severity=row.severity,
        legacy_severity=row.legacy_severity, incident_status=row.incident_status,
        created_at=row.created_at.replace(tzinfo=timezone.utc), summary=row.summary)


def detection_to_response(row):
    return DetectionEventRead(event_id=row.event_id, device_id=row.device_id,
        incident_id=row.incident_id, detection_type=row.detection_type, evidence=row.evidence,
        anomaly_score=row.anomaly_score, detected_at=row.detected_at.replace(tzinfo=timezone.utc))


def action_to_response(row):
    return ResponseActionRead(action_id=row.action_id, incident_id=row.incident_id,
        action_type=row.action_type, action_status=row.action_status,
        verification_status=row.verification_status,
        created_at=row.created_at.replace(tzinfo=timezone.utc), details=row.details)


@api.post("/devices", response_model=DeviceRead, status_code=201)
def create_device(device: DeviceCreate, db: Db, admin: Admin):
    owner = company_id(admin)
    external = f"company-{owner}-{device.device_type.replace('_', '-')}-{uuid4().hex}"
    row = IoTDevice(company_id=owner, device_name=device.device_name, device_type=device.device_type,
                    external_device_id=external, provisioning_status="Pending", security_status="Normal")
    try:
        db.add(row)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Device registration conflict")
    return row


@api.get("/devices", response_model=list[DeviceRead])
def list_devices(db: Db, admin: Admin):
    return db.scalars(owned_devices_query(admin).order_by(IoTDevice.device_id)).all()


@api.get("/devices/by-external-id/{external_device_id}", response_model=DeviceRead)
def get_device_by_external_id(external_device_id: str, db: Db, admin: Admin):
    return get_owned_device_by_external_id(db, admin, external_device_id)


@api.get("/devices/{device_id}", response_model=DeviceRead)
def get_device(device_id: int, db: Db, admin: Admin):
    return get_owned_device(db, admin, device_id)


@api.patch("/devices/{device_id}/external-id", response_model=DeviceRead)
def assign_external_device_id(device_id: int, identity: DeviceExternalIdUpdate, db: Db, admin: Admin):
    row = get_owned_device(db, admin, device_id)
    if row.external_device_id == identity.external_device_id:
        return row
    raise HTTPException(409, "External identity is server assigned and immutable")


@api.patch("/devices/{device_id}/status", response_model=DeviceRead)
def update_device_status(device_id: int, status: DeviceStatusUpdate, db: Db, admin: Admin):
    row = get_owned_device(db, admin, device_id)
    if status.security_status == row.security_status:
        return row
    raise HTTPException(409, "Use the detection or verified response workflow")


@api.post("/observations", status_code=201, response_model=TrafficObservationRead)
def create_observation(observation: TrafficObservationCreate, db: Db, admin: Admin):
    get_owned_device(db, admin, observation.device_id)
    raise HTTPException(409, "Observations are written by the detection service")


@api.get("/devices/{device_id}/observations", response_model=list[TrafficObservationRead])
def list_device_observations(device_id: int, db: Db, admin: Admin):
    get_owned_device(db, admin, device_id)
    rows = db.scalars(select(TrafficObservation).where(
        TrafficObservation.company_id == company_id(admin),
        TrafficObservation.device_id == device_id).order_by(TrafficObservation.window_start))
    return [observation_to_response(r) for r in rows]


@api.post("/incidents", response_model=IncidentRead, status_code=201)
def create_incident(incident: IncidentCreate, db: Db, admin: Admin):
    get_owned_device(db, admin, incident.device_id)
    raise HTTPException(409, "Incidents are created by the detection service")


@api.get("/incidents", response_model=list[IncidentRead])
def list_incidents(db: Db, admin: Admin):
    return [incident_to_response(r) for r in db.scalars(
        owned_incidents_query(admin).order_by(SecurityIncident.incident_id.desc()))]


@api.get("/incidents/{incident_id}", response_model=IncidentRead)
def get_incident(incident_id: int, db: Db, admin: Admin):
    return incident_to_response(get_owned_incident(db, admin, incident_id))


@api.patch("/incidents/{incident_id}/status", response_model=IncidentRead)
def update_incident_status(incident_id: int, status: IncidentStatusUpdate, db: Db, admin: Admin):
    incident = get_owned_incident(db, admin, incident_id)
    if status.incident_status == incident.incident_status:
        return incident_to_response(incident)
    if incident.severity in HIGH_RISKS:
        raise HTTPException(409, "High or critical incidents require the response workflow")
    if incident.incident_status != "Open" or status.incident_status != "Resolved":
        raise HTTPException(409, "Invalid incident status transition")
    incident.incident_status = "Resolved"
    db.commit()
    return incident_to_response(incident)


@api.get("/devices/{device_id}/incidents", response_model=list[IncidentRead])
def list_device_incidents(device_id: int, db: Db, admin: Admin):
    get_owned_device(db, admin, device_id)
    rows = db.scalars(owned_incidents_query(admin).where(SecurityIncident.device_id == device_id)
                      .order_by(SecurityIncident.incident_id.desc()))
    return [incident_to_response(r) for r in rows]


@api.post("/detection-events", response_model=DetectionEventRead, status_code=201)
def create_detection_event(event: DetectionEventCreate, db: Db, admin: Admin):
    get_owned_device(db, admin, event.device_id)
    if event.incident_id is not None:
        get_owned_incident(db, admin, event.incident_id)
    raise HTTPException(409, "Detection events are written by the detection service")


@api.get("/incidents/{incident_id}/detection-events", response_model=list[DetectionEventRead])
def list_incident_detection_events(incident_id: int, db: Db, admin: Admin):
    get_owned_incident(db, admin, incident_id)
    rows = db.scalars(select(DetectionEvent).where(
        DetectionEvent.company_id == company_id(admin), DetectionEvent.incident_id == incident_id)
        .order_by(DetectionEvent.detected_at, DetectionEvent.event_id))
    return [detection_to_response(r) for r in rows]


@api.get("/detection-results")
def list_detection_results(db: Db, admin: Admin, limit: Annotated[int, Query(ge=1, le=200)] = 100):
    rows = db.execute(select(DetectionResult, IoTDevice.external_device_id)
        .join(IoTDevice, (IoTDevice.company_id == DetectionResult.company_id)
                         & (IoTDevice.device_id == DetectionResult.device_id))
        .where(DetectionResult.company_id == company_id(admin))
        .order_by(DetectionResult.result_id.desc()).limit(limit))
    return [
        {"result_id": r.result_id, "company_id": r.company_id, "device_id": r.device_id,
         "external_device_id": external_id, "observation_id": r.observation_id,
         "incident_id": r.incident_id, "window_start": iso(r.window_start),
         "window_end": iso(r.window_end), "threat_detected": r.threat_detected,
         "detection_method": r.detection_method, "risk_score": r.risk_score,
         "risk_level": r.risk_level, "payload": json.loads(r.payload_json)}
        for r, external_id in rows
    ]


@api.post("/response-actions", status_code=201, response_model=ResponseActionRead)
def create_response_action(action: ResponseActionCreate, db: Db, admin: Admin):
    get_owned_incident(db, admin, action.incident_id)
    raise HTTPException(409, "Use dedicated approval workflow")


@api.get("/incidents/{incident_id}/response-actions", response_model=list[ResponseActionRead])
def list_incident_response_actions(incident_id: int, db: Db, admin: Admin):
    get_owned_incident(db, admin, incident_id)
    rows = db.scalars(select(ResponseAction).where(
        ResponseAction.company_id == company_id(admin), ResponseAction.incident_id == incident_id)
        .order_by(ResponseAction.action_id))
    return [action_to_response(r) for r in rows]


@api.patch("/response-actions/{action_id}/status", response_model=ResponseActionRead)
def update_response_action_status(action_id: int, status: ResponseActionStatusUpdate, db: Db, admin: Admin):
    get_owned_action(db, admin, action_id)
    raise HTTPException(409, "Only verified controller results may modify action status")


def request_action(incident_id, request, db, admin, kind):
    if not request.approved:
        raise HTTPException(403, "Admin approval is required")
    try:
        # get_current_admin already opened a read transaction; release it before taking write lock.
        owner, approver = company_id(admin), admin.admin_id
        db.rollback()
        db.execute(text("BEGIN IMMEDIATE"))
        live_admin = db.get(AdminUser, approver)
        company = db.get(Company, owner)
        if (live_admin is None or live_admin.company_id != owner or live_admin.role != "company_admin"
            or not live_admin.is_active or live_admin.account_status != "Active"
            or company is None or not company.is_active):
            raise HTTPException(403, "Approval no longer authorized")
        incident = get_owned_incident(db, live_admin, incident_id)
        device = get_owned_device(db, live_admin, incident.device_id)
        if device.provisioning_status != "Ready" or not device.external_device_id:
            raise HTTPException(503, "Device provisioning is not ready")
        if kind == "Quarantine":
            if incident.severity not in HIGH_RISKS or incident.incident_status != "Open" or device.security_status == "Quarantined":
                raise HTTPException(409, "Incident or device not eligible for quarantine")
        else:
            if incident.incident_status != "Contained" or device.security_status != "Quarantined":
                raise HTTPException(409, "Verified quarantine is required")
            verified = db.scalar(select(ResponseAction).where(
                ResponseAction.company_id == owner, ResponseAction.incident_id == incident_id,
                ResponseAction.action_type == "Quarantine", ResponseAction.is_legacy.is_(False), ResponseAction.action_status == "Success",
                ResponseAction.verification_status == "Verified").limit(1))
            if verified is None:
                raise HTTPException(409, "Verified quarantine is required")
            other = db.scalar(select(SecurityIncident).where(
                SecurityIncident.company_id == owner, SecurityIncident.device_id == device.device_id,
                SecurityIncident.incident_id != incident_id, SecurityIncident.incident_status != "Resolved",
                SecurityIncident.severity.in_(HIGH_RISKS)).limit(1))
            if other is not None:
                raise HTTPException(409, "Another unresolved high/critical incident")
        action = ResponseAction(company_id=owner, device_id=device.device_id, incident_id=incident_id,
                                action_type=kind, action_status="Pending", verification_status="Pending",
                                details=request.details)
        db.add(action)
        db.flush()
        db.add(ActionApproval(action_id=action.action_id, company_id=owner, admin_id=approver))
        db.commit()
        return action_to_response(action)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An action is already pending or conflicts with ownership")
    except Exception:
        db.rollback()
        raise


@api.post("/incidents/{incident_id}/quarantine", response_model=ResponseActionRead, status_code=201)
def request_quarantine(incident_id: int, request: RecoveryRequest, db: Db, admin: Admin):
    return request_action(incident_id, request, db, admin, "Quarantine")


@api.post("/incidents/{incident_id}/recovery", response_model=ResponseActionRead, status_code=201)
def request_recovery(incident_id: int, request: RecoveryRequest, db: Db, admin: Admin):
    return request_action(incident_id, request, db, admin, "Recovery")


app.include_router(auth_router)
app.include_router(invitations_router)
app.include_router(api)
app.include_router(detection_router)
app.include_router(service_router)
app.include_router(controller_router)
app.mount("/dashboard", StaticFiles(directory=Path(__file__).resolve().parent / "dashboard",
                                    html=True, check_dir=False), name="dashboard")
