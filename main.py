from typing import Annotated
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from fastapi import APIRouter, Depends, FastAPI, HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlite3 import SQLITE_CONSTRAINT_UNIQUE
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from database import get_db

from models import (
    IoTDevice,
    TrafficObservation,
    SecurityIncident,
    DetectionEvent,
    ResponseAction,
)

from schemas import (
    DeviceCreate,
    DeviceRead,
    DeviceStatusUpdate,
    DeviceExternalIdUpdate,
    TrafficObservationCreate,
    TrafficObservationRead,
    IncidentCreate,
    IncidentRead,
    IncidentStatusUpdate,
    DetectionEventCreate,
    DetectionEventRead,
    ResponseActionCreate,
    ResponseActionRead,
    ResponseActionStatusUpdate,
    QuarantineResult,
    RecoveryRequest,
    RecoveryResult,
)

from auth import get_current_admin
from models import AdminUser, RecoveryApproval

app = FastAPI(title="Digital Immune")

protected_api = APIRouter(
    dependencies=[Depends(get_current_admin)]
)

DatabaseSession = Annotated[Session, Depends(get_db)]


@app.get("/")
def home():
    return {"message": "Digital Immune backend is running"}


# Device Management

@protected_api.post("/devices", response_model=DeviceRead, status_code=201)
def create_device(
    device: DeviceCreate,
    db: DatabaseSession,
):
    new_device = IoTDevice(
        device_name=device.device_name,
        device_type=device.device_type,
        external_device_id=device.external_device_id,
        security_status="Normal",
    )

    try:
        db.add(new_device)
        db.commit()

    except IntegrityError as exc:
        db.rollback()

        if getattr(
            exc.orig, "sqlite_errorcode", None
        ) == SQLITE_CONSTRAINT_UNIQUE:
            raise HTTPException(
                409,
                "External device ID already exists",
            )

        raise

    db.refresh(new_device)

    return new_device


@protected_api.get("/devices", response_model=list[DeviceRead])
def list_devices(db: DatabaseSession):
    return db.scalars(
        select(IoTDevice).order_by(IoTDevice.device_id)
    ).all()


@protected_api.get(
    "/devices/by-external-id/{external_device_id}",
    response_model=DeviceRead,
)
def get_device_by_external_id(
    external_device_id: str,
    db: DatabaseSession,
):
    device = db.scalar(
        select(IoTDevice).where(
            IoTDevice.external_device_id == external_device_id
        )
    )

    if device is None:
        raise HTTPException(404, "Device not found")

    return device


@protected_api.patch(
    "/devices/{device_id}/external-id",
    response_model=DeviceRead,
)
def assign_external_device_id(
    device_id: int,
    identity: DeviceExternalIdUpdate,
    db: DatabaseSession,
):
    device = db.get(IoTDevice, device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    if device.external_device_id == identity.external_device_id:
        return device

    if device.external_device_id is not None:
        raise HTTPException(
            409,
            "External device ID is already assigned",
        )

    try:
        result = db.execute(
            update(IoTDevice)
            .where(
                IoTDevice.device_id == device_id,
                IoTDevice.external_device_id.is_(None),
            )
            .values(
                external_device_id=identity.external_device_id
            )
        )

        if result.rowcount != 1:
            db.rollback()

            device = db.get(IoTDevice, device_id)

            if (
                device is not None
                and device.external_device_id
                == identity.external_device_id
            ):
                return device

            raise HTTPException(
                409,
                "External device ID is already assigned",
            )

        db.commit()

    except IntegrityError as exc:
        db.rollback()

        if getattr(
            exc.orig, "sqlite_errorcode", None
        ) == SQLITE_CONSTRAINT_UNIQUE:
            raise HTTPException(
                409,
                "External device ID already exists",
            )

        raise

    db.refresh(device)

    return device


@protected_api.get("/devices/{device_id}", response_model=DeviceRead)
def get_device(device_id: int, db: DatabaseSession):
    device = db.get(IoTDevice, device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    return device


@protected_api.patch("/devices/{device_id}/status", response_model=DeviceRead)
def update_device_status(
    device_id: int,
    status: DeviceStatusUpdate,
    db: DatabaseSession,
):
    device = db.get(IoTDevice, device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    if status.security_status == device.security_status:
        return device

    if (
        device.security_status == "Quarantined"
        or status.security_status == "Quarantined"
    ):
        raise HTTPException(
            409,
            "Use quarantine or recovery workflow",
        )

    if status.security_status == "Normal":
        active_incident = db.scalars(
            select(SecurityIncident).where(
                SecurityIncident.device_id == device_id,
                SecurityIncident.incident_status != "Resolved",
                SecurityIncident.severity.in_(["Medium", "High"]),
            )
        ).first()

        if active_incident is not None:
            raise HTTPException(
                409,
                "Device has unresolved security incidents",
            )

    device.security_status = status.security_status

    db.commit()
    db.refresh(device)

    return device


# Traffic Observations

def observation_to_response(observation):
    return TrafficObservationRead(
        observation_id=observation.observation_id,
        device_id=observation.device_id,
        window_start=observation.window_start.replace(
            tzinfo=timezone.utc
        ),
        window_end=observation.window_end.replace(
            tzinfo=timezone.utc
        ),
        message_count=observation.message_count,
        message_rate=observation.message_rate,
        traffic_features=observation.traffic_features,
    )


@protected_api.post(
    "/observations",
    response_model=TrafficObservationRead,
    status_code=201,
)
def create_observation(
    observation: TrafficObservationCreate,
    db: DatabaseSession,
):
    if db.get(IoTDevice, observation.device_id) is None:
        raise HTTPException(404, "Device not found")

    start = observation.window_start.astimezone(timezone.utc)
    end = observation.window_end.astimezone(timezone.utc)

    duration = (end - start).total_seconds()

    new_observation = TrafficObservation(
        device_id=observation.device_id,
        window_start=start.replace(tzinfo=None),
        window_end=end.replace(tzinfo=None),
        message_count=observation.message_count,
        message_rate=observation.message_count / duration,
        traffic_features=observation.traffic_features,
    )

    db.add(new_observation)
    db.commit()
    db.refresh(new_observation)

    return observation_to_response(new_observation)


@protected_api.get(
    "/devices/{device_id}/observations",
    response_model=list[TrafficObservationRead],
)
def list_device_observations(device_id: int, db: DatabaseSession):
    if db.get(IoTDevice, device_id) is None:
        raise HTTPException(404, "Device not found")

    observations = db.scalars(
        select(TrafficObservation)
        .where(TrafficObservation.device_id == device_id)
        .order_by(TrafficObservation.window_start)
    ).all()

    return [
        observation_to_response(observation)
        for observation in observations
    ]


# Security Incidents

def incident_to_response(incident):
    return IncidentRead(
        incident_id=incident.incident_id,
        device_id=incident.device_id,
        severity=incident.severity,
        incident_status=incident.incident_status,
        created_at=incident.created_at.replace(tzinfo=timezone.utc),
        summary=incident.summary,
    )


@protected_api.post("/incidents", response_model=IncidentRead, status_code=201)
def create_incident(incident: IncidentCreate, db: DatabaseSession):
    if db.get(IoTDevice, incident.device_id) is None:
        raise HTTPException(404, "Device not found")

    new_incident = SecurityIncident(
        device_id=incident.device_id,
        severity=incident.severity,
        incident_status="Open",
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        summary=incident.summary,
    )

    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)

    return incident_to_response(new_incident)


@protected_api.get("/incidents", response_model=list[IncidentRead])
def list_incidents(db: DatabaseSession):
    incidents = db.scalars(
        select(SecurityIncident)
        .order_by(SecurityIncident.incident_id.desc())
    ).all()

    return [incident_to_response(i) for i in incidents]


@protected_api.get("/incidents/{incident_id}", response_model=IncidentRead)
def get_incident(incident_id: int, db: DatabaseSession):
    incident = db.get(SecurityIncident, incident_id)

    if incident is None:
        raise HTTPException(404, "Incident not found")

    return incident_to_response(incident)


@protected_api.patch(
    "/incidents/{incident_id}/status",
    response_model=IncidentRead,
)
def update_incident_status(
    incident_id: int,
    status: IncidentStatusUpdate,
    db: DatabaseSession,
):
    incident = db.get(SecurityIncident, incident_id)

    if incident is None:
        raise HTTPException(404, "Incident not found")

    if status.incident_status == incident.incident_status:
        return incident_to_response(incident)

    if incident.severity == "High":
        raise HTTPException(
            409,
            "High severity incidents require the response workflow",
        )

    if (
        incident.incident_status != "Open"
        or status.incident_status != "Resolved"
    ):
        raise HTTPException(
            409,
            "Invalid incident status transition",
        )

    incident.incident_status = "Resolved"

    db.commit()
    db.refresh(incident)

    return incident_to_response(incident)


@protected_api.get(
    "/devices/{device_id}/incidents",
    response_model=list[IncidentRead],
)
def list_device_incidents(device_id: int, db: DatabaseSession):
    if db.get(IoTDevice, device_id) is None:
        raise HTTPException(404, "Device not found")

    incidents = db.scalars(
        select(SecurityIncident)
        .where(SecurityIncident.device_id == device_id)
        .order_by(SecurityIncident.incident_id.desc())
    ).all()

    return [incident_to_response(i) for i in incidents]


# Detection Events

def detection_to_response(event):
    return DetectionEventRead(
        event_id=event.event_id,
        device_id=event.device_id,
        incident_id=event.incident_id,
        detection_type=event.detection_type,
        evidence=event.evidence,
        anomaly_score=event.anomaly_score,
        detected_at=event.detected_at.replace(tzinfo=timezone.utc),
    )


@protected_api.post(
    "/detection-events",
    response_model=DetectionEventRead,
    status_code=201,
)
def create_detection_event(
    event: DetectionEventCreate,
    db: DatabaseSession,
):
    if db.get(IoTDevice, event.device_id) is None:
        raise HTTPException(404, "Device not found")

    if event.incident_id is not None:
        incident = db.get(SecurityIncident, event.incident_id)

        if incident is None:
            raise HTTPException(404, "Incident not found")

        if incident.device_id != event.device_id:
            raise HTTPException(
                422,
                "Event and incident must belong to the same device",
            )

    new_event = DetectionEvent(
        device_id=event.device_id,
        incident_id=event.incident_id,
        detection_type=event.detection_type,
        evidence=event.evidence,
        anomaly_score=event.anomaly_score,
        detected_at=event.detected_at.astimezone(
            timezone.utc
        ).replace(tzinfo=None),
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    return detection_to_response(new_event)


@protected_api.get(
    "/incidents/{incident_id}/detection-events",
    response_model=list[DetectionEventRead],
)
def list_incident_detection_events(
    incident_id: int,
    db: DatabaseSession,
):
    if db.get(SecurityIncident, incident_id) is None:
        raise HTTPException(404, "Incident not found")

    events = db.scalars(
        select(DetectionEvent)
        .where(DetectionEvent.incident_id == incident_id)
        .order_by(
            DetectionEvent.detected_at,
            DetectionEvent.event_id,
        )
    ).all()

    return [detection_to_response(e) for e in events]


# Response Actions

def action_to_response(action):
    return ResponseActionRead(
        action_id=action.action_id,
        incident_id=action.incident_id,
        action_type=action.action_type,
        action_status=action.action_status,
        verification_status=action.verification_status,
        created_at=action.created_at.replace(tzinfo=timezone.utc),
        details=action.details,
    )


@protected_api.post(
    "/response-actions",
    response_model=ResponseActionRead,
    status_code=201,
)
def create_response_action(
    action: ResponseActionCreate,
    db: DatabaseSession,
):
    raise HTTPException(
        409,
        "Use the dedicated quarantine or recovery endpoint",
    )


@protected_api.get(
    "/incidents/{incident_id}/response-actions",
    response_model=list[ResponseActionRead],
)
def list_incident_response_actions(
    incident_id: int,
    db: DatabaseSession,
):
    if db.get(SecurityIncident, incident_id) is None:
        raise HTTPException(404, "Incident not found")

    actions = db.scalars(
        select(ResponseAction)
        .where(ResponseAction.incident_id == incident_id)
        .order_by(ResponseAction.action_id)
    ).all()

    return [action_to_response(a) for a in actions]


@protected_api.patch(
    "/response-actions/{action_id}/status",
    response_model=ResponseActionRead,
)
def update_response_action_status(
    action_id: int,
    status: ResponseActionStatusUpdate,
    db: DatabaseSession,
):
    action = db.get(ResponseAction, action_id)

    if action is None:
        raise HTTPException(404, "Action not found")

    raise HTTPException(
        409,
        "Use the dedicated action result endpoint",
    )


# Quarantine Workflow

@protected_api.post(
    "/incidents/{incident_id}/quarantine",
    response_model=ResponseActionRead,
    status_code=201,
)
def request_quarantine(incident_id: int, db: DatabaseSession):
    incident = db.get(SecurityIncident, incident_id)

    if incident is None:
        raise HTTPException(404, "Incident not found")

    device = db.get(IoTDevice, incident.device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    if incident.severity != "High":
        raise HTTPException(409, "Incident severity must be High")

    if incident.incident_status != "Open":
        raise HTTPException(409, "Incident must be Open")

    if device.security_status == "Quarantined":
        raise HTTPException(409, "Device is already quarantined")

    existing_action = db.scalars(
        select(ResponseAction)
        .join(
            SecurityIncident,
            ResponseAction.incident_id == SecurityIncident.incident_id,
        )
        .where(
            SecurityIncident.device_id == device.device_id,
            ResponseAction.action_type == "Quarantine",
            (
                (ResponseAction.action_status == "Pending")
                |
                (
                    (ResponseAction.action_status == "Success")
                    & (ResponseAction.verification_status == "Pending")
                )
            ),
        )
    ).first()

    if existing_action is not None:
        raise HTTPException(409, "Quarantine action already pending")

    action = ResponseAction(
        incident_id=incident_id,
        action_type="Quarantine",
        action_status="Pending",
        verification_status="Pending",
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        details="Quarantine requested for a high severity incident",
    )

    db.add(action)
    db.commit()
    db.refresh(action)

    return action_to_response(action)


@protected_api.post(
    "/response-actions/{action_id}/quarantine-result",
    response_model=ResponseActionRead,
)
def quarantine_result(
    action_id: int,
    result: QuarantineResult,
    db: DatabaseSession,
):
    action = db.get(ResponseAction, action_id)

    if action is None:
        raise HTTPException(404, "Action not found")

    if action.action_type != "Quarantine":
        raise HTTPException(409, "Action must be Quarantine")

    if (
        action.action_status == "Failed"
        or action.verification_status in ("Verified", "Failed")
    ):
        raise HTTPException(409, "Action is already finalized")

    if (
        action.action_status == "Success"
        and result.action_status != "Success"
    ):
        raise HTTPException(409, "Successful action cannot be reversed")

    incident = db.get(SecurityIncident, action.incident_id)

    if incident is None:
        raise HTTPException(404, "Incident not found")

    if incident.severity != "High":
        raise HTTPException(409, "Incident severity must be High")

    if incident.incident_status != "Open":
        raise HTTPException(409, "Incident must be Open")

    device = db.get(IoTDevice, incident.device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    if device.security_status == "Quarantined":
        raise HTTPException(409, "Device is already quarantined")

    action.action_status = result.action_status
    action.verification_status = result.verification_status

    if result.details is not None:
        action.details = result.details

    if (
        result.action_status == "Success"
        and result.verification_status == "Verified"
    ):
        device.security_status = "Quarantined"
        incident.incident_status = "Contained"

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    db.refresh(action)

    return action_to_response(action)


# Recovery Workflow

def find_other_high_incident(incident, db):
    return db.scalars(
        select(SecurityIncident).where(
            SecurityIncident.device_id == incident.device_id,
            SecurityIncident.incident_id != incident.incident_id,
            SecurityIncident.severity == "High",
            SecurityIncident.incident_status != "Resolved",
        )
    ).first()


@protected_api.post(
    "/incidents/{incident_id}/recovery",
    response_model=ResponseActionRead,
    status_code=201,
)
def request_recovery(
    incident_id: int,
    request: RecoveryRequest,
    db: DatabaseSession,
    admin: Annotated[AdminUser, Depends(get_current_admin)],
):
    if not request.approved:
        raise HTTPException(403, "Admin approval is required")

    incident = db.get(SecurityIncident, incident_id)

    if incident is None:
        raise HTTPException(404, "Incident not found")

    device = db.get(IoTDevice, incident.device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    if incident.incident_status != "Contained":
        raise HTTPException(409, "Incident must be Contained")

    if device.security_status != "Quarantined":
        raise HTTPException(409, "Device must be Quarantined")

    verified_quarantine = db.scalars(
        select(ResponseAction).where(
            ResponseAction.incident_id == incident_id,
            ResponseAction.action_type == "Quarantine",
            ResponseAction.action_status == "Success",
            ResponseAction.verification_status == "Verified",
        )
    ).first()

    if verified_quarantine is None:
        raise HTTPException(409, "Verified quarantine is required")

    if find_other_high_incident(incident, db) is not None:
        raise HTTPException(
            409,
            "Device has another unresolved high severity incident",
        )

    existing_recovery = db.scalars(
        select(ResponseAction)
        .join(
            SecurityIncident,
            ResponseAction.incident_id == SecurityIncident.incident_id,
        )
        .where(
            SecurityIncident.device_id == device.device_id,
            ResponseAction.action_type == "Recovery",
            (
                (ResponseAction.action_status == "Pending")
                |
                (
                    (ResponseAction.action_status == "Success")
                    & (ResponseAction.verification_status == "Pending")
                )
            ),
        )
    ).first()

    if existing_recovery is not None:
        raise HTTPException(409, "Recovery action already pending")

    action = ResponseAction(
        incident_id=incident_id,
        action_type="Recovery",
        action_status="Pending",
        verification_status="Pending",
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        details=request.details or "Recovery approved by admin",
    )

    try:
        db.add(action)
        db.flush()

        approval = RecoveryApproval(
            action_id=action.action_id,
            admin_id=admin.admin_id,
            approved_at=datetime.now(
                timezone.utc
            ).replace(tzinfo=None),
        )

        db.add(approval)
        db.commit()

    except Exception:
        db.rollback()
        raise

    db.refresh(action)

    return action_to_response(action)


@protected_api.post(
    "/response-actions/{action_id}/recovery-result",
    response_model=ResponseActionRead,
)
def recovery_result(
    action_id: int,
    result: RecoveryResult,
    db: DatabaseSession,
):
    action = db.get(ResponseAction, action_id)

    if action is None:
        raise HTTPException(404, "Action not found")

    if action.action_type != "Recovery":
        raise HTTPException(409, "Action must be Recovery")

    approval = db.get(RecoveryApproval, action_id)

    if approval is None:
        raise HTTPException(409, "Admin approval record is required")

    if (
        action.action_status == "Failed"
        or action.verification_status in ("Verified", "Failed")
    ):
        raise HTTPException(409, "Action is already finalized")

    if (
        action.action_status == "Success"
        and result.action_status != "Success"
    ):
        raise HTTPException(409, "Successful action cannot be reversed")

    incident = db.get(SecurityIncident, action.incident_id)

    if incident is None:
        raise HTTPException(404, "Incident not found")

    device = db.get(IoTDevice, incident.device_id)

    if device is None:
        raise HTTPException(404, "Device not found")

    if device.security_status != "Quarantined":
        raise HTTPException(409, "Device must be Quarantined")

    if incident.incident_status != "Contained":
        raise HTTPException(409, "Incident must be Contained")

    if (
        result.action_status == "Success"
        and result.verification_status == "Verified"
    ):
        if find_other_high_incident(incident, db) is not None:
            raise HTTPException(
                409,
                "Device has another unresolved high severity incident",
            )

        other_incident = db.scalars(
            select(SecurityIncident).where(
                SecurityIncident.device_id == device.device_id,
                SecurityIncident.incident_id != incident.incident_id,
                SecurityIncident.incident_status != "Resolved",
                SecurityIncident.severity.in_(["Medium", "High"]),
            )
        ).first()

        incident.incident_status = "Resolved"

        if other_incident is not None:
            device.security_status = "Alert"
        else:
            device.security_status = "Normal"

    action.action_status = result.action_status
    action.verification_status = result.verification_status

    if result.details is not None:
        action.details = result.details

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    db.refresh(action)

    return action_to_response(action)


# Frontend Dashboard

BASE_DIR = Path(__file__).resolve().parent

app.mount(
    "/dashboard",
    StaticFiles(
        directory=BASE_DIR / "dashboard",
        html=True,
        check_dir=False,
    ),
    name="dashboard",
)
from auth import router as auth_router

app.include_router(auth_router)

@protected_api.get("/response-actions/{action_id}/approval")
def get_recovery_approval(
    action_id: int,
    db: DatabaseSession,
):
    approval = db.get(RecoveryApproval, action_id)

    if approval is None:
        raise HTTPException(404, "Recovery approval not found")

    admin = db.get(AdminUser, approval.admin_id)

    return {
        "action_id": approval.action_id,
        "admin_id": approval.admin_id,
        "username": admin.username,
        "approved_at": approval.approved_at.replace(
            tzinfo=timezone.utc
        ),
    }


app.include_router(protected_api)
from detection_api import router as detection_router

app.include_router(detection_router)