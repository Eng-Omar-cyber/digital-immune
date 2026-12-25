import json
import sqlite3

from datetime import datetime, timezone
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Header,
    Response,
)

from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from database import get_db, DATABASE_MODE

from detection_service_auth import (
    get_detection_service,
)

from service_auth import require_company

from models import (
    Company,
    IoTDevice,
    TrafficObservation,
    SecurityIncident,
    DetectionEvent,
    DetectionResult,
    DetectionResultEvent,
)

from schemas import (
    DetectionResultCreate,
    DetectionResultResponse,
)


router = APIRouter(
    tags=["Detection Integration"],
    dependencies=[Depends(get_detection_service)],
)

DatabaseSession = Annotated[
    Session, Depends(get_db)
]


def build_result_response(
    result,
    external_device_id,
    db,
    duplicate=False,
):
    event_ids = db.scalars(
        select(DetectionResultEvent.event_id)
        .where(
            DetectionResultEvent.result_id
            == result.result_id
        )
        .order_by(DetectionResultEvent.event_id)
    ).all()

    return DetectionResultResponse(
        result_id=result.result_id,
        device_id=result.device_id,
        external_device_id=external_device_id,
        observation_id=result.observation_id,
        incident_id=result.incident_id,
        event_ids=list(event_ids),
        duplicate=duplicate,
    )


def detection_signature(payload):
    signature = set(payload["detected_attacks"])

    if payload["ml_detected"]:
        signature.add("ml_anomaly")

    return signature


def find_related_incident(
    db,
    device_id,
    payload,
):
    signature = detection_signature(payload)

    previous_results = db.execute(
        select(
            SecurityIncident,
            DetectionResult.payload_json,
        )
        .join(
            DetectionResult,
            DetectionResult.incident_id
            == SecurityIncident.incident_id,
        )
        .where(
            SecurityIncident.device_id == device_id,
            SecurityIncident.incident_status.in_(
                ["Open", "Contained"]
            ),
        )
        .order_by(DetectionResult.result_id.desc())
    ).all()

    for incident, previous_payload in previous_results:

        previous = json.loads(previous_payload)

        if detection_signature(previous) == signature:
            return incident

    return None


@router.post(
    "/detection-results",
    response_model=DetectionResultResponse,
    status_code=201,
    responses={
        200: {"description": "Duplicate result confirmed"},
        401: {"description": "Unauthorized"},
        403: {"description": "Service scope denied"},
        404: {"description": "Device not found"},
        409: {"description": "Conflicting detection result"},
        422: {"description": "Invalid data"},
        503: {"description": "Service unavailable"},
    },
)
def receive_detection_result(
    detection: DetectionResultCreate,
    response: Response,
    db: DatabaseSession,
    company_id: Annotated[int, Header(alias="X-Company-ID", gt=0)],
    service: Annotated[tuple, Depends(get_detection_service)],
):
    require_company(service, company_id)
    # Restrict initial integration to the test database

    if DATABASE_MODE != "integration":
        raise HTTPException(
            503,
            "Detection integration is restricted to test mode",
        )

    payload = detection.model_dump(mode="json")

    payload_json = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

    start = detection.window_start.replace(
        tzinfo=None
    )

    end = detection.window_end.replace(
        tzinfo=None
    )

    try:
        # Start an atomic SQLite write transaction

        db.execute(text("BEGIN IMMEDIATE"))

        # Resolve the external device ID

        device = db.scalar(
            select(IoTDevice).join(Company, Company.company_id == IoTDevice.company_id).where(
                IoTDevice.external_device_id == detection.device_id,
                IoTDevice.company_id == company_id,
                Company.is_active.is_(True),
            )
        )

        if device is None:
            raise HTTPException(
                404,
                "External device ID not registered",
            )

        if device.provisioning_status != "Ready":
            raise HTTPException(503, "Device provisioning is not ready")

        # Duplicate detection

        existing = db.scalar(
            select(DetectionResult).where(
                DetectionResult.device_id
                == device.device_id,
                DetectionResult.company_id == company_id,

                DetectionResult.window_start == start,
                DetectionResult.window_end == end,
            )
        )

        if existing is not None:

            if existing.payload_json != payload_json:
                raise HTTPException(
                    409,
                    "Different result already exists for this window",
                )

            result_response = build_result_response(
                existing,
                detection.device_id,
                db,
                duplicate=True,
            )

            db.commit()

            response.status_code = 200

            return result_response

        # Store traffic observation

        observation = TrafficObservation(
            company_id=company_id,
            device_id=device.device_id,
            window_start=start,
            window_end=end,
            message_count=detection.evidence.message_count,
            message_rate=(
                detection.evidence.message_count / 10
            ),
            traffic_features=payload_json,
        )

        db.add(observation)
        db.flush()

        incident = None

        # Create or reuse a security incident

        if detection.threat_detected:

            severity = detection.risk_level
            incident = find_related_incident(
                db,
                device.device_id,
                payload,
            )

            if incident is None:

                incident = SecurityIncident(
                    company_id=company_id,
                    device_id=device.device_id,
                    severity=severity,
                    incident_status="Open",
                    created_at=datetime.now(
                        timezone.utc
                    ).replace(tzinfo=None),
                    summary=(
                        f"Detection result: "
                        f"{detection.risk_level}"
                    ),
                )

                db.add(incident)
                db.flush()

            else:
                severity_order = {
                    "LOW": 1,
                    "MEDIUM": 2,
                    "HIGH": 3,
                    "CRITICAL": 4,
                }

                if (
                    severity_order[severity]
                    > severity_order[incident.severity]
                ):
                    incident.severity = severity

            # Do not remove quarantine automatically

            if device.security_status == "Normal":
                device.security_status = "Alert"

        # Store the complete detection result

        result = DetectionResult(
            company_id=company_id,
            device_id=device.device_id,

            observation_id=observation.observation_id,

            incident_id=(
                incident.incident_id
                if incident is not None
                else None
            ),

            window_start=start,
            window_end=end,
            threat_detected=detection.threat_detected,
            detection_method=detection.detection_method,
            risk_score=detection.risk_score,
            risk_level=detection.risk_level,
            payload_json=payload_json,
        )

        db.add(result)
        db.flush()

        # Generate individual detection events

        if detection.threat_detected:

            detection_types = []

            if "flooding" in detection.detected_attacks:
                detection_types.append("Flooding")

            if (
                "unauthorized_access"
                in detection.detected_attacks
            ):
                detection_types.append(
                    "Unauthorized Access"
                )

            if detection.ml_detected:
                detection_types.append("Anomaly")

            for detection_type in detection_types:

                event = DetectionEvent(
                    company_id=company_id,
                    device_id=device.device_id,
                    incident_id=incident.incident_id,
                    detection_type=detection_type,
                    evidence=payload_json,
                    anomaly_score=detection.anomaly_score,
                    detected_at=end,
                )

                db.add(event)
                db.flush()

                db.add(
                    DetectionResultEvent(
                        company_id=company_id,
                        device_id=device.device_id,
                        result_id=result.result_id,
                        event_id=event.event_id,
                    )
                )

        db.flush()

        result_response = build_result_response(
            result,
            detection.device_id,
            db,
        )

        db.commit()

        return result_response

    except HTTPException:
        db.rollback()
        raise

    except OperationalError as exc:
        db.rollback()

        error_code = getattr(
            exc.orig,
            "sqlite_errorcode",
            0,
        ) or 0

        if (error_code & 255) in (
            sqlite3.SQLITE_BUSY,
            sqlite3.SQLITE_LOCKED,
        ):
            raise HTTPException(
                503,
                "Database temporarily unavailable",
            )

        raise

    except Exception:
        db.rollback()
        raise