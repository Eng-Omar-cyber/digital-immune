from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    Index,
    String,
    Text,
)

from sqlalchemy.orm import Mapped, mapped_column

from database import Base


class IoTDevice(Base):
    __tablename__ = "IoT_Device"

    __table_args__ = (
        CheckConstraint(
            "security_status IN ('Normal', 'Alert', 'Quarantined')",
            name="ck_device_security_status",
        ),
        Index(
            "uq_iot_device_external_id",
            "external_device_id",
            unique=True,
        ),
    )

    device_id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    device_name: Mapped[str] = mapped_column(
        String, nullable=False
    )
    external_device_id: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    device_type: Mapped[str] = mapped_column(
        String, nullable=False
    )
    security_status: Mapped[str] = mapped_column(
        String, nullable=False, default="Normal"
    )


class TrafficObservation(Base):
    __tablename__ = "Traffic_Observation"

    __table_args__ = (
        CheckConstraint(
            "window_end > window_start",
            name="ck_traffic_window",
        ),
        CheckConstraint(
            "message_count >= 0",
            name="ck_traffic_message_count",
        ),
        CheckConstraint(
            "message_rate >= 0",
            name="ck_traffic_message_rate",
        ),
    )

    observation_id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    device_id: Mapped[int] = mapped_column(
        ForeignKey("IoT_Device.device_id"), nullable=False
    )
    window_start: Mapped[datetime] = mapped_column(
        DateTime, nullable=False
    )
    window_end: Mapped[datetime] = mapped_column(
        DateTime, nullable=False
    )
    message_count: Mapped[int] = mapped_column(
        Integer, nullable=False
    )
    message_rate: Mapped[float] = mapped_column(
        Float, nullable=False
    )
    traffic_features: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )


class SecurityIncident(Base):
    __tablename__ = "Security_Incident"

    __table_args__ = (
        CheckConstraint(
            "severity IN ('Low', 'Medium', 'High')",
            name="ck_incident_severity",
        ),
        CheckConstraint(
            "incident_status IN ('Open', 'Contained', 'Resolved')",
            name="ck_incident_status",
        ),
    )

    incident_id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    device_id: Mapped[int] = mapped_column(
        ForeignKey("IoT_Device.device_id"), nullable=False
    )
    severity: Mapped[str] = mapped_column(
        String, nullable=False
    )
    incident_status: Mapped[str] = mapped_column(
        String, nullable=False, default="Open"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False
    )
    summary: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )


class DetectionEvent(Base):
    __tablename__ = "Detection_Event"

    __table_args__ = (
        CheckConstraint(
            "detection_type IN "
            "('Flooding', 'Unauthorized Access', 'Anomaly')",
            name="ck_detection_type",
        ),
    )

    event_id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    device_id: Mapped[int] = mapped_column(
        ForeignKey("IoT_Device.device_id"), nullable=False
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("Security_Incident.incident_id"),
        nullable=True,
    )
    detection_type: Mapped[str] = mapped_column(
        String, nullable=False
    )
    evidence: Mapped[str] = mapped_column(
        Text, nullable=False
    )
    anomaly_score: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False
    )


# Response Action Table

class ResponseAction(Base):
    __tablename__ = "Response_Action"

    __table_args__ = (
        CheckConstraint(
            "action_type IN ('Quarantine', 'Recovery')",
            name="ck_response_action_type",
        ),
        CheckConstraint(
            "action_status IN ('Pending', 'Success', 'Failed')",
            name="ck_response_action_status",
        ),
        CheckConstraint(
            "verification_status IN "
            "('Pending', 'Verified', 'Failed')",
            name="ck_response_verification_status",
        ),
        CheckConstraint(
            "verification_status != 'Verified' "
            "OR action_status = 'Success'",
            name="ck_verified_action_success",
        ),
    )

    action_id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("Security_Incident.incident_id"),
        nullable=False,
    )
    action_type: Mapped[str] = mapped_column(
        String, nullable=False
    )
    action_status: Mapped[str] = mapped_column(
        String, nullable=False, default="Pending"
    )
    verification_status: Mapped[str] = mapped_column(
        String, nullable=False, default="Pending"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False
    )
    details: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )


# Admin User Table

class AdminUser(Base):
    __tablename__ = "Admin_User"

    admin_id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )

    username: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(
            timezone.utc
        ).replace(tzinfo=None),
    )
# Recovery Approval Table

class RecoveryApproval(Base):
    __tablename__ = "Recovery_Approval"

    action_id: Mapped[int] = mapped_column(
        ForeignKey("Response_Action.action_id"),
        primary_key=True,
    )

    admin_id: Mapped[int] = mapped_column(
        ForeignKey("Admin_User.admin_id"),
        nullable=False,
    )

    approved_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(
            timezone.utc
        ).replace(tzinfo=None),
    )
# Detection Result Table

class DetectionResult(Base):
    __tablename__ = "Detection_Result"

    __table_args__ = (
        CheckConstraint(
            "window_end > window_start",
            name="ck_detection_result_window",
        ),
        CheckConstraint(
            "risk_score BETWEEN 0 AND 100",
            name="ck_detection_result_risk_score",
        ),
        CheckConstraint(
            "risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_detection_result_risk_level",
        ),
        CheckConstraint(
            "detection_method IN "
            "('none', 'rule_based', 'machine_learning', 'hybrid')",
            name="ck_detection_result_method",
        ),
        Index(
            "uq_detection_result_window",
            "device_id",
            "window_start",
            "window_end",
            unique=True,
        ),
    )

    result_id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    device_id: Mapped[int] = mapped_column(
        ForeignKey("IoT_Device.device_id"),
        nullable=False,
    )

    observation_id: Mapped[int] = mapped_column(
        ForeignKey("Traffic_Observation.observation_id"),
        unique=True,
        nullable=False,
    )

    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("Security_Incident.incident_id"),
        nullable=True,
    )

    window_start: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
    )

    window_end: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
    )

    threat_detected: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
    )

    detection_method: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    risk_score: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    risk_level: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    payload_json: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=lambda: datetime.now(
            timezone.utc
        ).replace(tzinfo=None),
    )


# Detection Result / Event Relationship

class DetectionResultEvent(Base):
    __tablename__ = "Detection_Result_Event"

    result_id: Mapped[int] = mapped_column(
        ForeignKey("Detection_Result.result_id"),
        primary_key=True,
    )

    event_id: Mapped[int] = mapped_column(
        ForeignKey("Detection_Event.event_id"),
        primary_key=True,
        unique=True,
    )