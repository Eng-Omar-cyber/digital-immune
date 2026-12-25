from datetime import datetime, timezone
from sqlalchemy import (Boolean, CheckConstraint, DateTime, Float, ForeignKey,
                        ForeignKeyConstraint, Index, Integer, String, Text,
                        UniqueConstraint, text)
from sqlalchemy.orm import Mapped, mapped_column
from database import Base


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Company(Base):
    __tablename__ = "Company"
    company_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_code: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    company_name: Mapped[str] = mapped_column(String(150), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AdminUser(Base):
    __tablename__ = "Admin_User"
    __table_args__ = (
        UniqueConstraint("company_id", "admin_id", name="uq_admin_company_id"),
        CheckConstraint(
            "(role = 'company_admin' AND company_id IS NOT NULL) OR "
            "(role = 'platform_operator' AND company_id IS NULL)",
            name="ck_admin_role_company"),
        CheckConstraint("account_status IN ('Pending','Active','Disabled')",
                        name="ck_admin_account_status"),
        CheckConstraint(
            "(account_status = 'Active' AND is_active = 1 AND password_hash IS NOT NULL) OR "
            "(account_status IN ('Pending','Disabled') AND is_active = 0)",
            name="ck_admin_activation"),
        Index("ix_Admin_User_company_id", "company_id"),
    )
    admin_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int | None] = mapped_column(ForeignKey("Company.company_id"), nullable=True)
    username: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="company_admin")
    account_status: Mapped[str] = mapped_column(String(10), nullable=False, default="Active")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class CompanyInvitation(Base):
    __tablename__ = "Company_Invitation"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "admin_id"], ["Admin_User.company_id", "Admin_User.admin_id"]),
        CheckConstraint("status IN ('Pending','Active','Expired','Revoked')", name="ck_invitation_status"),
        CheckConstraint("delivery_status IN ('Pending','Sent','Failed')", name="ck_invitation_delivery"),
        UniqueConstraint("admin_id", name="uq_invitation_admin"),
    )
    invitation_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    admin_id: Mapped[int] = mapped_column(Integer, nullable=False)
    admin_email: Mapped[str] = mapped_column(String(254), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(10), default="Pending", nullable=False)
    delivery_status: Mapped[str] = mapped_column(String(10), default="Pending", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime)


class IoTDevice(Base):
    __tablename__ = "IoT_Device"
    __table_args__ = (
        UniqueConstraint("company_id", "device_id", name="uq_device_company_id"),
        CheckConstraint("security_status IN ('Normal','Alert','Quarantined')",
                        name="ck_device_security_status"),
        CheckConstraint("device_type IN ('temperature','humidity','motion','door_lock','camera')",
                        name="ck_device_type"),
        CheckConstraint("provisioning_status IN ('Pending','Ready','Failed')",
                        name="ck_device_provisioning"),
        CheckConstraint("provisioning_status != 'Ready' OR external_device_id IS NOT NULL",
                        name="ck_ready_identity"),
        Index("uq_iot_device_external_id", "external_device_id", unique=True),
        Index("ix_IoT_Device_company_id", "company_id"),
    )
    device_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_name: Mapped[str] = mapped_column(String(100), nullable=False)
    external_device_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    device_type: Mapped[str] = mapped_column(String(50), nullable=False)
    security_status: Mapped[str] = mapped_column(String(20), nullable=False, default="Normal")
    provisioning_status: Mapped[str] = mapped_column(String(10), nullable=False, default="Pending")


class TrafficObservation(Base):
    __tablename__ = "Traffic_Observation"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "device_id"], ["IoT_Device.company_id", "IoT_Device.device_id"]),
        UniqueConstraint("company_id", "device_id", "observation_id", name="uq_observation_owner"),
        CheckConstraint("window_end > window_start", name="ck_traffic_window"),
        CheckConstraint("message_count >= 0", name="ck_traffic_message_count"),
        CheckConstraint("message_rate >= 0", name="ck_traffic_message_rate"),
        Index("ix_observation_company_device", "company_id", "device_id"),
    )
    observation_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    window_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    message_count: Mapped[int] = mapped_column(Integer, nullable=False)
    message_rate: Mapped[float] = mapped_column(Float, nullable=False)
    traffic_features: Mapped[str | None] = mapped_column(Text)


class SecurityIncident(Base):
    __tablename__ = "Security_Incident"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "device_id"], ["IoT_Device.company_id", "IoT_Device.device_id"]),
        UniqueConstraint("company_id", "device_id", "incident_id", name="uq_incident_owner"),
        CheckConstraint("severity IN ('LOW','MEDIUM','HIGH','CRITICAL')", name="ck_incident_severity"),
        CheckConstraint("incident_status IN ('Open','Contained','Resolved')", name="ck_incident_status"),
        Index("ix_incident_company_device", "company_id", "device_id"),
    )
    incident_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    legacy_severity: Mapped[str | None] = mapped_column(String(10))
    incident_status: Mapped[str] = mapped_column(String(10), default="Open", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    summary: Mapped[str | None] = mapped_column(Text)


class DetectionEvent(Base):
    __tablename__ = "Detection_Event"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "device_id"], ["IoT_Device.company_id", "IoT_Device.device_id"]),
        ForeignKeyConstraint(["company_id", "device_id", "incident_id"],
                             ["Security_Incident.company_id", "Security_Incident.device_id", "Security_Incident.incident_id"]),
        UniqueConstraint("company_id", "device_id", "event_id", name="uq_event_owner"),
        CheckConstraint("detection_type IN ('Flooding','Unauthorized Access','Anomaly')",
                        name="ck_detection_type"),
        Index("ix_event_company_device", "company_id", "device_id"),
    )
    event_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    incident_id: Mapped[int | None] = mapped_column(Integer)
    detection_type: Mapped[str] = mapped_column(String, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    anomaly_score: Mapped[float | None] = mapped_column(Float)
    detected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class ResponseAction(Base):
    __tablename__ = "Response_Action"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "device_id", "incident_id"],
                             ["Security_Incident.company_id", "Security_Incident.device_id", "Security_Incident.incident_id"]),
        UniqueConstraint("company_id", "action_id", name="uq_action_owner"),
        CheckConstraint("action_type IN ('Quarantine','Recovery')", name="ck_response_action_type"),
        CheckConstraint("action_status IN ('Pending','Success','Failed')", name="ck_response_action_status"),
        CheckConstraint("verification_status IN ('Pending','Verified','Failed')", name="ck_response_verification_status"),
        CheckConstraint("verification_status != 'Verified' OR action_status = 'Success'",
                        name="ck_verified_action_success"),
        Index("uq_pending_action_per_device", "company_id", "device_id", unique=True,
              sqlite_where=text("action_status = 'Pending' OR (action_status = 'Success' AND verification_status = 'Pending')")),
    )
    action_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    incident_id: Mapped[int] = mapped_column(Integer, nullable=False)
    is_legacy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    action_type: Mapped[str] = mapped_column(String, nullable=False)
    action_status: Mapped[str] = mapped_column(String, nullable=False, default="Pending")
    verification_status: Mapped[str] = mapped_column(String, nullable=False, default="Pending")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    details: Mapped[str | None] = mapped_column(Text)


class ActionApproval(Base):
    __tablename__ = "Action_Approval"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "action_id"], ["Response_Action.company_id", "Response_Action.action_id"]),
        ForeignKeyConstraint(["company_id", "admin_id"], ["Admin_User.company_id", "Admin_User.admin_id"]),
    )
    action_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    admin_id: Mapped[int] = mapped_column(Integer, nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


# Source compatibility for old imports; table now supports BOTH action types.
RecoveryApproval = ActionApproval


class DetectionResult(Base):
    __tablename__ = "Detection_Result"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "device_id"], ["IoT_Device.company_id", "IoT_Device.device_id"]),
        ForeignKeyConstraint(["company_id", "device_id", "observation_id"],
                             ["Traffic_Observation.company_id", "Traffic_Observation.device_id", "Traffic_Observation.observation_id"]),
        ForeignKeyConstraint(["company_id", "device_id", "incident_id"],
                             ["Security_Incident.company_id", "Security_Incident.device_id", "Security_Incident.incident_id"]),
        UniqueConstraint("company_id", "device_id", "result_id", name="uq_result_owner"),
        CheckConstraint("window_end > window_start", name="ck_detection_result_window"),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="ck_detection_result_risk_score"),
        CheckConstraint("risk_level IN ('LOW','MEDIUM','HIGH','CRITICAL')", name="ck_detection_result_risk_level"),
        CheckConstraint("detection_method IN ('none','rule_based','machine_learning','hybrid')",
                        name="ck_detection_result_method"),
        Index("uq_detection_result_window", "device_id", "window_start", "window_end", unique=True),
        Index("ix_result_company_device", "company_id", "device_id"),
    )
    result_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    observation_id: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    incident_id: Mapped[int | None] = mapped_column(Integer)
    window_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    threat_detected: Mapped[bool] = mapped_column(Boolean, nullable=False)
    detection_method: Mapped[str] = mapped_column(String(30), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(10), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class DetectionResultEvent(Base):
    __tablename__ = "Detection_Result_Event"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "device_id", "result_id"],
                             ["Detection_Result.company_id", "Detection_Result.device_id", "Detection_Result.result_id"]),
        ForeignKeyConstraint(["company_id", "device_id", "event_id"],
                             ["Detection_Event.company_id", "Detection_Event.device_id", "Detection_Event.event_id"]),
    )
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    device_id: Mapped[int] = mapped_column(Integer, nullable=False)
    result_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_id: Mapped[int] = mapped_column(Integer, primary_key=True, unique=True)


class ControllerCommand(Base):
    """Durable signed issuance and result history, scoped to an approved action."""
    __tablename__ = "Controller_Command"
    __table_args__ = (
        ForeignKeyConstraint(["company_id", "action_id"],
                             ["Response_Action.company_id", "Response_Action.action_id"]),
        CheckConstraint("expires_at > issued_at", name="ck_command_expiry"),
        CheckConstraint("authorized_at IS NULL OR (authorized_at >= issued_at AND authorized_at < expires_at)",
                        name="ck_command_authorization_time"),
    )
    action_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    company_id: Mapped[int] = mapped_column(ForeignKey("Company.company_id"), nullable=False)
    jti: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    command_json: Mapped[str] = mapped_column(Text, nullable=False)
    command_token: Mapped[str] = mapped_column(Text, nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime)
    request_details: Mapped[str | None] = mapped_column(Text)
    issuance_history_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    result_history_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
