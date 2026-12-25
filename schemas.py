
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from datetime import datetime


class DeviceCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    device_name: str = Field(min_length=1, max_length=100)
    device_type: Literal["temperature", "humidity", "motion", "door_lock", "camera"]


class DeviceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    device_id: int
    company_id: int
    device_name: str
    device_type: str
    external_device_id: str | None = None
    security_status: Literal["Normal", "Alert", "Quarantined"]
    provisioning_status: Literal["Pending", "Ready", "Failed"]


class DeviceExternalIdUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    external_device_id: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    )


class DeviceStatusUpdate(BaseModel):
    security_status: Literal["Normal", "Alert", "Quarantined"]


class TrafficObservationCreate(BaseModel):
    device_id: int = Field(gt=0)
    window_start: datetime
    window_end: datetime
    message_count: int = Field(ge=0)
    traffic_features: str | None = None

    @model_validator(mode="after")
    def validate_window(self):
        for value in (self.window_start, self.window_end):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(
                    "Times must include a timezone, such as Z or +00:00"
                )

        if self.window_end <= self.window_start:
            raise ValueError(
                "window_end must be after window_start"
            )

        return self


class TrafficObservationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    observation_id: int
    device_id: int
    window_start: datetime
    window_end: datetime
    message_count: int
    message_rate: float
    traffic_features: str | None


class IncidentCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    device_id: int = Field(gt=0)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    summary: str | None = Field(default=None, max_length=2000)


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: int
    device_id: int
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    legacy_severity: str | None = None
    incident_status: Literal["Open", "Contained", "Resolved"]
    created_at: datetime
    summary: str | None


class IncidentStatusUpdate(BaseModel):
    incident_status: Literal["Open", "Contained", "Resolved"]


class DetectionEventCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    device_id: int = Field(gt=0)
    incident_id: int | None = Field(default=None, gt=0)
    detection_type: Literal[
        "Flooding", "Unauthorized Access", "Anomaly"
    ]
    evidence: str = Field(min_length=1, max_length=10000)
    anomaly_score: float | None = Field(
        default=None,
        allow_inf_nan=False,
    )
    detected_at: datetime

    @model_validator(mode="after")
    def validate_detection_time(self):
        if (
            self.detected_at.tzinfo is None
            or self.detected_at.utcoffset() is None
        ):
            raise ValueError(
                "detected_at must include a timezone"
            )

        return self


class DetectionEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: int
    device_id: int
    incident_id: int | None
    detection_type: Literal[
        "Flooding", "Unauthorized Access", "Anomaly"
    ]
    evidence: str
    anomaly_score: float | None
    detected_at: datetime


# Response Action Schemas

class ResponseActionCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    incident_id: int = Field(gt=0)
    action_type: Literal["Quarantine", "Recovery"]
    details: str | None = Field(default=None, max_length=2000)


class ResponseActionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    action_id: int
    incident_id: int
    action_type: Literal["Quarantine", "Recovery"]
    action_status: Literal["Pending", "Success", "Failed"]
    verification_status: Literal["Pending", "Verified", "Failed"]
    created_at: datetime
    details: str | None


class ResponseActionStatusUpdate(BaseModel):
    action_status: Literal["Pending", "Success", "Failed"]
    verification_status: Literal["Pending", "Verified", "Failed"]

    @model_validator(mode="after")
    def validate_status(self):
        if (
            self.verification_status == "Verified"
            and self.action_status != "Success"
        ):
            raise ValueError(
                "Only successful actions can be verified"
            )

        return self


# Quarantine Management Schemas

class QuarantineResult(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    action_status: Literal["Success", "Failed"]
    verification_status: Literal["Pending", "Verified", "Failed"]
    details: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def validate_quarantine_result(self):
        if (
            self.action_status == "Failed"
            and self.verification_status != "Pending"
        ):
            raise ValueError(
                "Failed execution must have Pending verification"
            )

        return self


# Recovery Management Schemas

class RecoveryRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    approved: bool = Field(strict=True)
    details: str | None = Field(default=None, max_length=2000)


class RecoveryResult(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    action_status: Literal["Success", "Failed"]
    verification_status: Literal["Pending", "Verified", "Failed"]
    details: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def validate_recovery_result(self):
        if (
            self.action_status == "Failed"
            and self.verification_status != "Pending"
        ):
            raise ValueError(
                "Failed recovery must have Pending verification"
            )

        return self
# Detection Result Integration Schemas

from datetime import timezone, timedelta
from pydantic import field_validator


class DetectionRiskFactors(BaseModel):
    model_config = ConfigDict(extra="forbid")

    flooding: bool = Field(strict=True)
    unauthorized_access: bool = Field(strict=True)
    ml_anomaly: bool = Field(strict=True)


class DetectionEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message_count: int = Field(
        ge=0,
        strict=True,
    )

    message_rate: float = Field(
        ge=0,
        strict=True,
        allow_inf_nan=False,
    )

    flooding_threshold: float = Field(
        ge=0,
        strict=True,
        allow_inf_nan=False,
    )

    unauthorized_attempts: int = Field(
        ge=0,
        strict=True,
    )

    unauthorized_threshold: float = Field(
        ge=0,
        strict=True,
        allow_inf_nan=False,
    )


class DetectionResultCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: str = Field(
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    )

    window_start: datetime
    window_end: datetime

    threat_detected: bool = Field(strict=True)

    detected_attacks: list[
        Literal["flooding", "unauthorized_access"]
    ] = Field(max_length=2)

    detection_method: Literal[
        "none",
        "rule_based",
        "machine_learning",
        "hybrid",
    ]

    rule_detected: bool = Field(strict=True)

    ml_prediction: int = Field(
        ge=0,
        le=1,
        strict=True,
    )

    ml_detected: bool = Field(strict=True)

    anomaly_score: float = Field(
        strict=True,
        allow_inf_nan=False,
    )

    risk_score: int = Field(
        ge=0,
        le=100,
        strict=True,
    )

    risk_level: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]

    risk_factors: DetectionRiskFactors
    evidence: DetectionEvidence


    @field_validator(
        "window_start",
        "window_end",
        mode="before",
    )
    @classmethod
    def validate_timestamp(cls, value):
        if not isinstance(value, str) or "T" not in value:
            raise ValueError(
                "Timestamp must use ISO 8601 format"
            )

        timestamp = datetime.fromisoformat(value)

        if (
            timestamp.tzinfo is None
            or timestamp.utcoffset() is None
        ):
            raise ValueError(
                "Timestamp must include timezone"
            )

        return timestamp.astimezone(timezone.utc)


    @model_validator(mode="after")
    def validate_detection_result(self):

        # Validate monitoring window

        if (
            self.window_end - self.window_start
            != timedelta(seconds=10)
        ):
            raise ValueError(
                "Monitoring window must be 10 seconds"
            )

        # Validate duplicate attack labels

        attacks = set(self.detected_attacks)

        if len(attacks) != len(self.detected_attacks):
            raise ValueError(
                "Duplicate attack types are not allowed"
            )

        # Validate rule-based detection

        if self.rule_detected != bool(attacks):
            raise ValueError(
                "Inconsistent rule-based detection"
            )

        # Validate ML prediction

        if self.ml_detected != (
            self.ml_prediction == 1
        ):
            raise ValueError(
                "Inconsistent ML prediction"
            )

        # Validate hybrid detection decision

        expected_threat = (
            self.rule_detected or self.ml_detected
        )

        if self.threat_detected != expected_threat:
            raise ValueError(
                "Inconsistent threat detection"
            )

        # Validate detection method

        if self.rule_detected and self.ml_detected:
            expected_method = "hybrid"

        elif self.rule_detected:
            expected_method = "rule_based"

        elif self.ml_detected:
            expected_method = "machine_learning"

        else:
            expected_method = "none"

        if self.detection_method != expected_method:
            raise ValueError(
                "Inconsistent detection method"
            )

        # Validate risk factors

        if self.risk_factors.flooding != (
            "flooding" in attacks
        ):
            raise ValueError(
                "Inconsistent flooding risk factor"
            )

        if self.risk_factors.unauthorized_access != (
            "unauthorized_access" in attacks
        ):
            raise ValueError(
                "Inconsistent unauthorized access risk factor"
            )

        if (
            self.risk_factors.ml_anomaly
            != self.ml_detected
        ):
            raise ValueError(
                "Inconsistent ML anomaly risk factor"
            )

        # Validate risk classification

        if self.risk_score <= 24:
            expected_level = "LOW"

        elif self.risk_score <= 49:
            expected_level = "MEDIUM"

        elif self.risk_score <= 74:
            expected_level = "HIGH"

        else:
            expected_level = "CRITICAL"

        if self.risk_level != expected_level:
            raise ValueError(
                "Risk level does not match risk score"
            )

        # A threat with LOW (or a normal window with non-LOW) contradicts MT-1.
        # Individual risk weights remain the detector's responsibility.
        if self.threat_detected == (self.risk_level == "LOW"):
            raise ValueError("Inconsistent threat and risk level")

        # Validate message rate

        expected_rate = (
            self.evidence.message_count / 10
        )

        if abs(
            self.evidence.message_rate - expected_rate
        ) > 0.000001:
            raise ValueError(
                "Message rate does not match monitoring window"
            )

        return self


class DetectionResultResponse(BaseModel):
    result_id: int
    device_id: int
    external_device_id: str
    observation_id: int
    incident_id: int | None
    event_ids: list[int]
    duplicate: bool
