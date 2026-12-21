
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from datetime import datetime


class DeviceCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    device_name: str = Field(min_length=1, max_length=100)
    device_type: str = Field(min_length=1, max_length=50)

    external_device_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    )


class DeviceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    device_id: int
    device_name: str
    device_type: str
    external_device_id: str | None = None
    security_status: Literal["Normal", "Alert", "Quarantined"]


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
    severity: Literal["Low", "Medium", "High"]
    summary: str | None = Field(default=None, max_length=2000)


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: int
    device_id: int
    severity: Literal["Low", "Medium", "High"]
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
    model_config = ConfigDict(str_strip_whitespace=True)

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
    model_config = ConfigDict(str_strip_whitespace=True)

    approved: bool = Field(strict=True)
    details: str | None = Field(default=None, max_length=2000)


class RecoveryResult(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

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
