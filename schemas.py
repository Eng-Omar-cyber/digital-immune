from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from datetime import datetime

class DeviceCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    device_name: str = Field(min_length=1, max_length=100)
    device_type: str = Field(min_length=1, max_length=50)


class DeviceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    device_id: int
    device_name: str
    device_type: str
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