from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException 
from sqlalchemy import select 
from sqlalchemy.orm import Session

from database import get_db
from models import IoTDevice, TrafficObservation
from schemas import (
    DeviceCreate,
    DeviceRead,
    TrafficObservationCreate,
    TrafficObservationRead,
)
from datetime import timezone

app = FastAPI(title="Digital Immune")

DatabaseSession = Annotated[Session, Depends(get_db)]


@app.get("/")
def home():
    return {"message": "Digital Immune backend is running"}


@app.post("/devices", response_model=DeviceRead, status_code=201)
def create_device(device: DeviceCreate, db: DatabaseSession):
    new_device = IoTDevice(
        device_name=device.device_name,
        device_type=device.device_type,
        security_status="Normal",
    )

    db.add(new_device)
    db.commit()
    db.refresh(new_device)

    return new_device


@app.get("/devices", response_model=list[DeviceRead])
def list_devices(db: DatabaseSession):
    devices = db.scalars(
        select(IoTDevice).order_by(IoTDevice.device_id)
    ).all()

    return devices
@app.get("/devices/{device_id}", response_model=DeviceRead)
def get_device(device_id: int, db: DatabaseSession):
    device = db.get(IoTDevice, device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    return device
@app.post(
    "/observations",
    response_model=TrafficObservationRead,
    status_code=201,
)
def create_observation(
    observation: TrafficObservationCreate,
    db: DatabaseSession,
):
    device = db.get(IoTDevice, observation.device_id)

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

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

    return TrafficObservationRead(
        observation_id=new_observation.observation_id,
        device_id=new_observation.device_id,
        window_start=new_observation.window_start.replace(
            tzinfo=timezone.utc
        ),
        window_end=new_observation.window_end.replace(
            tzinfo=timezone.utc
        ),
        message_count=new_observation.message_count,
        message_rate=new_observation.message_rate,
        traffic_features=new_observation.traffic_features,
    )
@app.get(
    "/devices/{device_id}/observations",
    response_model=list[TrafficObservationRead],
)
def list_device_observations(
    device_id: int,
    db: DatabaseSession,
):
    if db.get(IoTDevice, device_id) is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    observations = db.scalars(
        select(TrafficObservation)
        .where(TrafficObservation.device_id == device_id)
        .order_by(TrafficObservation.window_start)
    ).all()

    results = []

    for observation in observations:
        results.append(
            TrafficObservationRead(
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
        )

    return results
