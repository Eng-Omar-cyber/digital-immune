from typing import Annotated, Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from database import get_db
from models import Company, IoTDevice
from device_profiles import PROFILES
from service_auth import get_profile_service, get_provisioning_service, require_company, get_controller_service

router = APIRouter(tags=["Service Integration"])
DatabaseSession = Annotated[Session, Depends(get_db)]


class DeviceProfile(BaseModel):
    company_id: int
    device_id: str
    device_type: str
    publish_interval_seconds: int
    max_extra_events_per_window: int
    provisioning_status: Literal["Pending", "Ready", "Failed"]


class ProvisioningResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    company_id: int = Field(gt=0, strict=True)
    provisioning_status: Literal["Ready", "Failed"]


def profile(device):
    interval, extra, _ = PROFILES[device.device_type]
    return DeviceProfile(
        company_id=device.company_id, device_id=device.external_device_id,
        device_type=device.device_type, publish_interval_seconds=interval,
        max_extra_events_per_window=extra, provisioning_status=device.provisioning_status,
    )


@router.get("/service/device-profiles", response_model=list[DeviceProfile])
def list_profiles(db: DatabaseSession, service: Annotated[tuple, Depends(get_profile_service)]):
    query = (select(IoTDevice).join(Company, Company.company_id == IoTDevice.company_id)
             .where(Company.is_active.is_(True), IoTDevice.external_device_id.is_not(None))
             .order_by(IoTDevice.company_id, IoTDevice.device_id))
    if service[1] is not None:
        query = query.where(IoTDevice.company_id.in_(service[1]))
    return [profile(d) for d in db.scalars(query)]


@router.post("/service/devices/{external_device_id}/provisioning-result", response_model=DeviceProfile)
def provisioning_result(external_device_id: str, result: ProvisioningResult, db: DatabaseSession,
                        service: Annotated[tuple, Depends(get_provisioning_service)]):
    require_company(service, result.company_id)
    device = db.scalar(select(IoTDevice).join(Company, Company.company_id == IoTDevice.company_id)
                       .where(IoTDevice.external_device_id == external_device_id,
                              IoTDevice.company_id == result.company_id, Company.is_active.is_(True)))
    if device is None:
        raise HTTPException(404, "Device not found")
    device.provisioning_status = result.provisioning_status
    # Do not change security_status (especially Quarantined).
    db.commit()
    return profile(device)
