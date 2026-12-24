from fastapi import HTTPException
from sqlalchemy import select
from models import IoTDevice, SecurityIncident, ResponseAction


def company_id(admin):
    if admin.role != "company_admin" or type(admin.company_id) is not int or admin.company_id <= 0:
        raise HTTPException(403, "Company admin required")
    return admin.company_id


def owned_devices_query(admin):
    return select(IoTDevice).where(IoTDevice.company_id == company_id(admin))


def owned_incidents_query(admin):
    return select(SecurityIncident).where(SecurityIncident.company_id == company_id(admin))


def owned_actions_query(admin):
    return select(ResponseAction).where(ResponseAction.company_id == company_id(admin))


def get_owned_device(db, admin, device_id):
    row = db.scalar(owned_devices_query(admin).where(IoTDevice.device_id == device_id))
    if row is None:
        raise HTTPException(404, "Device not found")
    return row


def get_owned_device_by_external_id(db, admin, external_device_id):
    row = db.scalar(owned_devices_query(admin).where(IoTDevice.external_device_id == external_device_id))
    if row is None:
        raise HTTPException(404, "Device not found")
    return row


def get_owned_incident(db, admin, incident_id):
    row = db.scalar(owned_incidents_query(admin).where(SecurityIncident.incident_id == incident_id))
    if row is None:
        raise HTTPException(404, "Incident not found")
    return row


def get_owned_action(db, admin, action_id):
    row = db.scalar(owned_actions_query(admin).where(ResponseAction.action_id == action_id))
    if row is None:
        raise HTTPException(404, "Action not found")
    return row
