"""Only add missing MT-1 test devices. Existing stable IDs are never changed."""
from sqlalchemy import select
from database import SessionLocal, DATABASE_MODE, DB_PATH
from models import Company, IoTDevice
from device_profiles import LEGACY_DEMO_TYPES, PROFILES


def main():
    if DATABASE_MODE != "integration" or DB_PATH.name != "digital_immune_test.db":
        raise SystemExit("Integration database required")
    with SessionLocal.begin() as db:
        for code in ("company-a", "company-b"):
            company = db.scalar(select(Company).where(Company.company_code == code))
            if company is None:
                raise RuntimeError(f"Missing demo company: {code}")
            for device_type in PROFILES:
                existing = db.scalar(select(IoTDevice).where(
                    IoTDevice.company_id == company.company_id,
                    IoTDevice.device_type == device_type).limit(1))
                if existing is not None:
                    print("Preserved:", company.company_code, existing.external_device_id)
                    continue
                external = f"company-{company.company_id}-{device_type.replace('_', '-')}-01"
                db.add(IoTDevice(company_id=company.company_id, device_name=device_type,
                                 device_type=device_type, external_device_id=external,
                                 provisioning_status="Pending", security_status="Normal"))
                print("Created Pending:", company.company_code, external)


if __name__ == "__main__":
    main()
