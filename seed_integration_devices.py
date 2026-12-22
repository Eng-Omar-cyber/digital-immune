from sqlalchemy import select

from database import (
    SessionLocal,
    DATABASE_MODE,
    DB_PATH,
)

from models import IoTDevice


DEVICES = [
    ("sensor-01", "Temperature Sensor", "Sensor"),
    ("sensor-02", "Humidity Sensor", "Sensor"),
    ("sensor-03", "Motion Sensor", "Sensor"),
    ("door-lock-01", "Smart Door Lock", "Door Lock"),
    ("camera-01", "Smart Camera", "Camera"),
]


def seed_devices():

    if (
        DATABASE_MODE != "integration"
        or DB_PATH.name != "digital_immune_test.db"
    ):
        raise SystemExit(
            "Operation blocked: Integration database required"
        )

    results = []

    with SessionLocal.begin() as db:

        for external_id, name, device_type in DEVICES:

            device = db.scalar(
                select(IoTDevice).where(
                    IoTDevice.external_device_id
                    == external_id
                )
            )

            if device is None:

                device = IoTDevice(
                    device_name=name,
                    device_type=device_type,
                    external_device_id=external_id,
                    security_status="Normal",
                )

                db.add(device)
                db.flush()

                operation = "Created"

            else:
                operation = "Already exists"

            results.append(
                (
                    operation,
                    device.device_id,
                    device.external_device_id,
                )
            )

    for operation, internal_id, external_id in results:
        print(
            f"{operation}: "
            f"Internal ID={internal_id}, "
            f"External ID={external_id}"
        )

    print("Integration devices ready successfully")


if __name__ == "__main__":
    seed_devices()