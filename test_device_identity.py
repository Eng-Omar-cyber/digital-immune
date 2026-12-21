import os
import secrets

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from main import app
from database import Base, get_db
from models import AdminUser
from security import hash_password


os.environ["DIGITAL_IMMUNE_JWT_SECRET"] = (
    secrets.token_urlsafe(48)
)

test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)

Base.metadata.create_all(test_engine)


def override_get_db():
    with Session(test_engine) as db:
        yield db


app.dependency_overrides[get_db] = override_get_db


with Session(test_engine) as db:
    db.add(
        AdminUser(
            username="test_admin",
            password_hash=hash_password("TestPassword123!"),
            is_active=True,
        )
    )
    db.commit()


def check(response, expected, message):
    assert response.status_code == expected, (
        f"{message}: Expected {expected}, "
        f"received {response.status_code}"
    )

    print(f"PASS: {message}")

    return response.json()


try:
    with TestClient(app) as client:

        login = check(
            client.post(
                "/auth/login",
                data={
                    "username": "test_admin",
                    "password": "TestPassword123!",
                },
            ),
            200,
            "Admin authentication",
        )

        headers = {
            "Authorization": f"Bearer {login['access_token']}"
        }

        camera = check(
            client.post(
                "/devices",
                headers=headers,
                json={
                    "device_name": "Smart Camera",
                    "device_type": "Camera",
                    "external_device_id": "camera-01",
                },
            ),
            201,
            "Register device with external ID",
        )

        assert isinstance(camera["device_id"], int)
        assert camera["external_device_id"] == "camera-01"

        print("PASS: Internal and external IDs preserved")

        found = check(
            client.get(
                "/devices/by-external-id/camera-01",
                headers=headers,
            ),
            200,
            "Search by external ID",
        )

        assert found["device_id"] == camera["device_id"]

        check(
            client.post(
                "/devices",
                headers=headers,
                json={
                    "device_name": "Another Camera",
                    "device_type": "Camera",
                    "external_device_id": "camera-01",
                },
            ),
            409,
            "Reject duplicate external ID",
        )

        sensor = check(
            client.post(
                "/devices",
                headers=headers,
                json={
                    "device_name": "Temperature Sensor",
                    "device_type": "Sensor",
                },
            ),
            201,
            "Register legacy device without external ID",
        )

        sensor_id = sensor["device_id"]

        assert sensor["external_device_id"] is None

        check(
            client.patch(
                f"/devices/{sensor_id}/external-id",
                headers=headers,
                json={"external_device_id": "camera-01"},
            ),
            409,
            "Reject assigning an existing external ID",
        )

        assigned = check(
            client.patch(
                f"/devices/{sensor_id}/external-id",
                headers=headers,
                json={"external_device_id": "sensor-01"},
            ),
            200,
            "Assign external ID to existing device",
        )

        assert assigned["device_id"] == sensor_id
        assert assigned["external_device_id"] == "sensor-01"

        check(
            client.patch(
                f"/devices/{sensor_id}/external-id",
                headers=headers,
                json={"external_device_id": "sensor-01"},
            ),
            200,
            "Accept repeated identical assignment",
        )

        check(
            client.patch(
                f"/devices/{sensor_id}/external-id",
                headers=headers,
                json={"external_device_id": "sensor-99"},
            ),
            409,
            "Reject changing assigned external ID",
        )

        check(
            client.get(
                "/devices/by-external-id/unknown-device",
                headers=headers,
            ),
            404,
            "Reject unknown external ID",
        )

        check(
            client.post(
                "/devices",
                headers=headers,
                json={
                    "device_name": "Invalid Device",
                    "device_type": "Sensor",
                    "external_device_id": "invalid id!",
                },
            ),
            422,
            "Reject invalid external ID format",
        )

        check(
            client.get(
                "/devices/by-external-id/camera-01"
            ),
            401,
            "Reject unauthenticated access",
        )

        devices = check(
            client.get(
                "/devices",
                headers=headers,
            ),
            200,
            "Retrieve device list",
        )

        assert len(devices) == 2

        print("PASS: No unintended duplicate devices")
        print("\nALL DEVICE IDENTITY TESTS PASSED")

finally:
    app.dependency_overrides.pop(get_db, None)
    test_engine.dispose()