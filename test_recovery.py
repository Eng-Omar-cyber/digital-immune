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


os.environ.setdefault(
    "DIGITAL_IMMUNE_JWT_SECRET",
    secrets.token_urlsafe(48),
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

test_password = "TestPassword123!"

with Session(test_engine) as db:
    admin = AdminUser(
        username="test_admin",
        password_hash=hash_password(test_password),
        is_active=True,
    )

    db.add(admin)
    db.commit()


def check(response, expected, message):
    assert response.status_code == expected, (
        f"{message}: Expected {expected}, "
        f"received {response.status_code}: {response.text}"
    )

    print(f"PASS: {message}")

    return response.json()


try:
    with TestClient(app) as client:

        login = client.post(
            "/auth/login",
            data={
                "username": "test_admin",
                "password": test_password,
            },
        )

        token = check(
            login, 200, "Admin login"
        )["access_token"]

        headers = {
            "Authorization": f"Bearer {token}"
        }

        device = check(
            client.post(
                "/devices",
                headers=headers,
                json={
                    "device_name": "Recovery Test Camera",
                    "device_type": "Camera",
                },
            ),
            201,
            "Device registration",
        )

        device_id = device["device_id"]

        incident = check(
            client.post(
                "/incidents",
                headers=headers,
                json={
                    "device_id": device_id,
                    "severity": "High",
                    "summary": "Automated recovery test",
                },
            ),
            201,
            "Incident creation",
        )

        incident_id = incident["incident_id"]

        check(
            client.patch(
                f"/devices/{device_id}/status",
                headers=headers,
                json={"security_status": "Quarantined"},
            ),
            409,
            "Reject direct quarantine status change",
        )

        check(
            client.patch(
                f"/incidents/{incident_id}/status",
                headers=headers,
                json={"incident_status": "Resolved"},
            ),
            409,
            "Reject direct high severity incident resolution",
        )

        check(
            client.post(
                "/response-actions",
                headers=headers,
                json={
                    "incident_id": incident_id,
                    "action_type": "Quarantine",
                },
            ),
            409,
            "Reject direct response action creation",
        )

        quarantine = check(
            client.post(
                f"/incidents/{incident_id}/quarantine",
                headers=headers,
            ),
            201,
            "Quarantine request",
        )

        quarantine_id = quarantine["action_id"]

        check(
            client.post(
                f"/incidents/{incident_id}/quarantine",
                headers=headers,
            ),
            409,
            "Reject duplicate quarantine request",
        )

        check(
            client.post(
                f"/response-actions/{quarantine_id}/quarantine-result",
                headers=headers,
                json={
                    "action_status": "Success",
                    "verification_status": "Verified",
                    "details": "Simulated quarantine successful",
                },
            ),
            200,
            "Quarantine verification",
        )

        check(
            client.post(
                f"/incidents/{incident_id}/recovery",
                json={"approved": True},
            ),
            401,
            "Reject unauthenticated recovery",
        )

        check(
            client.post(
                f"/incidents/{incident_id}/recovery",
                headers=headers,
                json={"approved": False},
            ),
            403,
            "Reject recovery without approval",
        )

        check(
            client.patch(
                f"/devices/{device_id}/status",
                headers=headers,
                json={"security_status": "Normal"},
            ),
            409,
            "Reject direct removal of quarantine",
        )

        recovery = check(
            client.post(
                f"/incidents/{incident_id}/recovery",
                headers=headers,
                json={
                    "approved": True,
                    "details": "Recovery approved by test admin",
                },
            ),
            201,
            "Approved recovery request",
        )

        recovery_id = recovery["action_id"]

        check(
            client.get(
                f"/response-actions/{recovery_id}/approval"
            ),
            401,
            "Reject unauthorized approval access",
        )

        check(
            client.post(
                f"/incidents/{incident_id}/recovery",
                headers=headers,
                json={"approved": True},
            ),
            409,
            "Reject duplicate recovery request",
        )

        check(
            client.patch(
                f"/response-actions/{recovery_id}/status",
                headers=headers,
                json={
                    "action_status": "Success",
                    "verification_status": "Verified",
                },
            ),
            409,
            "Reject direct recovery status modification",
        )

        approval = check(
            client.get(
                f"/response-actions/{recovery_id}/approval",
                headers=headers,
            ),
            200,
            "Retrieve recovery approval record",
        )

        assert approval["username"] == "test_admin"
        assert approval["action_id"] == recovery_id

        print("PASS: Admin identity recorded correctly")

        check(
            client.post(
                f"/response-actions/{recovery_id}/recovery-result",
                headers=headers,
                json={
                    "action_status": "Success",
                    "verification_status": "Verified",
                    "details": "Simulated recovery successful",
                },
            ),
            200,
            "Recovery verification",
        )

        device = check(
            client.get(
                f"/devices/{device_id}",
                headers=headers,
            ),
            200,
            "Retrieve final device status",
        )

        assert device["security_status"] == "Normal"

        print("PASS: Device returned to Normal")

        incident = check(
            client.get(
                f"/incidents/{incident_id}",
                headers=headers,
            ),
            200,
            "Retrieve final incident status",
        )

        assert incident["incident_status"] == "Resolved"

        print("PASS: Incident successfully resolved")

        check(
            client.post(
                f"/response-actions/{recovery_id}/recovery-result",
                headers=headers,
                json={
                    "action_status": "Success",
                    "verification_status": "Verified",
                },
            ),
            409,
            "Reject finalized recovery replay",
        )

        print("\nALL TESTS PASSED")

finally:
    app.dependency_overrides.pop(get_db, None)
    test_engine.dispose()