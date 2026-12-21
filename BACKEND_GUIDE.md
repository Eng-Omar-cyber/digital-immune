# Digital Immune - Backend Guide

## 1. Overview

The backend manages IoT devices, traffic observations,
security incidents, detection events, response actions,
admin authentication, and recovery approvals.

## 2. Technologies

- Python
- FastAPI
- SQLAlchemy
- SQLite
- Pydantic
- Argon2 Password Hashing
- JWT Authentication

## 3. Installation

Create a virtual environment:

```powershell
python -m venv .venv
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required libraries:

```powershell
pip install -r requirements.txt
```

## 4. Database Initialization

Create the required database tables:

```powershell
python -c "import models; from database import Base, engine; Base.metadata.create_all(engine)"
```

Create a local admin account:

```powershell
python create_admin.py
```

## 5. Running the Backend

Configure a temporary JWT secret:

```powershell
$env:DIGITAL_IMMUNE_JWT_SECRET = python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Start the server from the same terminal:

```powershell
python -m uvicorn main:app --reload
```

Swagger API Documentation:

http://127.0.0.1:8000/docs

## 6. Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /auth/login | Admin login |
| GET | /auth/me | Get authenticated admin |

The login endpoint accepts form data containing a username
and password.

Protected endpoints require:

Authorization: Bearer <access_token>

Access tokens expire after 30 minutes.

## 7. Device Management

| Method | Endpoint |
|--------|----------|
| POST | /devices |
| GET | /devices |
| GET | /devices/{device_id} |
| PATCH | /devices/{device_id}/status |

Device registration example:

```json
{
  "device_name": "Smart Camera",
  "device_type": "Camera"
}
```

The backend generates a unique integer device ID.

Device names do not need to be unique.

Device security states:

- Normal
- Alert
- Quarantined

Quarantine transitions must use the response workflow.

## 8. Traffic Observations

| Method | Endpoint |
|--------|----------|
| POST | /observations |
| GET | /devices/{device_id}/observations |

Example:

```json
{
  "device_id": 1,
  "window_start": "2026-12-20T12:00:00Z",
  "window_end": "2026-12-20T12:01:00Z",
  "message_count": 120,
  "traffic_features": null
}
```

The backend calculates the message rate automatically.

Traffic features currently accept a string or null.
The final feature structure requires team agreement.

## 9. Security Incidents

| Method | Endpoint |
|--------|----------|
| POST | /incidents |
| GET | /incidents |
| GET | /incidents/{incident_id} |
| PATCH | /incidents/{incident_id}/status |
| GET | /devices/{device_id}/incidents |

Severity levels:

- Low
- Medium
- High

Incident states:

- Open
- Contained
- Resolved

High severity incidents require the response workflow
for status transitions.

## 10. Detection Events

| Method | Endpoint |
|--------|----------|
| POST | /detection-events |
| GET | /incidents/{incident_id}/detection-events |

Supported detection types:

- Flooding
- Unauthorized Access
- Anomaly

Example:

```json
{
  "device_id": 1,
  "incident_id": null,
  "detection_type": "Anomaly",
  "evidence": "Unusual message rate",
  "anomaly_score": null,
  "detected_at": "2026-12-20T12:01:00Z"
}
```

The final detection output and score convention
require agreement with the detection module.

## 11. Quarantine and Recovery

| Method | Endpoint |
|--------|----------|
| POST | /incidents/{incident_id}/quarantine |
| POST | /response-actions/{action_id}/quarantine-result |
| POST | /incidents/{incident_id}/recovery |
| POST | /response-actions/{action_id}/recovery-result |
| GET | /incidents/{incident_id}/response-actions |
| GET | /response-actions/{action_id}/approval |

Recovery request example:

```json
{
  "approved": true,
  "details": "Admin approved recovery"
}
```

Successful execution and verification example:

```json
{
  "action_status": "Success",
  "verification_status": "Verified",
  "details": "Operation completed successfully"
}
```

Recovery requires an authenticated admin and a stored
approval record.

Device and incident states are updated after successful
execution and verification.

Generic response action creation and status modification
endpoints are restricted to prevent workflow bypass.

## 12. Database Tables

1. IoT_Device
2. Traffic_Observation
3. Security_Incident
4. Detection_Event
5. Response_Action
6. Admin_User
7. Recovery_Approval

## 13. Automated Testing

Run the backend workflow tests:

```powershell
python test_recovery.py
```

Tests cover authentication, authorization, quarantine,
recovery, approval tracking, and invalid workflow transitions.

## 14. Security

- Admin passwords are hashed using Argon2.
- Protected APIs require JWT authentication.
- Recovery approvals record admin identity and time.
- Workflow bypass and duplicate active action requests
  are restricted.
- Local database files and secrets are excluded from Git.

## 15. Pending Team Integration

- Agreement on traffic feature structure.
- Integration with MQTT simulation and traffic collection.
- Integration with the detection engine.
- Integration with the quarantine and recovery controller.
- Integration with dashboard authentication.
- Separate service authentication and permissions.
- Final end-to-end system testing.

The current backend workflow has been tested locally
using simulated execution results.

Actual MQTT isolation and recovery are not connected yet.
The backend is a development prototype, not a
production-ready security service.

## 16. Device Identity Integration

Each device has two identifiers:

- device_id: Internal integer primary key.
- external_device_id: Unique external string identifier.

External identifiers agreed by the team:

- sensor-01
- sensor-02
- sensor-03
- door-lock-01
- camera-01

Device identity endpoints:

- POST /devices
- GET /devices/by-external-id/{external_device_id}
- PATCH /devices/{device_id}/external-id

External IDs cannot be changed after assignment through
the current API. Duplicate external IDs are rejected.

Existing databases must be migrated using:

python migrate_device_identity.py

Run automated identity tests using:

python test_device_identity.py

Internal IDs may differ between database installations.
External IDs remain consistent across team components.

Team devices must be registered in each local database.
Database files must not be uploaded to GitHub.
