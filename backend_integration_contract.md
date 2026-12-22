# Digital Immune System
## Backend and Detection Engine Integration Contract

### 1. Responsibilities

Student 1 - Backend Development:
- Device registration and identification.
- REST API and request validation.
- Detection result storage.
- Incident management.
- Device security status management.
- Response action management.
- Authentication and authorization.

Student 3 - Detection and Machine Learning:
- Data preprocessing.
- Feature preparation.
- Rule-based detection.
- Machine learning anomaly detection.
- Hybrid detection.
- Risk assessment.
- Delivery of detection results to the Backend.

Actual MQTT quarantine and recovery execution belong
to Student 2 and require further integration.

### 2. Communication Protocol

Protocol: REST API
Backend framework: FastAPI
Tested FastAPI version: 0.163.1
Data format: JSON

Local Base URL:
http://127.0.0.1:8000

Endpoint:
POST /detection-results

Swagger Documentation:
http://127.0.0.1:8000/docs

### 3. Authentication

The detection service uses independent Bearer authentication.

Required HTTP headers:

Authorization: Bearer <DETECTION_SERVICE_TOKEN>
Content-Type: application/json

The Backend reads the detection service token from:

DIGITAL_IMMUNE_DETECTION_TOKEN

The detection service must not use an administrator account
or administrator JWT.

Tokens must not be committed to GitHub, included in reports,
or shared through screenshots.

Initial integration must remain local or within an
appropriately secured private environment.

### 4. Device Identification

The Backend maintains two device identifiers:

- device_id: Internal integer primary key.
- external_device_id: Unique external string identifier.

Student 3 sends the external identifier in the device_id
field of the detection result.

The Backend resolves it to its internal integer identifier.

Registered external identifiers:

| External Device ID | Device Type |
|---|---|
| sensor-01 | Temperature Sensor |
| sensor-02 | Humidity Sensor |
| sensor-03 | Motion Sensor |
| door-lock-01 | Smart Door Lock |
| camera-01 | Smart Camera |

Internal integer identifiers may differ between databases.
Student 3 must not hardcode internal identifiers.

### 5. Detection Result Structure

Each request contains one detection result.

All fields in the agreed result structure should be sent.

| Field | Data Type |
|---|---|
| device_id | String |
| window_start | UTC ISO 8601 timestamp |
| window_end | UTC ISO 8601 timestamp |
| threat_detected | Boolean |
| detected_attacks | Array of strings |
| detection_method | String |
| rule_detected | Boolean |
| ml_prediction | Integer |
| ml_detected | Boolean |
| anomaly_score | Number |
| risk_score | Integer |
| risk_level | String |
| risk_factors | JSON object |
| evidence | JSON object |

Example:

```json
{
  "device_id": "sensor-01",
  "window_start": "2026-12-02T00:00:00+00:00",
  "window_end": "2026-12-02T00:00:10+00:00",
  "threat_detected": false,
  "detected_attacks": [],
  "detection_method": "none",
  "rule_detected": false,
  "ml_prediction": 0,
  "ml_detected": false,
  "anomaly_score": -0.0748923167392076,
  "risk_score": 0,
  "risk_level": "LOW",
  "risk_factors": {
    "flooding": false,
    "unauthorized_access": false,
    "ml_anomaly": false
  },
  "evidence": {
    "message_count": 2,
    "message_rate": 0.2,
    "flooding_threshold": 20,
    "unauthorized_attempts": 0,
    "unauthorized_threshold": 1
  }
}
```

The monitoring window duration is 10 seconds.

The Backend validates incoming values and their consistency.
The authoritative validation implementation is
DetectionResultCreate in schemas.py.

### 6. Detection Logic

Supported rule-based attack identifiers:

- flooding
- unauthorized_access

Machine learning prediction:

- 0 = Normal
- 1 = Anomaly

Supported detection methods:

- none
- rule_based
- machine_learning
- hybrid

The hybrid decision is:

threat_detected = rule_detected OR ml_detected

An empty detected_attacks list does not necessarily mean
that the device is behaving normally.

An ML-only detection can have:

- threat_detected = true
- detected_attacks = []
- ml_detected = true

The anomaly score is a model decision score,
not a probability or percentage.

### 7. Risk Assessment

Student 3 is responsible for calculating risk.

| Detection Factor | Risk Points |
|---|---:|
| ML Anomaly | 30 |
| Flooding | 50 |
| Unauthorized Access | 60 |

The combined score is capped at 100.

| Risk Level | Score |
|---|---|
| LOW | 0-24 |
| MEDIUM | 25-49 |
| HIGH | 50-74 |
| CRITICAL | 75-100 |

The Backend preserves the supplied risk score and risk level.

The existing Security Incident model uses:

- Low
- Medium
- High

Incident severity mapping:

| Detection Risk Level | Incident Severity |
|---|---|
| LOW | Low |
| MEDIUM | Medium |
| HIGH | High |
| CRITICAL | High |

The original CRITICAL value remains preserved in the
detection result.

The Backend does not run the detection model or independently
calculate the detection risk score.

### 8. Publishing Policy

Student 3 should send all monitoring results, including:

- Normal windows.
- Rule-based detection results.
- Machine learning anomalies.
- Hybrid detection results.

Normal windows are stored without creating security incidents.

Threat windows are stored and associated with security
incidents and detection events.

A detected threat can change a device from Normal to Alert.

A normal result does not automatically release a quarantined
device or resolve an existing security incident.

Actual MQTT quarantine is not performed by this endpoint.

### 9. Duplicate Handling

A detection result is identified using:

- Device identity.
- window_start.
- window_end.

Timestamps are normalized to UTC.

New result:
HTTP 201 Created.

Identical previously stored result:
HTTP 200 OK, duplicate = true.

Conflicting result for an existing monitoring window:
HTTP 409 Conflict.

Student 3 does not generate the Backend result_id
or event_id.

The Backend generates and returns these identifiers.

### 10. Response Structure

Example of a newly stored normal result:

```json
{
  "result_id": 1,
  "device_id": 1,
  "external_device_id": "sensor-01",
  "observation_id": 1,
  "incident_id": null,
  "event_ids": [],
  "duplicate": false
}
```

For a previously stored identical result, the Backend
returns the original identifiers with duplicate = true.

Threat results can contain an incident_id and one or more
event_ids.

The identifiers are generated by the database.

### 11. Error Handling

| HTTP Status | Meaning |
|---|---|
| 200 | Identical result already stored |
| 201 | New result stored successfully |
| 401 | Missing or invalid detection service token |
| 404 | External device identifier not registered |
| 409 | Different result exists for the same window |
| 422 | Invalid request data |
| 503 | Integration service unavailable or not configured |

Recommended client timeout: 10 seconds.

Student 3 should maintain a persistent local queue of
results whose storage has not been confirmed.

HTTP 200 and 201 confirm successful storage.

Connection failures and temporary server errors may be
retried with a delay.

HTTP 401 requires authentication configuration to be checked.

HTTP 404 requires device registration to be checked.

HTTP 409 and 422 require investigation instead of
repeatedly sending the same invalid or conflicting data.

The retry queue is a Student 3 responsibility and has
not yet been tested with the Backend.

### 12. Integration Database

Initial integration uses a separate SQLite database:

digital_immune_test.db

Database mode environment variable:

DIGITAL_IMMUNE_DB_MODE=integration

The existing local development database remains separate:

digital_immune.db

Synthetic detection data must not be mixed with the
final system data.

### 13. Backend Setup

Windows PowerShell commands:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Select the integration database:

```powershell
$env:DIGITAL_IMMUNE_DB_MODE = "integration"
```

Initialize the integration database:

```powershell
python -c "import models; from database import Base, engine, DB_PATH; assert DB_PATH.name == 'digital_immune_test.db'; Base.metadata.create_all(engine)"
```

Register the five integration devices:

```powershell
python seed_integration_devices.py
```

Configure a new private detection service token in the
current terminal environment.

Start the Backend from the same terminal:

```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

The service token must match between the Backend and
the Detection Engine client.

Do not publish the token or expose the development
server publicly.

### 14. Relevant Backend Source Files

| File | Responsibility |
|---|---|
| main.py | FastAPI application and router registration |
| database.py | Database configuration and sessions |
| models.py | Database models and relationships |
| schemas.py | Detection result validation |
| detection_api.py | Detection result processing |
| detection_service_auth.py | Detection service authentication |
| seed_integration_devices.py | Integration device registration |
| requirements.txt | Python dependencies |

These source files are available in the Backend repository
after the integration changes are committed.

### 15. Local Validation Results

The following tests passed through local Swagger
requests and database verification:

- Detection service authentication.
- Normal detection result.
- Identical duplicate handling.
- Conflicting result rejection.
- Flooding detection result.
- Unauthorized access detection result.
- Machine learning only anomaly.
- Hybrid detection result.
- Unknown device rejection.
- Invalid risk score rejection.
- Database storage and device status verification.

Observed database results:

| Table | Records |
|---|---:|
| IoT_Device | 5 |
| Traffic_Observation | 5 |
| Detection_Result | 5 |
| Security_Incident | 4 |
| Detection_Event | 6 |
| Detection_Result_Event | 6 |

These results were obtained using manually submitted
synthetic detection results.

### 16. Pending Integration Work

- Connect the actual Student 3 Detection Engine client.
- Test connection failure and persistent retry behavior.
- Test repeated detections and incident correlation.
- Verify dashboard representation with Student 4.
- Integrate actual MQTT monitoring data from Student 2.
- Integrate quarantine and recovery execution.
- Perform final end-to-end system testing.

The Backend detection endpoint has passed the initial
local integration tests.

Actual communication between the Detection Engine program
and the Backend has not yet been validated.

The current system is a development prototype and is not
a production-ready security service.