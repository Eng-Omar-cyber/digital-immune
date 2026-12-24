"""Synthetic legacy DB matches the previously uploaded schema plus company ownership."""
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

os.environ["DIGITAL_IMMUNE_DB_MODE"] = "integration"
from migrate_mt1 import migrate

LEGACY_DDL = r"""
CREATE TABLE "Company" (
	company_id INTEGER NOT NULL,
	company_code VARCHAR(50) NOT NULL,
	company_name VARCHAR(150) NOT NULL,
	is_active BOOLEAN NOT NULL,
	created_at DATETIME NOT NULL,
	PRIMARY KEY (company_id),
	UNIQUE (company_code)
)

;

CREATE TABLE "Admin_User" (
	admin_id INTEGER NOT NULL,
	company_id INTEGER NOT NULL,
	username VARCHAR(100) NOT NULL,
	password_hash VARCHAR(255) NOT NULL,
	is_active BOOLEAN NOT NULL,
	created_at DATETIME NOT NULL,
	PRIMARY KEY (admin_id),
	FOREIGN KEY(company_id) REFERENCES "Company" (company_id),
	UNIQUE (username)
)

;

CREATE TABLE "IoT_Device" (
	device_id INTEGER NOT NULL,
	company_id INTEGER NOT NULL,
	device_name VARCHAR NOT NULL,
	external_device_id VARCHAR(100),
	device_type VARCHAR NOT NULL,
	security_status VARCHAR NOT NULL,
	PRIMARY KEY (device_id),
	CONSTRAINT ck_device_security_status CHECK (security_status IN ('Normal', 'Alert', 'Quarantined')),
	FOREIGN KEY(company_id) REFERENCES "Company" (company_id)
)

;

CREATE TABLE "Security_Incident" (
	incident_id INTEGER NOT NULL,
	device_id INTEGER NOT NULL,
	severity VARCHAR NOT NULL,
	incident_status VARCHAR NOT NULL,
	created_at DATETIME NOT NULL,
	summary TEXT,
	PRIMARY KEY (incident_id),
	CONSTRAINT ck_incident_severity CHECK (severity IN ('Low', 'Medium', 'High')),
	CONSTRAINT ck_incident_status CHECK (incident_status IN ('Open', 'Contained', 'Resolved')),
	FOREIGN KEY(device_id) REFERENCES "IoT_Device" (device_id)
)

;

CREATE TABLE "Traffic_Observation" (
	observation_id INTEGER NOT NULL,
	device_id INTEGER NOT NULL,
	window_start DATETIME NOT NULL,
	window_end DATETIME NOT NULL,
	message_count INTEGER NOT NULL,
	message_rate FLOAT NOT NULL,
	traffic_features TEXT,
	PRIMARY KEY (observation_id),
	CONSTRAINT ck_traffic_window CHECK (window_end > window_start),
	CONSTRAINT ck_traffic_message_count CHECK (message_count >= 0),
	CONSTRAINT ck_traffic_message_rate CHECK (message_rate >= 0),
	FOREIGN KEY(device_id) REFERENCES "IoT_Device" (device_id)
)

;

CREATE TABLE "Detection_Event" (
	event_id INTEGER NOT NULL,
	device_id INTEGER NOT NULL,
	incident_id INTEGER,
	detection_type VARCHAR NOT NULL,
	evidence TEXT NOT NULL,
	anomaly_score FLOAT,
	detected_at DATETIME NOT NULL,
	PRIMARY KEY (event_id),
	CONSTRAINT ck_detection_type CHECK (detection_type IN ('Flooding', 'Unauthorized Access', 'Anomaly')),
	FOREIGN KEY(device_id) REFERENCES "IoT_Device" (device_id),
	FOREIGN KEY(incident_id) REFERENCES "Security_Incident" (incident_id)
)

;

CREATE TABLE "Detection_Result" (
	result_id INTEGER NOT NULL,
	device_id INTEGER NOT NULL,
	observation_id INTEGER NOT NULL,
	incident_id INTEGER,
	window_start DATETIME NOT NULL,
	window_end DATETIME NOT NULL,
	threat_detected BOOLEAN NOT NULL,
	detection_method VARCHAR(30) NOT NULL,
	risk_score INTEGER NOT NULL,
	risk_level VARCHAR(10) NOT NULL,
	payload_json TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	PRIMARY KEY (result_id),
	CONSTRAINT ck_detection_result_window CHECK (window_end > window_start),
	CONSTRAINT ck_detection_result_risk_score CHECK (risk_score BETWEEN 0 AND 100),
	CONSTRAINT ck_detection_result_risk_level CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
	CONSTRAINT ck_detection_result_method CHECK (detection_method IN ('none', 'rule_based', 'machine_learning', 'hybrid')),
	FOREIGN KEY(device_id) REFERENCES "IoT_Device" (device_id),
	UNIQUE (observation_id),
	FOREIGN KEY(observation_id) REFERENCES "Traffic_Observation" (observation_id),
	FOREIGN KEY(incident_id) REFERENCES "Security_Incident" (incident_id)
)

;

CREATE TABLE "Response_Action" (
	action_id INTEGER NOT NULL,
	incident_id INTEGER NOT NULL,
	action_type VARCHAR NOT NULL,
	action_status VARCHAR NOT NULL,
	verification_status VARCHAR NOT NULL,
	created_at DATETIME NOT NULL,
	details TEXT,
	PRIMARY KEY (action_id),
	CONSTRAINT ck_response_action_type CHECK (action_type IN ('Quarantine', 'Recovery')),
	CONSTRAINT ck_response_action_status CHECK (action_status IN ('Pending', 'Success', 'Failed')),
	CONSTRAINT ck_response_verification_status CHECK (verification_status IN ('Pending', 'Verified', 'Failed')),
	CONSTRAINT ck_verified_action_success CHECK (verification_status != 'Verified' OR action_status = 'Success'),
	FOREIGN KEY(incident_id) REFERENCES "Security_Incident" (incident_id)
)

;

CREATE TABLE "Detection_Result_Event" (
	result_id INTEGER NOT NULL,
	event_id INTEGER NOT NULL,
	PRIMARY KEY (result_id, event_id),
	FOREIGN KEY(result_id) REFERENCES "Detection_Result" (result_id),
	UNIQUE (event_id),
	FOREIGN KEY(event_id) REFERENCES "Detection_Event" (event_id)
)

;

CREATE TABLE "Recovery_Approval" (
	action_id INTEGER NOT NULL,
	admin_id INTEGER NOT NULL,
	approved_at DATETIME NOT NULL,
	PRIMARY KEY (action_id),
	FOREIGN KEY(action_id) REFERENCES "Response_Action" (action_id),
	FOREIGN KEY(admin_id) REFERENCES "Admin_User" (admin_id)
)

;
CREATE UNIQUE INDEX uq_iot_device_external_id ON "IoT_Device" (external_device_id);
CREATE UNIQUE INDEX uq_detection_result_window ON "Detection_Result" (device_id, window_start, window_end);
"""


def main():
    with TemporaryDirectory() as temp:
        path = Path(temp) / "legacy.db"
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript(LEGACY_DDL)
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("INSERT INTO Company(company_id,company_code,company_name,is_active,created_at) VALUES (1,'company-a','A',1,'2026-12-24')")
            db.execute("INSERT INTO Company(company_id,company_code,company_name,is_active,created_at) VALUES (2,'company-b','B',1,'2026-12-24')")
            db.execute("INSERT INTO Admin_User(admin_id,company_id,username,password_hash,is_active,created_at) VALUES (1,1,'test_admin','synthetic-hash',1,'2026-12-24')")
            for i,(ext,typ) in enumerate([("sensor-01","Sensor"),("sensor-02","Sensor"),("sensor-03","Sensor"),("door-lock-01","Door Lock"),("camera-01","Camera")],1):
                db.execute("INSERT INTO IoT_Device(device_id,company_id,device_name,external_device_id,device_type,security_status) VALUES (?,?,?,?,?,?)",(i,1,ext,ext,typ,"Alert"))
            db.execute("INSERT INTO Traffic_Observation(observation_id,device_id,window_start,window_end,message_count,message_rate) VALUES (1,1,'2026-12-24 00:00:00','2026-12-24 00:00:10',50,5.0)")
            db.execute("INSERT INTO Security_Incident(incident_id,device_id,severity,incident_status,created_at) VALUES (1,1,'High','Contained','2026-12-24')")
            db.execute("INSERT INTO Detection_Event(event_id,device_id,incident_id,detection_type,evidence,detected_at) VALUES (1,1,1,'Flooding','historical','2026-12-24')")
            db.execute("INSERT INTO Detection_Result(result_id,device_id,observation_id,incident_id,window_start,window_end,threat_detected,detection_method,risk_score,risk_level,payload_json,created_at) VALUES (1,1,1,1,'2026-12-24 00:00:00','2026-12-24 00:00:10',1,'hybrid',80,'CRITICAL','historical-payload','2026-12-24')")
            db.execute("INSERT INTO Detection_Result_Event(result_id,event_id) VALUES (1,1)")
            db.execute("INSERT INTO Response_Action(action_id,incident_id,action_type,action_status,verification_status,created_at) VALUES (1,1,'Recovery','Pending','Pending','2026-12-24')")
            db.execute("INSERT INTO Recovery_Approval(action_id,admin_id,approved_at) VALUES (1,1,'2026-12-24')")
        backup=migrate(path, Path(temp)/"backups")
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA foreign_keys=ON")
            assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
            assert db.execute("SELECT severity,legacy_severity FROM Security_Incident").fetchone()==("HIGH","High")
            assert db.execute("SELECT payload_json,risk_level FROM Detection_Result").fetchone()==("historical-payload","CRITICAL")
            assert db.execute("SELECT company_id,admin_id FROM Action_Approval").fetchone()==(1,1)
            assert db.execute("SELECT company_id,device_id FROM Detection_Result_Event").fetchone()==(1,1)
            assert db.execute("SELECT external_device_id,device_type,provisioning_status FROM IoT_Device WHERE device_id=1").fetchone()==("sensor-01","temperature","Pending")
            try:
                db.execute("UPDATE Detection_Result SET company_id=2 WHERE result_id=1")
            except sqlite3.IntegrityError:
                db.rollback()
            else:
                raise AssertionError("Foreign ownership update accepted")
        with closing(sqlite3.connect(backup)) as db, db:
            assert db.execute("SELECT severity FROM Security_Incident").fetchone()==("High",)
            assert db.execute("SELECT count(*) FROM Recovery_Approval").fetchone()==(1,)
        print("PASS: historical records, IDs, raw scores and original backup preserved")
        # A separate invalid copy: deliberately conflict an approval with another company.
        bad=Path(temp)/"invalid.db"
        with closing(sqlite3.connect(backup)) as src, closing(sqlite3.connect(bad)) as dst, dst:
            src.backup(dst)
            dst.execute("UPDATE Admin_User SET company_id=2 WHERE admin_id=1")
        try:
            migrate(bad,Path(temp)/"backups")
        except RuntimeError as e:
            assert "foreign key" in str(e).lower()
        else:
            raise AssertionError("Invalid legacy ownership accepted")
        with closing(sqlite3.connect(bad)) as db, db:
            assert db.execute("SELECT severity FROM Security_Incident").fetchone()==("High",)
            assert db.execute("SELECT count(*) FROM Recovery_Approval").fetchone()==(1,)
        print("PASS: inconsistent old ownership rejected and migration rolled back")


if __name__ == "__main__":
    main()
