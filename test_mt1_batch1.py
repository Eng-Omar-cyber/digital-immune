import os
import secrets
from datetime import datetime, timezone
import tempfile
from pathlib import Path
import sqlite3

os.environ["DIGITAL_IMMUNE_DB_MODE"] = "integration"
os.environ.pop("DIGITAL_IMMUNE_CONTROLLER_PRIVATE_KEY_FILE", None)
os.environ["DIGITAL_IMMUNE_JWT_SECRET"] = secrets.token_urlsafe(48)
for role, scope in (("DETECTION", "1,2"), ("PROVISIONING", "1,2"), ("CONTROLLER", "1")):
    os.environ[f"DIGITAL_IMMUNE_{role}_TOKEN"] = secrets.token_urlsafe(48)
    os.environ[f"DIGITAL_IMMUNE_{role}_COMPANY_IDS"] = scope

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from main import app
from database import Base, get_db
from models import (Company, AdminUser, IoTDevice, DetectionResult, SecurityIncident,
                    TrafficObservation, ActionApproval, ResponseAction, DetectionEvent)
from security import hash_password

engine = create_engine("sqlite://", connect_args={"check_same_thread":False}, poolclass=StaticPool)
@event.listens_for(engine, "connect")
def fk(conn, _):
    conn.execute("PRAGMA foreign_keys=ON")

Base.metadata.create_all(engine)
password = "SyntheticTestPassword!2026"
with Session(engine) as db:
    db.add_all([Company(company_id=i, company_code=f"company-{i}", company_name=f"Company {i}") for i in (1,2,3)])
    db.flush()
    db.add_all([AdminUser(admin_id=i, company_id=i, username=f"admin{i}", password_hash=hash_password(password))
                for i in (1,2)])
    db.add(AdminUser(admin_id=3, company_id=None, username="operator", role="platform_operator",
                     password_hash=hash_password(password)))
    db.add(AdminUser(admin_id=4, company_id=3, username="pending", password_hash=None,
                     account_status="Pending", is_active=False))
    db.commit()

def override():
    with Session(engine) as db:
        yield db
app.dependency_overrides[get_db] = override

def check(resp, code, label):
    if resp.status_code != code:
        raise AssertionError(f"{label}: expected {code}, got {resp.status_code}: {resp.text[:500]}")
    print("PASS:", label)
    return resp.json()

def service(role, cid=None):
    h = {"Authorization":"Bearer " + os.environ[f"DIGITAL_IMMUNE_{role}_TOKEN"]}
    if cid is not None: h["X-Company-ID"] = str(cid)
    return h

def result_payload(device, risk="HIGH", start="2026-12-24T00:00:00+00:00", end="2026-12-24T00:00:10+00:00"):
    ml = risk in ("MEDIUM", "CRITICAL")
    flooding = risk in ("HIGH", "CRITICAL")
    threat = ml or flooding
    return {
        "device_id":device, "window_start":start, "window_end":end,
        "threat_detected":threat, "detected_attacks":["flooding"] if flooding else [],
        "detection_method":"hybrid" if ml and flooding else "machine_learning" if ml else "rule_based" if flooding else "none",
        "rule_detected":flooding, "ml_prediction":int(ml), "ml_detected":ml, "anomaly_score":-0.05,
        "risk_score":{"LOW":0,"MEDIUM":30,"HIGH":50,"CRITICAL":80}[risk], "risk_level":risk,
        "risk_factors":{"flooding":flooding,"unauthorized_access":False,"ml_anomaly":ml},
        "evidence":{"message_count":50 if flooding else 2,"message_rate":5.0 if flooding else 0.2,
                    "flooding_threshold":20,"unauthorized_attempts":0,"unauthorized_threshold":1}
    }


def main():
    with TestClient(app) as c:
        def login(name):
            t=check(c.post("/auth/login", data={"username":name,"password":password}),200,"login "+name)["access_token"]
            return {"Authorization":"Bearer "+t}
        a,b,op=login("admin1"),login("admin2"),login("operator")
        check(c.post("/auth/login",data={"username":"pending","password":password}),401,"pending login denied")
        assert check(c.get("/auth/me",headers=op),200,"operator role")["role"]=="platform_operator"
        check(c.get("/devices",headers=op),403,"operator cannot see companies' devices")
        check(c.get("/devices"),401,"unauthenticated devices denied")
        body={"device_name":"Temperature 01","device_type":"temperature"}
        d1=check(c.post("/devices",headers=a,json=body),201,"register A")
        d2=check(c.post("/devices",headers=b,json=body),201,"register B")
        assert d1["external_device_id"] != d2["external_device_id"]
        assert d1["company_id"]==1 and d2["company_id"]==2
        check(c.post("/devices",headers=a,json={**body,"company_id":2}),422,"injected company rejected")
        assert len(check(c.get("/devices",headers=a),200,"A device list"))==1
        assert len(check(c.get("/devices",headers=b),200,"B device list"))==1
        i1=d1["device_id"]; e1=d1["external_device_id"]; e2=d2["external_device_id"]
        check(c.get(f"/devices/{i1}",headers=b),404,"cross-tenant internal ID")
        check(c.get(f"/devices/by-external-id/{e1}",headers=b),404,"cross-tenant external ID")
        check(c.patch(f"/devices/{i1}/status",headers=b,json={"security_status":"Alert"}),404,"cross-tenant write")
        check(c.patch(f"/devices/{i1}/status",headers=a,json={"security_status":"Quarantined"}),409,"direct quarantine denied")
        profiles=check(c.get("/service/device-profiles",headers=service("DETECTION")),200,"detector profiles")
        assert len(profiles)==2 and profiles[0]["publish_interval_seconds"]==5
        p=result_payload(e1)
        check(c.post("/detection-results",headers=service("DETECTION",1),json=p),503,"unprovisioned result denied")
        check(c.post(f"/service/devices/{e1}/provisioning-result",headers=service("DETECTION"),json={"company_id":1,"provisioning_status":"Ready"}),403,"detector cannot provision")
        check(c.post(f"/service/devices/{e1}/provisioning-result",headers=service("PROVISIONING"),json={"company_id":2,"provisioning_status":"Ready"}),404,"wrong provisioning company")
        for e, cid in ((e1,1),(e2,2)):
            check(c.post(f"/service/devices/{e}/provisioning-result",headers=service("PROVISIONING"),json={"company_id":cid,"provisioning_status":"Ready"}),200,f"mock provision {cid}")
        check(c.post("/detection-results",headers=service("DETECTION"),json=p),422,"missing company header")
        check(c.post("/detection-results",headers=service("DETECTION",2),json=p),404,"wrong company without disclosure")
        check(c.post("/detection-results",headers=service("DETECTION",3),json=p),403,"service outside scope")
        with Session(engine) as db:
            assert db.scalar(select(func.count()).select_from(DetectionResult))==0
        first=check(c.post("/detection-results",headers=service("DETECTION",1),json=p),201,"new result")
        dup=check(c.post("/detection-results",headers=service("DETECTION",1),json=p),200,"identical duplicate")
        assert dup["duplicate"] and dup["result_id"]==first["result_id"]
        check(c.post("/detection-results",headers=service("DETECTION",1),json={**p,"anomaly_score":-0.06}),409,"conflicting duplicate")
        check(c.post("/detection-results",headers=service("DETECTION",2),json=result_payload(e2,"MEDIUM")),201,"ML only same window different tenant")
        critical=result_payload(e1,"CRITICAL","2026-12-24T00:00:10+00:00","2026-12-24T00:00:20+00:00")
        high2=check(c.post("/detection-results",headers=service("DETECTION",1),json=critical),201,"critical result")
        incident=high2["incident_id"]
        assert check(c.get(f"/incidents/{incident}",headers=a),200,"critical incident preserved")["severity"]=="CRITICAL"
        check(c.get(f"/incidents/{incident}",headers=b),404,"cross-company incident")
        check(c.get(f"/incidents/{incident}/detection-events",headers=b),404,"cross-company event")
        check(c.get(f"/devices/{i1}/observations",headers=b),404,"cross-company observation")
        assert len(check(c.get("/detection-results",headers=b),200,"B detection read"))==1
        check(c.post(f"/incidents/{incident}/quarantine",headers=b,json={"approved":True}),404,"cross-company quarantine")
        check(c.post(f"/incidents/{incident}/quarantine",headers=a,json={"approved":False}),403,"approval refused")
        act=check(c.post(f"/incidents/{incident}/quarantine",headers=a,json={"approved":True}),201,"critical approval stored")
        action_id=act["action_id"]
        check(c.post(f"/incidents/{incident}/quarantine",headers=a,json={"approved":True}),409,"pending duplicate denied")
        check(c.get(f"/response-actions/{action_id}/approval",headers=b),404,"cross-company approval")
        check(c.get(f"/response-actions/{action_id}/approval",headers=a),200,"own approval")
        res={"action_status":"Success","verification_status":"Verified"}
        check(c.post(f"/response-actions/{action_id}/quarantine-result",headers=a,json=res),401,"admin cannot fabricate result")
        check(c.post(f"/response-actions/{action_id}/quarantine-result",headers=service("CONTROLLER"),json=res),409,"controller result fail closed before signed issuance")
        check(c.get("/service/controller/actions",headers=service("CONTROLLER")),503,"controller pull pending batch")
        with Session(engine) as db:
            assert db.scalar(select(func.count()).select_from(DetectionResult))==3
            assert db.scalar(select(func.count()).select_from(TrafficObservation))==3
            assert db.scalar(select(func.count()).select_from(ActionApproval))==1
            db.add(TrafficObservation(company_id=2,device_id=i1,
                window_start=datetime(2026,12,24),window_end=datetime(2026,12,24,0,0,10),
                message_count=0,message_rate=0))
            try:
                db.commit()
            except IntegrityError:
                db.rollback(); print("PASS: database rejects cross-company foreign key")
            else:
                raise AssertionError("Cross-company FK accepted")
    print("ALL MT-1 BATCH 1 TESTS PASSED (mock/in-memory, no live controller or SMTP).")


if __name__=="__main__":
    try: main()
    finally: app.dependency_overrides.clear(); engine.dispose()
