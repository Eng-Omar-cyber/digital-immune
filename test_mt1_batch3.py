"""Integration-style REST tests using synthetic SQLite, simulated Controller results."""
import os
import secrets
import json
import sqlite3
from contextlib import closing
from datetime import timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor

os.environ["DIGITAL_IMMUNE_DB_MODE"]="integration"
os.environ["DIGITAL_IMMUNE_JWT_SECRET"]=secrets.token_urlsafe(48)
for role, scope in (("DETECTION","1,2"),("PROVISIONING","1,2"),("CONTROLLER","1")):
    os.environ["DIGITAL_IMMUNE_"+role+"_TOKEN"]=secrets.token_urlsafe(48)
    os.environ["DIGITAL_IMMUNE_"+role+"_COMPANY_IDS"]=scope
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, func
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
import jwt
from database import Base, get_db
from main import app
from models import (Company, AdminUser, IoTDevice, SecurityIncident, ActionApproval, ResponseAction,
                    ControllerCommand, utcnow)
from security import hash_password
from generate_controller_keys import generate
from migrate_mt1_batch3 import migrate

PASSWORD="SyntheticTestPass!2026"
PENDING={"action_status":"Success","verification_status":"Pending","details":"Awaiting verification"}
OK={"action_status":"Success","verification_status":"Verified","details":"Verified by mock controller"}
FAIL={"action_status":"Failed","verification_status":"Pending","details":"Mock execution failed"}
VERIFYFAIL={"action_status":"Success","verification_status":"Failed","details":"Mock verification failed"}
FIELDS={"action_id","incident_id","company_id","device_id","action_type","risk_level","approved_by","approved_at"}


def check(res, status, label):
    assert res.status_code==status, f"{label}: {res.status_code} != {status}; {res.json().get('detail','') if isinstance(res.json(),dict) else ''}"
    print("PASS:",label)
    return res.json()


def main():
    with TemporaryDirectory() as temp:
        temp=Path(temp)
        path=temp/"fixture.db"
        engine=create_engine("sqlite:///"+path.as_posix(),poolclass=NullPool,
                             connect_args={"check_same_thread":False,"timeout":20})
        @event.listens_for(engine,"connect")
        def fk(conn,_):
            conn.execute("PRAGMA foreign_keys=ON")
        Base.metadata.create_all(engine,tables=[t for t in Base.metadata.sorted_tables if t.name!="Controller_Command"])
        with Session(engine) as db:
            pw=hash_password(PASSWORD)
            db.add_all([Company(company_id=i,company_code=f"company-{i}",company_name=f"Company {i}") for i in (1,2)])
            db.flush()
            db.add_all([AdminUser(admin_id=i,company_id=i,username=f"admin{i}",password_hash=pw) for i in (1,2)])
            db.add(AdminUser(admin_id=3,username="operator",role="platform_operator",password_hash=pw))
            for i in range(1,9):
                owner=2 if i==8 else 1
                db.add(IoTDevice(device_id=i,company_id=owner,external_device_id=f"fixture-{i}",
                                 device_type="camera",device_name=f"Device {i}",
                                 security_status="Alert",provisioning_status="Ready"))
                db.flush()
                db.add(SecurityIncident(incident_id=i,company_id=owner,device_id=i,
                                        severity="CRITICAL" if i==1 else "HIGH",
                                        incident_status="Open"))
            db.commit()
        backup=migrate(path,temp/"backups")
        assert backup.is_file()
        with closing(sqlite3.connect(backup)) as b:
            assert b.execute("SELECT count(*) FROM IoT_Device").fetchone()==(8,)
            assert b.execute("SELECT 1 FROM sqlite_schema WHERE name='Controller_Command'").fetchone() is None
        assert migrate(path,temp/"backups") is None
        print("PASS: additive migration, verified backup and repeat safety")
        private, public=generate(temp/"keys")
        os.environ["DIGITAL_IMMUNE_CONTROLLER_PRIVATE_KEY_FILE"]=str(private)
        os.environ["DIGITAL_IMMUNE_CONTROLLER_COMMAND_TTL_SECONDS"]="120"
        public_key=public.read_bytes()
        def override():
            with Session(engine) as db:
                yield db
        app.dependency_overrides[get_db]=override
        ctl={"Authorization":"Bearer "+os.environ["DIGITAL_IMMUNE_CONTROLLER_TOKEN"]}
        detect={"Authorization":"Bearer "+os.environ["DIGITAL_IMMUNE_DETECTION_TOKEN"]}
        try:
            with TestClient(app) as c:
                def login(name):
                    return {"Authorization":"Bearer "+check(c.post("/auth/login",data={"username":name,"password":PASSWORD}),200,"login "+name)["access_token"]}
                a,b,op=login("admin1"),login("admin2"),login("operator")
                pull="/service/controller/actions"
                def approve(i,kind="quarantine",headers=a):
                    return check(c.post(f"/incidents/{i}/{kind}",headers=headers,json={"approved":True}),201,f"approve {kind} incident {i}")["action_id"]
                def commands():
                    return check(c.get(pull,headers=ctl),200,"controller pulls scoped commands")
                def command(action):
                    return next(x for x in commands() if x["action_id"]==action)
                def auth(action):
                    return check(c.get(f"/response-actions/{action}/approval",headers=ctl),200,"controller verifies live approval")
                def result(action,body,kind="quarantine",headers=ctl,code=200,label="controller result"):
                    return check(c.post(f"/response-actions/{action}/{kind}-result",headers=headers,json=body),code,label)
                def state(i):
                    with Session(engine) as db:
                        return db.get(IoTDevice,i).security_status, db.get(SecurityIncident,i).incident_status
                assert commands()==[]
                check(c.get(pull,headers=a),401,"admin cannot pull controller commands")
                check(c.get(pull,headers=detect),403,"detector cannot pull controller commands")
                check(c.get(pull,headers=op),401,"operator cannot pull controller commands")
                check(c.post("/incidents/1/quarantine",headers=a,json={"approved":False}),403,"explicit approval required")
                check(c.post("/incidents/1/quarantine",headers=b,json={"approved":True}),404,"cross-company quarantine denied")
                q=approve(1)
                bq=approve(8,headers=b)
                result(q,OK,code=409,label="result before issuance denied")
                check(c.get(f"/response-actions/{q}/approval",headers=ctl),409,"no approval check before issuance")
                cmd=command(q)
                assert set(cmd)==FIELDS|{"command_token"} and cmd["risk_level"]=="CRITICAL"
                token=cmd["command_token"]
                claims=jwt.decode(token,public_key,algorithms=["RS256"],issuer="dis-backend",audience="dis-controller",
                    options={"require":["iss","aud","exp","jti","iat"]})
                assert all(claims[k]==cmd[k] for k in FIELDS)
                assert claims["exp"]-claims["iat"]==120
                print("PASS: real RS256 signature, exact claims, issuer audience expiry")
                try:
                    jwt.decode(token,public_key,algorithms=["HS256"],audience="dis-controller")
                except jwt.InvalidTokenError:
                    print("PASS: algorithm substitution rejected")
                else: raise AssertionError("Wrong algorithm accepted")
                tampered=token[:-4]+("aaaa" if token[-4:]!="aaaa" else "bbbb")
                try: jwt.decode(tampered,public_key,algorithms=["RS256"],audience="dis-controller")
                except jwt.InvalidTokenError: print("PASS: signature tampering rejected")
                else: raise AssertionError("Tamper accepted")
                assert command(q)==cmd
                assert all(x["action_id"]!=bq for x in commands())
                check(c.get(f"/response-actions/{bq}/approval",headers=ctl),403,"controller scope denies company B")
                result(bq,OK,code=403,label="controller cannot write company B result")
                check(c.get(f"/response-actions/{q}/approval",headers=b),404,"company B cannot read A approval")
                check(c.get(f"/response-actions/{q}/approval",headers=a),200,"owner reads approval history")
                result(q,OK,code=409,label="result without live approval check denied")
                approval=auth(q)
                assert set(approval)==FIELDS|{"approved"} and approval["approved"] and all(approval[k]==cmd[k] for k in FIELDS)
                result(q,OK,headers=a,code=401,label="admin cannot forge execution result")
                result(q,OK,kind="recovery",code=409,label="wrong response type refused")
                result(q,{**OK,"company_id":2},code=422,label="injected result company denied")
                result(q,{"action_status":"Failed","verification_status":"Verified"},code=422,label="invalid failure verification denied")
                assert state(1)==("Alert","Open")
                result(q,PENDING,label="interim execution success not verified")
                assert state(1)==("Alert","Open")
                assert all(x["action_id"]!=q for x in commands())
                result(q,PENDING,label="identical interim retry")
                result(q,{**PENDING,"details":"changed"},code=409,label="conflicting interim denied")
                result(q,OK,label="verified quarantine")
                assert state(1)==("Quarantined","Contained") and state(8)==("Alert","Open")
                result(q,OK,label="identical final result retry")
                result(q,FAIL,code=409,label="conflicting terminal result denied")
                result(q,PENDING,label="old identical interim replay does not regress")
                assert state(1)==("Quarantined","Contained")
                check(c.post("/incidents/1/recovery",headers=a,json={"approved":False}),403,"recovery requires separate approval")
                r=approve(1,"recovery")
                rc=command(r)
                assert rc["action_type"]=="Recovery"
                auth(r)
                result(r,OK,"recovery",label="verified recovery")
                assert state(1)==("Normal","Resolved")
                result(q,OK,label="old quarantine replay after recovery")
                assert state(1)==("Normal","Resolved")
                # Failure results remain visible, do not alter actual state.
                q2=approve(2); command(q2); auth(q2)
                result(q2,FAIL,label="execution failure")
                assert state(2)==("Alert","Open")
                q2b=approve(2); command(q2b); auth(q2b)
                result(q2b,VERIFYFAIL,label="verification failure")
                assert state(2)==("Alert","Open")
                check(c.post("/incidents/2/recovery",headers=a,json={"approved":True}),409,"unverified quarantine cannot recover")
                # Revoked/disabled account denied before execution.
                q3=approve(3); command(q3)
                with Session(engine) as db:
                    user=db.get(AdminUser,1); user.account_status="Disabled"; user.is_active=False; db.commit()
                check(c.get(f"/response-actions/{q3}/approval",headers=ctl),409,"disabled approver invalidates authority")
                assert all(x["action_id"]!=q3 for x in commands())
                with Session(engine) as db:
                    user=db.get(AdminUser,1); user.account_status="Active"; user.is_active=True; db.commit()
                # Expired unvalidated command can be replaced; authorized one cannot.
                q4=approve(4); old=command(q4)
                with Session(engine) as db:
                    row=db.get(ControllerCommand,q4)
                    row.issued_at=utcnow()-timedelta(seconds=240); row.expires_at=utcnow()-timedelta(seconds=120); db.commit()
                check(c.get(f"/response-actions/{q4}/approval",headers=ctl),409,"expired issuance rejected")
                new=command(q4); assert new["command_token"]!=old["command_token"]
                auth(q4)
                with Session(engine) as db:
                    row=db.get(ControllerCommand,q4)
                    row.issued_at=utcnow()-timedelta(seconds=240)
                    row.authorized_at=utcnow()-timedelta(seconds=180)
                    row.expires_at=utcnow()-timedelta(seconds=120); db.commit()
                assert all(x["action_id"]!=q4 for x in commands())
                result(q4,OK,label="late result accepted for previously authorized action")
                assert state(4)==("Quarantined","Contained")
                # New blocking incident between recovery approval and execution.
                r4=approve(4,"recovery"); command(r4)
                with Session(engine) as db:
                    db.add(SecurityIncident(company_id=1,device_id=4,severity="HIGH",incident_status="Open")); db.commit()
                check(c.get(f"/response-actions/{r4}/approval",headers=ctl),409,"new threat blocks recovery execution")
                result(r4,OK,"recovery",code=409,label="blocked recovery cannot submit unauthorized result")
                assert state(4)==("Quarantined","Contained")
                # If threat arrives after controller was authorized, record physical recovery
                # but never misreport the device as Normal.
                q5=approve(5); command(q5); auth(q5); result(q5,OK)
                r5=approve(5,"recovery"); command(r5); auth(r5)
                with Session(engine) as db:
                    db.add(SecurityIncident(company_id=1,device_id=5,severity="CRITICAL",incident_status="Open")); db.commit()
                result(r5,OK,"recovery",label="verified recovery with new threat")
                assert state(5)==("Alert","Resolved")
                # Durable history: new DB session reads exact original signature and both results.
                with Session(engine) as db:
                    row=db.get(ControllerCommand,q)
                    assert row.command_token==token and len(json.loads(row.result_history_json))==2
                    assert len(json.loads(db.get(ControllerCommand,q4).issuance_history_json))==2
                    assert db.connection().exec_driver_sql("PRAGMA foreign_key_check").fetchall()==[]
                print("PASS: durable issuance and result ledger; foreign keys intact")
                # Concurrency: exact result retries cannot create duplicate history.
                q6=approve(6); command(q6); auth(q6)
                def send_once():
                    with TestClient(app) as client:
                        return client.post(f"/response-actions/{q6}/quarantine-result",headers=ctl,json=OK).status_code
                with ThreadPoolExecutor(max_workers=2) as pool:
                    assert list(pool.map(lambda _:send_once(),range(2)))==[200,200]
                with Session(engine) as db:
                    assert len(json.loads(db.get(ControllerCommand,q6).result_history_json))==1
                print("PASS: concurrent result retry stored once")
                check(c.get("/devices",headers=op),403,"operator still cannot operate company devices")
        finally:
            app.dependency_overrides.clear()
            engine.dispose()
    print("ALL MT-1 BATCH 3 TESTS PASSED (synthetic DB, real JWS, mock controller, no MQTT).")

if __name__=="__main__":
    main()
