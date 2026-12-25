"""Synthetic, isolated SQLite and mocked SMTP tests. No actual email or integration DB writes."""
import os
import re
import secrets
import smtplib
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.environ["DIGITAL_IMMUNE_DB_MODE"] = "integration"
os.environ["DIGITAL_IMMUNE_JWT_SECRET"] = secrets.token_urlsafe(48)
os.environ.update({
    "DIGITAL_IMMUNE_PUBLIC_ORIGIN": "http://127.0.0.1:8000",
    "DIGITAL_IMMUNE_INVITATION_TTL_HOURS": "24",
    "DIGITAL_IMMUNE_SMTP_HOST": "smtp.example.test",
    "DIGITAL_IMMUNE_SMTP_PORT": "587",
    "DIGITAL_IMMUNE_SMTP_SECURITY": "starttls",
    "DIGITAL_IMMUNE_SMTP_FROM": "invitations@example.test",
    "DIGITAL_IMMUNE_SMTP_USERNAME": "synthetic-smtp-user",
    "DIGITAL_IMMUNE_SMTP_PASSWORD": "synthetic-smtp-password",
})

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, func
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
from database import Base, get_db
from main import app
from models import Company, AdminUser, CompanyInvitation, IoTDevice, utcnow
from security import hash_password, verify_password
from invitations_api import token_digest
import invitation_mail


PASSWORD = "SyntheticTestPass!2026"
INBOX = []
SMTP_FAIL = False
EXPECTED_FIELDS = {"invitation_id", "company_id", "company_name", "admin_email", "status", "delivery_status"}


class FakeSMTP:
    def __init__(self, host, port, timeout, context=None):
        assert host == "smtp.example.test"
        assert timeout == 10
        self.secure = context is not None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def ehlo(self):
        pass

    def starttls(self, context):
        assert context.check_hostname
        self.secure = True

    def login(self, username, password):
        assert self.secure
        assert username == "synthetic-smtp-user"
        assert password == "synthetic-smtp-password"

    def send_message(self, msg, from_addr, to_addrs):
        assert self.secure
        assert from_addr == "invitations@example.test"
        assert to_addrs == [str(msg["To"])]
        if SMTP_FAIL:
            raise smtplib.SMTPDataError(550, b"synthetic refusal")
        content = msg.get_content()
        assert "http://127.0.0.1:8000/dashboard/activate.html#token=" in content
        assert PASSWORD not in content
        token = re.search(r"#token=([A-Za-z0-9_-]{43})", content).group(1)
        INBOX.append((to_addrs[0], token))
        return {}


def check(resp, expected, label):
    assert resp.status_code == expected, f"{label}: {resp.status_code} != {expected}"
    print("PASS:", label)
    return resp.json()


def invitation(resp, code, label):
    body = check(resp, code, label)
    assert set(body) == EXPECTED_FIELDS
    return body


def main():
    global SMTP_FAIL
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "synthetic.db"
        engine = create_engine("sqlite:///" + path.as_posix(), poolclass=NullPool,
                               connect_args={"check_same_thread": False, "timeout": 20})
        @event.listens_for(engine, "connect")
        def fk(conn, _):
            conn.execute("PRAGMA foreign_keys=ON")
        Base.metadata.create_all(engine)
        with Session(engine) as db:
            company = Company(company_name="Existing company", company_code="existing")
            db.add(company)
            db.flush()
            db.add(AdminUser(username="existing@example.test", company_id=company.company_id,
                             password_hash=hash_password(PASSWORD)))
            db.add(AdminUser(username="operator@example.test", role="platform_operator",
                             password_hash=hash_password(PASSWORD)))
            db.commit()

        def override():
            with Session(engine) as db:
                yield db

        app.dependency_overrides[get_db] = override
        try:
            with patch.object(smtplib, "SMTP", FakeSMTP), patch.object(smtplib, "SMTP_SSL", FakeSMTP), TestClient(app) as c:
                def login(email):
                    token = check(c.post("/auth/login", data={"username":email, "password":PASSWORD}),
                                  200, "login " + email)["access_token"]
                    return {"Authorization": "Bearer " + token}

                def count_tables():
                    with Session(engine) as db:
                        return tuple(db.scalar(select(func.count()).select_from(t))
                                     for t in (Company, AdminUser, CompanyInvitation))
                def body(name="Company D", email="it-d@example.test"):
                    return {"company_name":name, "admin_email":email}

                op = login("operator@example.test")
                admin = login("existing@example.test")
                endpoint = "/companies/invitations"
                check(c.post(endpoint, json=body()), 401, "anonymous invitation denied")
                check(c.post(endpoint, headers=admin, json=body()), 403, "company admin cannot invite")
                check(c.get(endpoint, headers=admin), 403, "company admin cannot list invitations")
                check(c.post(endpoint, headers=op, json={**body(), "role":"platform_operator"}), 422, "role injection denied")
                check(c.post(endpoint, headers=op, json=body(email="bad\n@example.test")), 422, "invalid email denied")
                assert count_tables() == (1, 2, 0)
                first = invitation(c.post(endpoint, headers=op, json=body()), 201, "create company and send mock invitation")
                assert first["status"] == "Pending" and first["delivery_status"] == "Sent"
                assert count_tables() == (2, 3, 1)
                ident = first["invitation_id"]
                token1 = INBOX[-1][1]
                with Session(engine) as db:
                    row = db.get(CompanyInvitation, ident)
                    user = db.get(AdminUser, row.admin_id)
                    assert row.token_hash == token_digest(token1) and row.token_hash != token1
                    assert row.expires_at > utcnow() and user.account_status == "Pending"
                    assert user.password_hash is None and not user.is_active
                print("PASS: hashed token only, pending account, expiry stored")
                check(c.post("/auth/login", data={"username":"it-d@example.test","password":PASSWORD}), 401, "pending login blocked")
                check(c.post(endpoint + f"/{ident}/resend", headers=admin), 403, "company admin cannot resend")
                before = len(INBOX)
                duplicate = invitation(c.post(endpoint, headers=op, json=body()), 200, "idempotent create retry")
                assert duplicate == first and len(INBOX) == before and count_tables() == (2,3,1)
                check(c.post(endpoint, headers=op, json=body("Other company")), 409, "email conflict cannot create second company")
                # GET is not the activation operation. The actual page is owned by S4.
                check(c.get("/auth/activate"), 405, "GET does not consume activation")
                resend = invitation(c.post(endpoint + f"/{ident}/resend", headers=op), 200, "resend rotates token")
                assert resend["status"] == "Pending" and resend["delivery_status"] == "Sent"
                token2 = INBOX[-1][1]
                assert token1 != token2
                check(c.post("/auth/activate", json={"token":token1,"password":PASSWORD}), 400, "old link revoked")
                invalid = c.post("/auth/activate", json={"token":token2,"password":"short"})
                check(invalid, 422, "weak password rejected")
                assert token2 not in invalid.text and "short" not in invalid.text
                assert invalid.headers.get("cache-control") == "no-store"
                injected = c.post("/auth/activate", json={"token":token2,"password":PASSWORD,"role":"platform_operator"})
                check(injected, 422, "activation role injection and secret redaction")
                assert token2 not in injected.text and PASSWORD not in injected.text
                check(c.post("/auth/activate", json={"token":token2,"password":PASSWORD}), 200, "activation succeeds")
                with Session(engine) as db:
                    row = db.get(CompanyInvitation, ident)
                    user = db.get(AdminUser, row.admin_id)
                    assert row.used_at and row.status == "Active" and user.is_active
                    assert user.role == "company_admin" and user.company_id == first["company_id"]
                    assert user.password_hash != PASSWORD and verify_password(PASSWORD,user.password_hash)
                print("PASS: password hashed, role fixed and activation atomic")
                check(c.post("/auth/activate", json={"token":token2,"password":PASSWORD}), 400, "used token cannot be replayed")
                check(c.post(endpoint + f"/{ident}/resend", headers=op), 409, "active invitation cannot be resent")
                new_admin = login("it-d@example.test")
                profile = check(c.get("/auth/me",headers=new_admin), 200, "activated user's company")
                assert profile["company_id"] == first["company_id"] and profile["role"] == "company_admin"
                device = check(c.post("/devices",headers=new_admin,json={"device_name":"Demo camera","device_type":"camera"}),201,"new company registers own device")
                check(c.get(f"/devices/{device['device_id']}", headers=admin),404,"existing company cannot read invited company device")
                check(c.get("/devices",headers=op),403,"operator cannot read invited company devices")
                check(c.post(endpoint,headers=new_admin,json=body("Forbidden","never@example.test")),403,"activated admin cannot invite")
                # Failed delivery keeps one pending account; retry has no duplicate.
                SMTP_FAIL = True
                failed = invitation(c.post(endpoint,headers=op,json=body("Company E","it-e@example.test")),201,"SMTP failure explicitly marked")
                assert failed["delivery_status"] == "Failed" and failed["status"] == "Pending"
                fail_id = failed["invitation_id"]
                assert count_tables() == (3,4,2)
                SMTP_FAIL = False
                retry = invitation(c.post(endpoint+f"/{fail_id}/resend",headers=op),200,"failed delivery retry")
                assert retry["delivery_status"]=="Sent" and count_tables()==(3,4,2)
                expire_token = INBOX[-1][1]
                with Session(engine) as db:
                    row=db.get(CompanyInvitation,fail_id)
                    row.expires_at=utcnow()-timedelta(seconds=1)
                    db.commit()
                rows=check(c.get(endpoint,headers=op),200,"operator lists safe invitation statuses")
                assert all(set(x)==EXPECTED_FIELDS for x in rows)
                assert next(x for x in rows if x["invitation_id"]==fail_id)["status"]=="Expired"
                check(c.post("/auth/activate",json={"token":expire_token,"password":PASSWORD}),400,"expired link denied")
                invitation(c.post(endpoint+f"/{fail_id}/resend",headers=op),200,"expired invitation resend")
                active_token=INBOX[-1][1]
                # Two independent DB sessions cannot consume one token twice.
                def activate_once():
                    with TestClient(app) as client:
                        return client.post("/auth/activate",json={"token":active_token,"password":PASSWORD}).status_code
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(lambda _:activate_once(),range(2)))
                assert sorted(results)==[200,400], results
                print("PASS: concurrent activation only one succeeds")
                # Concurrent identical creates are idempotent.
                def invite_once():
                    with TestClient(app) as client:
                        return client.post(endpoint,headers=op,json=body("Company F","it-f@example.test")).status_code
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(lambda _:invite_once(),range(2)))
                assert sorted(results)==[200,201], results
                assert count_tables()==(4,5,3)
                print("PASS: concurrent create only one company")
                # Origin is configured, not accepted from Host/request body.
                with patch.dict(os.environ, {"DIGITAL_IMMUNE_PUBLIC_ORIGIN":"http://public.example.test"}):
                    bad=invitation(c.post(endpoint,headers=op,json=body("Company G","it-g@example.test")),201,"unsafe origin causes delivery failure")
                    assert bad["delivery_status"]=="Failed"
                with patch.dict(os.environ, {"DIGITAL_IMMUNE_SMTP_SECURITY":"ssl"}):
                    ssl_inv=invitation(c.post(endpoint,headers=op,json=body("Company H","it-h@example.test")),201,"mock SMTP implicit TLS")
                    assert ssl_inv["delivery_status"]=="Sent"

                with Session(engine) as db:
                    assert db.connection().exec_driver_sql("PRAGMA foreign_key_check").fetchall()==[]
                    assert db.connection().exec_driver_sql("PRAGMA integrity_check").scalar()=="ok"
                print("PASS: SQLite integrity and foreign keys")
        finally:
            app.dependency_overrides.clear()
            engine.dispose()
    print("ALL MT-1 BATCH 2 TESTS PASSED (isolated SQLite and mock SMTP; no live email).")


if __name__ == "__main__":
    main()
