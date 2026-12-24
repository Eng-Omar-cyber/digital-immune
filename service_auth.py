import os
import secrets
from typing import Annotated

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

bearer = HTTPBearer(auto_error=False, scheme_name="ServiceBearer")
PREFIX = {
    "detection": "DIGITAL_IMMUNE_DETECTION",
    "provisioning": "DIGITAL_IMMUNE_PROVISIONING",
    "controller": "DIGITAL_IMMUNE_CONTROLLER",
}


def identify_service(credentials, allowed):
    if credentials is None:
        raise HTTPException(401, "Service authentication required",
                            headers={"WWW-Authenticate": "Bearer"})
    configured = {
        k: os.getenv(v + "_TOKEN", "") for k, v in PREFIX.items()
    }
    for role in allowed:
        expected = configured[role]
        if len(expected) < 32:
            continue
        if not secrets.compare_digest(credentials.credentials.encode(), expected.encode()):
            continue
        if any(expected == v for k, v in configured.items() if k != role):
            raise HTTPException(503, "Service identities are not separated")
        raw = os.getenv(PREFIX[role] + "_COMPANY_IDS", "")
        if raw.strip() == "*":
            return role, None
        try:
            ids = {int(x.strip()) for x in raw.split(",") if x.strip()}
            if not ids or min(ids) <= 0:
                raise ValueError()
        except ValueError:
            raise HTTPException(503, "Service scope not configured")
        return role, ids
    if not any(len(configured[k]) >= 32 for k in allowed):
        raise HTTPException(503, "Service configuration unavailable")
    # A recognized token for another service is authenticated but unauthorized.
    for role, token in configured.items():
        if role not in allowed and len(token) >= 32 and secrets.compare_digest(
            token.encode(), credentials.credentials.encode()
        ):
            raise HTTPException(403, "Service scope denied")
    raise HTTPException(401, "Invalid service token",
                        headers={"WWW-Authenticate": "Bearer"})


def require_company(service, company_id):
    if type(company_id) is not int or company_id <= 0:
        raise HTTPException(403, "Service scope denied")
    _, ids = service
    if ids is not None and company_id not in ids:
        raise HTTPException(403, "Service scope denied")


Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]


def get_detection_service(credentials: Credentials):
    return identify_service(credentials, ("detection",))


def get_provisioning_service(credentials: Credentials):
    return identify_service(credentials, ("provisioning",))


def get_controller_service(credentials: Credentials):
    return identify_service(credentials, ("controller",))


def get_profile_service(credentials: Credentials):
    return identify_service(credentials, ("detection", "provisioning"))
