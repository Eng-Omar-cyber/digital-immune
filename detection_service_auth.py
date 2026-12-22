import os
import secrets

from typing import Annotated

from fastapi import Depends, HTTPException

from fastapi.security import (
    HTTPBearer,
    HTTPAuthorizationCredentials,
)


detection_bearer = HTTPBearer(
    auto_error=False,
    scheme_name="DetectionServiceBearer",
)


def get_detection_service(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Depends(detection_bearer),
    ],
):
    expected_token = os.getenv(
        "DIGITAL_IMMUNE_DETECTION_TOKEN"
    )

    if not expected_token or len(expected_token) < 32:
        raise HTTPException(
            status_code=503,
            detail="Detection service configuration unavailable",
        )

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Detection service authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    is_valid = secrets.compare_digest(
        credentials.credentials.encode("utf-8"),
        expected_token.encode("utf-8"),
    )

    if not is_valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid detection service token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return {
        "service": "detection_engine",
        "scope": "detection:write",
    }