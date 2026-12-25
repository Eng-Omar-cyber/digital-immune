"""RS256 command signature. The service bearer and user JWT are separate credentials."""
import os
from pathlib import Path
from datetime import datetime, timezone
import jwt
from fastapi import HTTPException
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def signing_settings():
    try:
        path = Path(os.environ["DIGITAL_IMMUNE_CONTROLLER_PRIVATE_KEY_FILE"]).expanduser()
        with path.open("rb") as f:
            data = f.read(32769)
        if len(data) > 32768:
            raise ValueError("Invalid key file size")
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("Invalid RSA key")
        ttl = int(os.getenv("DIGITAL_IMMUNE_CONTROLLER_COMMAND_TTL_SECONDS", "120"))
        if not 30 <= ttl <= 600:
            raise ValueError("Invalid TTL")
        return key, ttl
    except (KeyError, OSError, ValueError, TypeError):
        raise HTTPException(503, "Controller signing configuration unavailable") from None


def epoch(value):
    return int(value.replace(tzinfo=timezone.utc).timestamp())


def sign(fields, key, jti, issued_at, expires_at):
    claims = {**fields, "iss":"dis-backend", "aud":"dis-controller",
              "iat":epoch(issued_at), "exp":epoch(expires_at), "jti":jti}
    return jwt.encode(claims, key, algorithm="RS256")
