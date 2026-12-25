"""Generate a separate RS256 key pair outside Git. Never overwrite existing keys."""
import os
from pathlib import Path
from datetime import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate(directory):
    directory=Path(directory)
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    private=directory/"controller_private.pem"
    public=directory/"controller_public.pem"
    with os.fdopen(os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()))
    with os.fdopen(os.open(public,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644),"wb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))
    return private, public


if __name__=="__main__":
    folder=Path.home()/"DigitalImmune-keys"/datetime.now().strftime("controller_%Y%m%d_%H%M%S_%f")
    private,public=generate(folder)
    print("Private key path (keep on Backend only):",private)
    print("Public key path (share with Awn only):",public)
