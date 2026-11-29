
import base64
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization


PROJECT = Path(__file__).resolve().parents[1]
PUSH_DIR = PROJECT / "test_files" / "push"

PUSH_DIR.mkdir(parents=True, exist_ok=True)

private_key = ec.generate_private_key(ec.SECP256R1())

private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

public_bytes = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.X962,
    format=serialization.PublicFormat.UncompressedPoint
)

public_b64 = base64.urlsafe_b64encode(
    public_bytes
).decode("ascii").rstrip("=")

private_path = PUSH_DIR / "vapid_private.pem"
public_path = PUSH_DIR / "vapid_public.txt"

private_path.write_bytes(private_pem)
public_path.write_text(public_b64, encoding="utf-8")

private_path.chmod(0o600)

print("VAPID keys generated successfully.")
print("Private key:", private_path)
print("Public key:", public_path)
print("Public key:", public_b64)
print("Keep the private key secret.")

