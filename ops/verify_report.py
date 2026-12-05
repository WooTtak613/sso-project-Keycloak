import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from core import PRIVATE, unb64


def verify(path):
    doc = json.loads(Path(path).read_text())
    signed = unb64(doc["report"])
    key = Ed25519PublicKey.from_public_bytes(
        unb64((PRIVATE / "signing.public").read_text())
    )
    key.verify(unb64(doc["signature"]), signed)
    report = json.loads(signed)
    print("Signature verified", report["id"], report["label"])
