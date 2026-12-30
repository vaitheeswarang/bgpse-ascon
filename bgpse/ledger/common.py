from __future__ import annotations
import hashlib
import json
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Signer:
    """alg: 'ecdsa' (P-256, SHA-256) or 'ed25519'."""

    def __init__(self, alg: str, priv=None):
        self.alg = alg
        self.priv = priv or (ec.generate_private_key(ec.SECP256R1()) if alg == "ecdsa" else ed25519.Ed25519PrivateKey.generate())

    def sign(self, data: bytes) -> str:
        return (self.priv.sign(data, ec.ECDSA(hashes.SHA256())) if self.alg == "ecdsa" else self.priv.sign(data)).hex()

    def pub_hex(self) -> str:
        return self.priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo).hex()

    def priv_hex(self) -> str:
        return self.priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).hex()

    @staticmethod
    def from_priv_hex(alg: str, h: str) -> "Signer":
        return Signer(alg, serialization.load_der_private_key(bytes.fromhex(h), None))


class Verifier:
    def __init__(self, alg: str, pub_hex: str):
        self.alg = alg
        self.pub = serialization.load_der_public_key(bytes.fromhex(pub_hex))

    def verify(self, data: bytes, sig_hex: str) -> bool:
        try:
            s = bytes.fromhex(sig_hex)
            if self.alg == "ecdsa":
                self.pub.verify(s, data, ec.ECDSA(hashes.SHA256()))
            else:
                self.pub.verify(s, data)
            return True
        except (InvalidSignature, ValueError):
            return False


def frame(msg: dict) -> bytes:
    b = canon(msg)
    return struct.pack("<I", len(b)) + b


async def read_msg(reader) -> dict:
    hdr = await reader.readexactly(4)
    (n,) = struct.unpack("<I", hdr)
    return json.loads(await reader.readexactly(n))


def tx_body(tx: dict) -> bytes:
    return canon({k: v for k, v in tx.items() if k not in ("sig", "id")})


def make_tx(signer: Signer, device: int, ctr: int, kind: str, payload: dict) -> dict:
    tx = {"dev": device, "ctr": ctr, "kind": kind, "payload": payload}
    tx["sig"] = signer.sign(tx_body(tx))
    tx["id"] = sha(tx_body(tx) + bytes.fromhex(tx["sig"]))[:24]
    return tx
