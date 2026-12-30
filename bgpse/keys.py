"""Session establishment and per-frame key derivation.

Session: one ephemeral-static P-256 ECDH per session, HKDF-SHA-256 -> K_s (optionally mixed with an ML-KEM-768
shared secret if the `oqs` package is installed; otherwise the hybrid arm of the ablation is skipped).
Frame: (K_f, K_m) = HKDF-Expand(K_s, "frame" || ctr, 32).  No plaintext ever enters the key schedule."""
from __future__ import annotations
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand


def _pub_bytes(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


@dataclass
class SessionKeys:
    k_s: bytes
    session_id: int
    device_id: int
    eph_pub: bytes
    static_pub: bytes
    hybrid: bool = False


def new_static_key():
    return ec.generate_private_key(ec.SECP256R1())


def have_mlkem() -> bool:
    try:
        import oqs  # type: ignore
        return "ML-KEM-768" in oqs.get_enabled_kem_mechanisms()
    except Exception:
        return False


def derive_ks(shared: bytes, session_id: int, device_id: int, eph_pub: bytes, static_pub: bytes, pq_secret: bytes = b"") -> bytes:
    info = b"BGPSE-v3 session" + struct.pack("<IQ", device_id, session_id) + eph_pub + static_pub
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared + pq_secret)


def open_session_sender(receiver_static_pub, device_id: int, session_id: int, use_mlkem: bool = False):
    """Device side. Returns (SessionKeys, message_to_receiver)."""
    eph = ec.generate_private_key(ec.SECP256R1())
    shared = eph.exchange(ec.ECDH(), receiver_static_pub)
    e, s = _pub_bytes(eph.public_key()), _pub_bytes(receiver_static_pub)
    pq, ct = b"", b""
    if use_mlkem:
        import oqs  # type: ignore
        raise NotImplementedError("ML-KEM hybrid needs the receiver's KEM public key; see docs/ABLATIONS.md")
    k_s = derive_ks(shared, session_id, device_id, e, s, pq)
    return SessionKeys(k_s, session_id, device_id, e, s, bool(pq)), e + ct


def open_session_receiver(static_priv, eph_pub_bytes: bytes, device_id: int, session_id: int) -> SessionKeys:
    eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), eph_pub_bytes)
    shared = static_priv.exchange(ec.ECDH(), eph_pub)
    s = _pub_bytes(static_priv.public_key())
    return SessionKeys(derive_ks(shared, session_id, device_id, eph_pub_bytes, s), session_id, device_id, eph_pub_bytes, s)


def frame_keys(k_s: bytes, ctr: int) -> tuple[bytes, bytes]:
    okm = HKDFExpand(algorithm=hashes.SHA256(), length=32, info=b"frame" + struct.pack("<Q", ctr)).derive(k_s)
    return okm[:16], okm[16:]
