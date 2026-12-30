"""Header and wire formats.

hdr (32 bytes, constant for a stream; hashed into every tile's associated data):
  version u8 | profile u8 | channels u8 | reserved u8 | device u32 | session u64 | height u32 | width u32 | B u32 | rounds_b u8 | rounds_a u8 | pad u16
Frame packet (TCP/stream):   magic 'BG3F' | ctr u64 | sigma 16 | n_tiles u32 | ciphertext n bytes | tags 16*m
Tile datagram (UDP):         magic 'BG3T' | ctr u64 | t u32 | sigma 16 | tag 16 | ciphertext (<= B bytes)
"""
from __future__ import annotations
import struct

import numpy as np

HDR_FMT = "<BBBBIQIIIBBH"
HDR_LEN = struct.calcsize(HDR_FMT)
assert HDR_LEN == 32
TILE_HDR = struct.Struct("<4sQI16s16s")  # magic, ctr, t, sigma, tag
FRAME_HDR = struct.Struct("<4sQ16sI")
PROFILE_IDS = {"S": 0, "N": 1, "F": 2}


def pack_hdr(profile: str, channels: int, device: int, session: int, h: int, w: int, B: int, rb: int = 8, ra: int = 12) -> bytes:
    return struct.pack(HDR_FMT, 3, PROFILE_IDS[profile], channels, 0, device, session, h, w, B, rb, ra, 0)


def unpack_hdr(b: bytes):
    v, p, ch, _, dev, ses, h, w, B, rb, ra, _ = struct.unpack(HDR_FMT, b)
    return dict(version=v, profile=p, channels=ch, device=dev, session=ses, h=h, w=w, B=B, rb=rb, ra=ra)


def pack_frame(ctr: int, sigma: bytes, ct: np.ndarray, tags: np.ndarray) -> bytes:
    m = tags.size // 16
    return FRAME_HDR.pack(b"BG3F", ctr, sigma, m) + ct.tobytes() + tags.tobytes()


def unpack_frame(buf: bytes, n: int):
    magic, ctr, sigma, m = FRAME_HDR.unpack_from(buf, 0)
    if magic != b"BG3F":
        raise ValueError("bad frame magic")
    off = FRAME_HDR.size
    ct = np.frombuffer(buf, np.uint8, n, off).copy()
    tags = np.frombuffer(buf, np.uint8, 16 * m, off + n).copy()
    return ctr, sigma, ct, tags


def pack_tile(ctr: int, t: int, sigma: bytes, tag: bytes, ct: bytes) -> bytes:
    return TILE_HDR.pack(b"BG3T", ctr, t, sigma, tag) + ct


def unpack_tile(buf: bytes):
    magic, ctr, t, sigma, tag = TILE_HDR.unpack_from(buf, 0)
    if magic != b"BG3T":
        raise ValueError("bad tile magic")
    return ctr, t, sigma, tag, buf[TILE_HDR.size:]


def tile_overhead() -> int:
    return TILE_HDR.size


def overhead_table(n: int, B: int) -> dict:
    m = -(-n // B)
    return dict(header_bytes=HDR_LEN, frame_fixed=FRAME_HDR.size, tag_bytes=16 * m, tiles=m,
                frame_total_overhead=FRAME_HDR.size + 16 * m, relative=(FRAME_HDR.size + 16 * m) / n,
                datagram_overhead=TILE_HDR.size)
