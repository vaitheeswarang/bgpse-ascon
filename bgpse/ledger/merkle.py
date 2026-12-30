"""Merkle tree over frame tags using Ascon-Hash256 (device and validators compute the same root)."""
from __future__ import annotations
from .. import native


def _h(b: bytes) -> bytes:
    return native.hash256(b)


def root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return _h(b"")
    level = [_h(b"\x00" + x) for x in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def proof(leaves: list[bytes], index: int) -> list[tuple[bytes, bool]]:
    level = [_h(b"\x00" + x) for x in leaves]; path = []; i = index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        path.append((level[sib], sib < i))
        level = [_h(b"\x01" + level[k] + level[k + 1]) for k in range(0, len(level), 2)]; i //= 2
    return path


def verify(leaf: bytes, path: list[tuple[bytes, bool]], expected_root: bytes) -> bool:
    cur = _h(b"\x00" + leaf)
    for sib, left in path:
        cur = _h(b"\x01" + sib + cur) if left else _h(b"\x01" + cur + sib)
    return cur == expected_root
