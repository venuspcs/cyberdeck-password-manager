"""Secret memory helpers: mlock, zeroize, constant-time compare."""

from __future__ import annotations

import ctypes
import hmac
import os
from typing import Optional

_libc: Optional[ctypes.CDLL] = None


def _get_libc() -> Optional[ctypes.CDLL]:
    global _libc
    if _libc is not None:
        return _libc
    try:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    except OSError:
        _libc = None
    return _libc


def mlock(buf: bytearray) -> bool:
    """Lock a buffer into RAM so the kernel avoids swapping it."""
    libc = _get_libc()
    if libc is None or not buf:
        return False
    addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    result = libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf)))
    return result == 0


def munlock(buf: bytearray) -> None:
    libc = _get_libc()
    if libc is None or not buf:
        return
    addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    libc.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf)))


def zeroize(buf: bytearray | memoryview | None) -> None:
    """Overwrite secret bytes. Best-effort on CPython."""
    if buf is None:
        return
    if isinstance(buf, memoryview):
        buf = buf.obj  # type: ignore[assignment]
        if not isinstance(buf, bytearray):
            return
    for i in range(len(buf)):
        buf[i] = 0


def secure_bytes(data: bytes | str) -> bytearray:
    if isinstance(data, str):
        raw = bytearray(data.encode("utf-8"))
    else:
        raw = bytearray(data)
    mlock(raw)
    return raw


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)
