"""Decrypt Firefox logins.json values with NSS and the profile key4.db."""

from __future__ import annotations

import base64
import ctypes
import shutil
import subprocess
from pathlib import Path


class NSSError(Exception):
    pass


class PrimaryPasswordRequired(NSSError):
    pass


class SECItem(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint),
        ("data", ctypes.POINTER(ctypes.c_ubyte)),
        ("len", ctypes.c_uint),
    ]


_nss = None
_active_profile: str | None = None


def _lib():
    global _nss
    if _nss is not None:
        return _nss
    last_error = None
    for name in ("libnss3.so", "libnss3.so.0"):
        try:
            _nss = ctypes.CDLL(name)
            break
        except OSError as exc:
            last_error = exc
    if _nss is None:
        raise NSSError(f"libnss3 is not available: {last_error}")
    _nss.NSS_Init.argtypes = [ctypes.c_char_p]
    _nss.NSS_Init.restype = ctypes.c_int
    if hasattr(_nss, "NSS_InitReadWrite"):
        _nss.NSS_InitReadWrite.argtypes = [ctypes.c_char_p]
        _nss.NSS_InitReadWrite.restype = ctypes.c_int
    _nss.NSS_Shutdown.restype = ctypes.c_int
    _nss.PK11SDR_Encrypt.argtypes = [
        ctypes.POINTER(SECItem),
        ctypes.POINTER(SECItem),
        ctypes.POINTER(SECItem),
        ctypes.c_void_p,
    ]
    _nss.PK11SDR_Encrypt.restype = ctypes.c_int
    _nss.PK11SDR_Decrypt.argtypes = [ctypes.POINTER(SECItem), ctypes.POINTER(SECItem), ctypes.c_void_p]
    _nss.PK11SDR_Decrypt.restype = ctypes.c_int
    _nss.SECITEM_FreeItem.argtypes = [ctypes.POINTER(SECItem), ctypes.c_int]
    _nss.PK11_GetInternalKeySlot.restype = ctypes.c_void_p
    _nss.PK11_NeedLogin.argtypes = [ctypes.c_void_p]
    _nss.PK11_NeedLogin.restype = ctypes.c_int
    _nss.PK11_CheckUserPassword.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    _nss.PK11_CheckUserPassword.restype = ctypes.c_int
    _nss.PK11_FreeSlot.argtypes = [ctypes.c_void_p]
    if hasattr(_nss, "NSS_NoDB_Init"):
        _nss.NSS_NoDB_Init.argtypes = [ctypes.c_char_p]
        _nss.NSS_NoDB_Init.restype = ctypes.c_int
    return _nss


def _item_from_bytes(data: bytes) -> tuple[SECItem, ctypes.Array]:
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    item = SECItem(0, ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)), len(data))
    return item, buf


def shutdown_nss() -> None:
    global _active_profile
    if _nss is None or _active_profile is None:
        return
    _nss.NSS_Shutdown()
    _active_profile = None


def init_nss_profile(profile: str | Path, password: str = "") -> None:
    path = Path(profile)
    path.mkdir(parents=True, exist_ok=True)
    certutil = shutil.which("certutil")
    if not certutil:
        raise NSSError("certutil is required to create an NSS profile")
    pwdfile = path / ".nss-password"
    pwdfile.write_text(password + "\n", encoding="utf-8")
    try:
        subprocess.run(
            [certutil, "-N", "-d", f"sql:{path}", "-f", str(pwdfile)],
            check=True,
            capture_output=True,
            text=True,
        )
    finally:
        if pwdfile.exists():
            pwdfile.unlink()


def open_nss_profile(
    profile: str | Path,
    primary_password: str | None = None,
    writable: bool = False,
) -> None:
    global _active_profile
    nss = _lib()
    path = str(Path(profile).resolve())
    if _active_profile and (_active_profile != path or writable):
        shutdown_nss()
    if _active_profile != path:
        rc = -1
        init_rw = getattr(nss, "NSS_InitReadWrite", None)
        for candidate in (f"sql:{path}", path):
            encoded = candidate.encode("utf-8")
            if writable and init_rw is not None:
                rc = init_rw(encoded)
            else:
                rc = nss.NSS_Init(encoded)
                if rc != 0 and init_rw is not None:
                    rc = init_rw(encoded)
            if rc == 0:
                break
        if rc != 0:
            raise NSSError(f"NSS could not open profile {path}")
        _active_profile = path
    slot = nss.PK11_GetInternalKeySlot()
    if not slot:
        raise NSSError("NSS internal key slot is unavailable")
    try:
        needs_login = bool(nss.PK11_NeedLogin(slot))
        if needs_login:
            if not primary_password:
                raise PrimaryPasswordRequired("Firefox Primary Password is required")
            if nss.PK11_CheckUserPassword(slot, primary_password.encode("utf-8")) != 0:
                raise PrimaryPasswordRequired("Firefox Primary Password is incorrect")
    finally:
        nss.PK11_FreeSlot(slot)


def encrypt_firefox_secret(profile: str | Path, plaintext: str, primary_password: str | None = None) -> str:
    open_nss_profile(profile, primary_password=primary_password or None, writable=True)
    nss = _lib()
    raw = plaintext.encode("utf-8")
    inp, _buf = _item_from_bytes(raw)
    keyid = SECItem(0, None, 0)
    out = SECItem()
    rc = nss.PK11SDR_Encrypt(ctypes.byref(keyid), ctypes.byref(inp), ctypes.byref(out), None)
    if rc != 0:
        raise NSSError("NSS could not encrypt the Firefox secret")
    try:
        blob = ctypes.string_at(out.data, out.len)
    finally:
        nss.SECITEM_FreeItem(ctypes.byref(out), 0)
    return base64.b64encode(blob).decode("ascii")


def decrypt_firefox_secret(
    profile: str | Path,
    encoded: str,
    primary_password: str | None = None,
) -> str:
    open_nss_profile(profile, primary_password=primary_password)
    nss = _lib()
    raw = base64.b64decode(encoded)
    inp, _buf = _item_from_bytes(raw)
    out = SECItem()
    rc = nss.PK11SDR_Decrypt(ctypes.byref(inp), ctypes.byref(out), None)
    if rc != 0:
        raise NSSError("NSS could not decrypt the Firefox secret")
    try:
        blob = ctypes.string_at(out.data, out.len)
    finally:
        nss.SECITEM_FreeItem(ctypes.byref(out), 0)
    return blob.decode("utf-8")
