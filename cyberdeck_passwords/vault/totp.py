"""TOTP / HOTP helpers (RFC 6238 / RFC 4226)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse


def _normalize_secret(secret: str) -> bytes:
    text = secret.strip().replace(" ", "").upper()
    pad = "=" * ((8 - len(text) % 8) % 8)
    return base64.b32decode(text + pad, casefold=True)


def parse_otpauth(uri: str) -> dict[str, str | int]:
    parsed = urlparse(uri)
    if parsed.scheme != "otpauth":
        raise ValueError("Not an otpauth URI")
    query = parse_qs(parsed.query)
    label = unquote(parsed.path.lstrip("/"))
    return {
        "type": parsed.netloc or "totp",
        "label": label,
        "secret": (query.get("secret") or [""])[0],
        "issuer": (query.get("issuer") or [""])[0],
        "digits": int((query.get("digits") or ["6"])[0]),
        "period": int((query.get("period") or ["30"])[0]),
        "algorithm": (query.get("algorithm") or ["SHA1"])[0].upper(),
        "counter": int((query.get("counter") or ["0"])[0]),
    }


def hotp(secret: str, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    key = _normalize_secret(secret)
    digestmod = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}[algorithm]
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, digestmod).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp(
    secret: str,
    timestamp: int | None = None,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> str:
    now = int(time.time() if timestamp is None else timestamp)
    return hotp(secret, now // period, digits=digits, algorithm=algorithm)


def totp_from_entry_secret(secret: str, timestamp: int | None = None) -> tuple[str, int]:
    """Return (code, seconds_remaining). Accepts raw Base32 or otpauth URI."""
    digits, period, algorithm = 6, 30, "SHA1"
    value = secret.strip()
    if value.startswith("otpauth://"):
        parsed = parse_otpauth(value)
        value = str(parsed["secret"])
        digits = int(parsed["digits"])
        period = int(parsed["period"])
        algorithm = str(parsed["algorithm"])
    now = int(time.time() if timestamp is None else timestamp)
    code = totp(value, timestamp=now, digits=digits, period=period, algorithm=algorithm)
    remaining = period - (now % period)
    return code, remaining
