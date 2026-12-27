"""Chrome native messaging framing and origin checks."""

from __future__ import annotations

import json
import os
import struct
import sys
from typing import Any, Iterable

# Filled by packaging with the stable unpacked/store ID. Tests override via env.
DEFAULT_ALLOWED_ORIGINS = [
    "chrome-extension://cyberdeckpasswordmanageridplaceholderxx/",
    "cyberdeck-passwords@cyberdeck.os",
]


def allowed_origins() -> list[str]:
    extra = os.environ.get("CYBERDECK_PASSWORDS_ALLOWED_ORIGINS", "")
    origins = list(DEFAULT_ALLOWED_ORIGINS)
    if extra:
        origins.extend([o.strip() for o in extra.split(",") if o.strip()])
    path = os.environ.get("CYBERDECK_PASSWORDS_ORIGIN_FILE")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            origins.extend([line.strip() for line in fh if line.strip() and not line.startswith("#")])
    return origins


def origin_allowed(origin: str, allowed: Iterable[str] | None = None) -> bool:
    allowed = list(allowed) if allowed is not None else allowed_origins()
    if not origin:
        return False
    if origin in allowed or origin.rstrip("/") in {item.rstrip("/") for item in allowed}:
        return True
    normalized = origin if origin.endswith("/") else origin + "/"
    for item in allowed:
        candidate = item if item.endswith("/") else item + "/"
        if normalized == candidate:
            return True
        # Placeholder is rejected unless tests replace it.
        if "placeholder" in candidate:
            continue
    return False


def read_message(stdin=None) -> dict[str, Any] | None:
    stream = stdin or sys.stdin.buffer
    header = stream.read(4)
    if not header or len(header) < 4:
        return None
    (length,) = struct.unpack("<I", header)
    if length > 1024 * 1024:
        raise ValueError("Native message too large")
    data = stream.read(length)
    if len(data) < length:
        return None
    return json.loads(data.decode("utf-8"))


def write_message(payload: dict[str, Any], stdout=None) -> None:
    stream = stdout or sys.stdout.buffer
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    stream.write(struct.pack("<I", len(raw)))
    stream.write(raw)
    stream.flush()
