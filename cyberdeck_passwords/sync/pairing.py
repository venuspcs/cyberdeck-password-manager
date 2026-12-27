"""QR / short-PIN authenticated pairing."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urlparse

from cyberdeck_passwords.vault.crypto import hkdf_sha256
from cyberdeck_passwords.vault.memory import ct_equal, random_bytes


def new_pin() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


@dataclass
class PairingOffer:
    host: str
    port: int
    pin: str
    fingerprint: str
    device_name: str

    def to_uri(self) -> str:
        query = urlencode(
            {
                "host": self.host,
                "port": str(self.port),
                "pin": self.pin,
                "fp": self.fingerprint,
                "name": self.device_name,
            }
        )
        return f"cyberdeck-passwords://pair?{query}"

    def to_qr_text(self) -> str:
        return self.to_uri()


def parse_offer(text: str) -> PairingOffer:
    parsed = urlparse(text.strip())
    if parsed.scheme != "cyberdeck-passwords" or parsed.netloc != "pair":
        # Allow raw query strings from compact QR payloads.
        query = parse_qs(text)
    else:
        query = parse_qs(parsed.query)
    return PairingOffer(
        host=(query.get("host") or [""])[0],
        port=int((query.get("port") or ["0"])[0]),
        pin=(query.get("pin") or [""])[0],
        fingerprint=(query.get("fp") or [""])[0],
        device_name=(query.get("name") or ["peer"])[0],
    )


def pin_proof(pin: str, nonce: bytes, public_key: bytes) -> str:
    return hmac.new(pin.encode("utf-8"), nonce + public_key, hashlib.sha256).hexdigest()


def verify_pin_proof(pin: str, nonce: bytes, public_key: bytes, proof: str) -> bool:
    expected = pin_proof(pin, nonce, public_key)
    return ct_equal(expected.encode("ascii"), proof.encode("ascii"))


def session_key_from_pair(shared: bytes, pin: str, nonce: bytes) -> bytes:
    return hkdf_sha256(shared, salt=nonce, info=b"cyberdeck-passwords-sync|" + pin.encode("utf-8"))


def new_nonce() -> bytes:
    return random_bytes(16)


def offer_json(offer: PairingOffer) -> str:
    return json.dumps(offer.__dict__, separators=(",", ":"))
