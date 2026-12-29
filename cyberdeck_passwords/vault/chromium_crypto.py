"""Decrypt Chromium Login Data secrets with the Safe Storage key or peanuts."""

from __future__ import annotations

import threading

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT = b"saltysalt"
IV = b" " * 16
PEANUTS = b"peanuts"
_KEY_CACHE: dict[str, list[bytes]] = {}
_LOOKUP_TIMEOUT_SECONDS = 45.0

# Each browser looks up its own Secret Service application names. Chrome must
# never supply the key for Brave, Edge, or other forks. Edge and some Chromium
# rebuilds store the item as application=chromium.
SAFE_STORAGE_APPS = {
    "chrome": (("chrome",), ("Chrome Safe Storage",)),
    "chromium": (("chromium",), ("Chromium Safe Storage",)),
    "brave": (("brave",), ("Brave Safe Storage",)),
    "edge": (("microsoft-edge", "edge", "chromium"), ("Microsoft Edge Safe Storage", "Chromium Safe Storage")),
    "vivaldi": (("vivaldi", "chromium"), ("Vivaldi Safe Storage", "Chromium Safe Storage")),
    "opera": (("opera", "chromium"), ("Opera Safe Storage", "Chromium Safe Storage")),
    "ungoogled": (("chromium",), ("Chromium Safe Storage",)),
}


def derive_chromium_key(secret: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=SALT, iterations=1)
    return kdf.derive(secret)


def encrypt_chromium_secret(password: str, version: str = "v10", key: bytes | None = None) -> bytes:
    secret = key if key is not None else PEANUTS
    raw = password.encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    encryptor = Cipher(algorithms.AES(derive_chromium_key(secret)), modes.CBC(IV)).encryptor()
    return version.encode("ascii") + encryptor.update(padded) + encryptor.finalize()


def _decrypt_with_secret(payload: bytes, secret: bytes) -> str:
    decryptor = Cipher(algorithms.AES(derive_chromium_key(secret)), modes.CBC(IV)).decryptor()
    padded = decryptor.update(payload) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    return plain.decode("utf-8")


def _as_secret_bytes(value: str | bytes | None) -> bytes | None:
    if not value:
        return None
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


def _lookup_secret_service(browser_id: str) -> list[bytes]:
    applications, labels = SAFE_STORAGE_APPS.get(
        browser_id, ((browser_id,), (f"{browser_id} Safe Storage",))
    )
    try:
        import gi

        gi.require_version("Secret", "1")
        from gi.repository import Secret
    except Exception:
        return []
    schema = Secret.Schema.new(
        "chrome_libsecret_os_crypt_password_v2",
        Secret.SchemaFlags.DONT_MATCH_NAME,
        {"application": Secret.SchemaAttributeType.STRING},
    )
    found: list[bytes] = []
    seen: set[bytes] = set()
    for app in applications:
        try:
            value = _as_secret_bytes(Secret.password_lookup_sync(schema, {"application": app}, None))
        except Exception:
            value = None
        if value and value not in seen:
            seen.add(value)
            found.append(value)
    if browser_id in {"chrome", "chromium", "ungoogled"}:
        try:
            items = Secret.password_search_sync(
                None,
                {},
                Secret.SearchFlags.ALL | Secret.SearchFlags.UNLOCK | Secret.SearchFlags.LOAD_SECRETS,
                None,
            )
        except Exception:
            items = []
        for item in items or []:
            try:
                attrs = item.get_attributes() or {}
                schema_name = attrs.get("xdg:schema") or ""
                label = item.get_label() or ""
                if schema_name != "chrome_libsecret_os_crypt_password":
                    continue
                secret = item.get_secret()
                value = _as_secret_bytes(secret.get_text() if secret is not None else None)
            except Exception:
                value = None
            if value and value not in seen:
                seen.add(value)
                found.append(value)
    try:
        items = Secret.password_search_sync(
            None,
            {},
            Secret.SearchFlags.ALL | Secret.SearchFlags.UNLOCK | Secret.SearchFlags.LOAD_SECRETS,
            None,
        )
    except Exception:
        items = []
    for item in items or []:
        try:
            label = item.get_label() or ""
            if label not in labels:
                continue
            secret = item.get_secret()
            value = _as_secret_bytes(secret.get_text() if secret is not None else None)
        except Exception:
            value = None
        if value and value not in seen:
            seen.add(value)
            found.append(value)
    return found


def lookup_safe_storage_keys(browser_id: str) -> list[bytes]:
    cached = _KEY_CACHE.get(browser_id)
    if cached is not None:
        return list(cached)
    result: dict[str, list[bytes]] = {}

    def worker() -> None:
        try:
            result["value"] = _lookup_secret_service(browser_id)
        except Exception:
            result["value"] = []

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(_LOOKUP_TIMEOUT_SECONDS)
    if thread.is_alive():
        return []
    value = result.get("value") or []
    _KEY_CACHE[browser_id] = list(value)
    return list(value)


def lookup_safe_storage_key(browser_id: str) -> bytes | None:
    keys = lookup_safe_storage_keys(browser_id)
    return keys[0] if keys else None


def decrypt_chromium_secret(
    blob: bytes | str | None,
    browser_id: str = "chrome",
    safe_storage_key: bytes | None = None,
) -> str:
    if blob is None:
        return ""
    raw = blob if isinstance(blob, bytes) else str(blob).encode("utf-8", errors="ignore")
    if not raw:
        return ""
    if not (raw.startswith(b"v10") or raw.startswith(b"v11") or raw.startswith(b"v20")):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return ""
    payload = raw[3:]
    secrets: list[bytes] = []
    if safe_storage_key:
        secrets.append(safe_storage_key)
    secrets.extend(lookup_safe_storage_keys(browser_id))
    secrets.append(PEANUTS)
    last_error: Exception | None = None
    seen: set[bytes] = set()
    for secret in secrets:
        if secret in seen:
            continue
        seen.add(secret)
        try:
            return _decrypt_with_secret(payload, secret)
        except Exception as exc:
            last_error = exc
            continue
    if last_error:
        raise ValueError("Could not decrypt Chromium secret") from last_error
    raise ValueError("Could not decrypt Chromium secret")
