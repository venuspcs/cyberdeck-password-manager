"""Discover local Chromium and Firefox profiles and import readable secrets."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from cyberdeck_passwords.vault.cards import entry_from_card
from cyberdeck_passwords.vault.importers import ImportResult, _entry


CSV_GUIDANCE = (
    "This profile stores encrypted secrets. Export a CSV from the browser, then use Browse… to choose that file."
)


@dataclass
class BrowserProfile:
    browser_id: str
    family: str
    name: str
    profile_path: str
    packaging: str = "native"


CHROMIUM_ROOTS = (
    ("chrome", "Google Chrome", Path(".config/google-chrome"), "native"),
    ("chromium", "Chromium", Path(".config/chromium"), "native"),
    ("brave", "Brave", Path(".config/BraveSoftware/Brave-Browser"), "native"),
    ("edge", "Microsoft Edge", Path(".config/microsoft-edge"), "native"),
    ("vivaldi", "Vivaldi", Path(".config/vivaldi"), "native"),
    ("opera", "Opera", Path(".config/opera"), "native"),
    ("ungoogled", "Ungoogled Chromium", Path(".config/ungoogled-chromium"), "native"),
    ("chrome", "Google Chrome", Path(".var/app/com.google.Chrome/config/google-chrome"), "flatpak"),
    ("chromium", "Chromium", Path(".var/app/org.chromium.Chromium/config/chromium"), "flatpak"),
    ("brave", "Brave", Path(".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"), "flatpak"),
    ("edge", "Microsoft Edge", Path(".var/app/com.microsoft.Edge/config/microsoft-edge"), "flatpak"),
)

FIREFOX_ROOTS = (
    ("firefox", "Firefox", Path(".mozilla/firefox"), "native"),
    ("librewolf", "LibreWolf", Path(".librewolf"), "native"),
    ("waterfox", "Waterfox", Path(".waterfox"), "native"),
    ("firefox", "Firefox", Path(".var/app/org.mozilla.firefox/.mozilla/firefox"), "flatpak"),
    ("librewolf", "LibreWolf", Path(".var/app/io.gitlab.librewolf-community/.librewolf"), "flatpak"),
)


def _looks_encrypted(blob: bytes | str | None) -> bool:
    if blob is None:
        return False
    raw = blob if isinstance(blob, bytes) else str(blob).encode("utf-8", errors="ignore")
    return raw.startswith(b"v10") or raw.startswith(b"v11") or raw.startswith(b"v20")


def _decode_secret(blob: bytes | str | None) -> str:
    if blob is None:
        return ""
    if isinstance(blob, str):
        return blob
    if _looks_encrypted(blob):
        return ""
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def discover_browser_profiles(home: Path | None = None) -> list[BrowserProfile]:
    root = Path(home) if home is not None else Path.home()
    found: list[BrowserProfile] = []
    for browser_id, name, rel, packaging in CHROMIUM_ROOTS:
        base = root / rel
        if not base.exists():
            continue
        for child in sorted(base.iterdir()):
            if child.is_dir() and ((child / "Login Data").exists() or (child / "Web Data").exists()):
                found.append(
                    BrowserProfile(browser_id, "chromium", name, str(child), packaging)
                )
    for browser_id, name, rel, packaging in FIREFOX_ROOTS:
        base = root / rel
        if not base.exists():
            continue
        for child in sorted(base.iterdir()):
            if child.is_dir() and ((child / "logins.json").exists() or (child / "key4.db").exists()):
                found.append(
                    BrowserProfile(browser_id, "firefox", name, str(child), packaging)
                )
    return found


def import_firefox_logins_json(text: str) -> ImportResult:
    payload = json.loads(text)
    result = ImportResult(source="firefox-logins")
    encrypted = False
    for item in payload.get("logins") or []:
        username = item.get("username") or ""
        password = item.get("password") or ""
        if not username and item.get("encryptedUsername"):
            encrypted = True
            continue
        if not password and item.get("encryptedPassword"):
            encrypted = True
            continue
        url = item.get("hostname") or item.get("formSubmitURL") or ""
        if not (url or username or password):
            continue
        result.logins.append(
            _entry(title=url or username, username=username, password=password, url=url, entry_type="login")
        )
    if encrypted and not result.logins:
        result.guidance = (
            "Firefox encrypted this profile with a Primary Password or NSS key. "
            "Export passwords to CSV in Firefox, then use Browse… to choose that file."
        )
    elif encrypted:
        result.guidance = "Some Firefox logins stayed encrypted. Export a CSV for the remaining entries."
    return result


def _import_chromium_profile(profile: BrowserProfile) -> ImportResult:
    path = Path(profile.profile_path)
    result = ImportResult(source=f"{profile.browser_id}-profile")
    encrypted = False
    login_db = path / "Login Data"
    if login_db.exists():
        conn = sqlite3.connect(f"file:{login_db}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT origin_url, username_value, password_value FROM logins"
            ).fetchall()
        except sqlite3.Error:
            rows = []
        conn.close()
        for url, username, password_blob in rows:
            if _looks_encrypted(password_blob):
                encrypted = True
                continue
            password = _decode_secret(password_blob)
            if not (url or username or password):
                continue
            result.logins.append(
                _entry(
                    title=url or username or profile.name,
                    username=username or "",
                    password=password,
                    url=url or "",
                    entry_type="login",
                )
            )
    web_db = path / "Web Data"
    if web_db.exists():
        conn = sqlite3.connect(f"file:{web_db}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted, nickname "
                "FROM credit_cards"
            ).fetchall()
        except sqlite3.Error:
            rows = []
        conn.close()
        for name, month, year, number_blob, nickname in rows:
            if _looks_encrypted(number_blob):
                encrypted = True
                continue
            number = _decode_secret(number_blob)
            if not (name or number or nickname):
                continue
            result.cards.append(
                entry_from_card(
                    nickname=nickname or name or "Payment card",
                    cardholder=name or "",
                    number=number,
                    exp_month=str(month or ""),
                    exp_year=str(year or ""),
                )
            )
    if encrypted and not result.entries:
        result.guidance = CSV_GUIDANCE
    elif encrypted:
        result.guidance = "Some Chromium secrets stayed encrypted. Export a CSV for the remaining entries."
    if profile.packaging == "flatpak" and not result.entries:
        result.guidance = (
            "This Flatpak browser profile is sandboxed. Export a CSV from the browser, then use Browse… to choose that file."
        )
    return result


def _import_firefox_profile(profile: BrowserProfile) -> ImportResult:
    path = Path(profile.profile_path)
    logins = path / "logins.json"
    if not logins.exists():
        return ImportResult(
            source=f"{profile.browser_id}-profile",
            guidance=(
                "Firefox stores logins in an encrypted profile. Export passwords to CSV, then use Browse… to choose that file."
            ),
        )
    result = import_firefox_logins_json(logins.read_text(encoding="utf-8"))
    result.source = f"{profile.browser_id}-profile"
    if profile.packaging == "flatpak" and not result.logins:
        result.guidance = (
            "This Flatpak Firefox profile is sandboxed or locked. Export a CSV from Firefox, then use Browse… to choose that file."
        )
    return result


def import_from_profile(profile: BrowserProfile) -> ImportResult:
    if profile.family == "firefox":
        return _import_firefox_profile(profile)
    return _import_chromium_profile(profile)
