"""Discover local Chromium and Firefox profiles and import decrypted secrets."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cyberdeck_passwords.vault.cards import entry_from_card
from cyberdeck_passwords.vault.chromium_crypto import decrypt_chromium_secret
from cyberdeck_passwords.vault.firefox_nss import (
    PrimaryPasswordRequired,
    decrypt_firefox_secret,
    shutdown_nss,
)
from cyberdeck_passwords.vault.importers import ImportResult, _entry


CSV_GUIDANCE = (
    "Direct import could not read every secret. CSV export remains available as a fallback. "
    "Use Browse to choose a CSV file."
)


@dataclass
class BrowserProfile:
    browser_id: str
    family: str
    name: str
    profile_path: str
    packaging: str = "native"
    profile_name: str = ""
    entry_count: int = 0


@dataclass
class DirectImportSummary:
    imported: int = 0
    skipped: int = 0
    failed: int = 0
    needs_primary_password: bool = False
    message: str = ""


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
    ("vivaldi", "Vivaldi", Path(".var/app/com.vivaldi.Vivaldi/config/vivaldi"), "flatpak"),
    ("opera", "Opera", Path(".var/app/com.opera.Opera/config/opera"), "flatpak"),
    ("chromium", "Chromium", Path("snap/chromium/common/chromium"), "snap"),
    ("chromium", "Chromium", Path("snap/chromium/current/.config/chromium"), "snap"),
    ("brave", "Brave", Path("snap/brave/current/.config/BraveSoftware/Brave-Browser"), "snap"),
    ("opera", "Opera", Path("snap/opera/current/.config/opera"), "snap"),
    ("opera", "Opera", Path("snap/opera/common/opera"), "snap"),
    ("chrome", "Google Chrome", Path("snap/google-chrome/current/.config/google-chrome"), "snap"),
    ("edge", "Microsoft Edge", Path("snap/edge/current/.config/microsoft-edge"), "snap"),
    ("vivaldi", "Vivaldi", Path("snap/vivaldi/current/.config/vivaldi"), "snap"),
    ("brave", "Brave", Path("snap/brave/common/.config/BraveSoftware/Brave-Browser"), "snap"),
)

FIREFOX_ROOTS = (
    ("firefox", "Firefox", Path(".mozilla/firefox"), "native"),
    ("librewolf", "LibreWolf", Path(".librewolf"), "native"),
    ("waterfox", "Waterfox", Path(".waterfox"), "native"),
    ("floorp", "Floorp", Path(".floorp"), "native"),
    ("firefox", "Firefox", Path(".var/app/org.mozilla.firefox/.mozilla/firefox"), "flatpak"),
    ("librewolf", "LibreWolf", Path(".var/app/io.gitlab.librewolf-community/.librewolf"), "flatpak"),
    ("floorp", "Floorp", Path(".var/app/one.ablaze.floorp/.floorp"), "flatpak"),
    ("waterfox", "Waterfox", Path(".var/app/net.waterfox.waterfox/.waterfox"), "flatpak"),
    ("firefox", "Firefox", Path("snap/firefox/common/.mozilla/firefox"), "snap"),
    ("firefox", "Firefox", Path("snap/firefox/current/.mozilla/firefox"), "snap"),
    ("librewolf", "LibreWolf", Path(".mozilla/librewolf"), "native"),
    ("floorp", "Floorp", Path(".mozilla/floorp"), "native"),
)


FIREFOX_NSS_FILES = (
    "key4.db",
    "key3.db",
    "cert9.db",
    "cert8.db",
    "pkcs11.txt",
    "secmod.db",
    "logins.json",
)


def _looks_encrypted(blob: bytes | str | None) -> bool:
    if blob is None:
        return False
    raw = blob if isinstance(blob, bytes) else str(blob).encode("utf-8", errors="ignore")
    return raw.startswith(b"v10") or raw.startswith(b"v11") or raw.startswith(b"v20")


def _copy_firefox_profile(path: Path) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="cyberdeck-firefox-"))
    try:
        for name in FIREFOX_NSS_FILES:
            src = path / name
            if not src.exists():
                continue
            shutil.copy2(src, tmp / name)
            for suffix in ("-wal", "-shm", "-journal"):
                extra = Path(str(src) + suffix)
                if extra.exists():
                    shutil.copy2(extra, Path(str(tmp / name) + suffix))
        return tmp
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _copy_sqlite(path: Path) -> tuple[sqlite3.Connection, Path]:
    tmp = Path(tempfile.mkdtemp(prefix="cyberdeck-browser-"))
    dest = tmp / path.name
    try:
        shutil.copy2(path, dest)
        for suffix in ("-wal", "-shm", "-journal"):
            extra = Path(str(path) + suffix)
            if extra.exists():
                shutil.copy2(extra, Path(str(dest) + suffix))
        return sqlite3.connect(dest), tmp
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _chromium_profile_dirs(base: Path) -> list[Path]:
    found: list[Path] = []
    if not base.exists():
        return found

    def _is_profile(candidate: Path) -> bool:
        return (
            (candidate / "Login Data").exists()
            or (candidate / "Login Data For Account").exists()
            or (candidate / "Web Data").exists()
        )

    if _is_profile(base):
        found.append(base)
    if base.is_dir():
        for child in sorted(base.iterdir()):
            if child.is_dir() and _is_profile(child):
                found.append(child)
    return found


def _firefox_profile_label(base: Path, profile_dir: Path) -> str:
    ini = base / "profiles.ini"
    if ini.exists():
        current_path = ""
        current_name = ""
        try:
            for raw in ini.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.strip()
                if line.startswith("[") and line.endswith("]"):
                    if current_path and Path(current_path).name == profile_dir.name and current_name:
                        return current_name
                    current_path = ""
                    current_name = ""
                    continue
                if line.lower().startswith("path="):
                    current_path = line.split("=", 1)[1].strip()
                elif line.lower().startswith("name="):
                    current_name = line.split("=", 1)[1].strip()
            if current_path and Path(current_path).name == profile_dir.name and current_name:
                return current_name
        except OSError:
            pass
    return profile_dir.name


def _firefox_profile_dirs(base: Path) -> list[Path]:
    found: list[Path] = []
    if not base.exists():
        return found
    if (base / "logins.json").exists() or (base / "key4.db").exists():
        found.append(base)
    if base.is_dir():
        for child in sorted(base.iterdir()):
            if child.is_dir() and ((child / "logins.json").exists() or (child / "key4.db").exists()):
                found.append(child)
    return found


def count_profile_entries(profile: BrowserProfile) -> int:
    path = Path(profile.profile_path)
    if profile.family == "firefox":
        logins = path / "logins.json"
        if not logins.exists():
            return 0
        try:
            payload = json.loads(logins.read_text(encoding="utf-8"))
        except Exception:
            return 0
        return len(payload.get("logins") or [])
    total = 0
    for login_db in _chromium_login_dbs(path):
        conn = None
        tmp = None
        try:
            conn, tmp = _copy_sqlite(login_db)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(logins)")}
            if "blacklisted_by_user" in columns:
                row = conn.execute(
                    "SELECT COUNT(*) FROM logins WHERE IFNULL(blacklisted_by_user, 0) = 0 "
                    "AND password_value IS NOT NULL AND length(password_value) > 0"
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) FROM logins WHERE password_value IS NOT NULL AND length(password_value) > 0"
                ).fetchone()
            total += int(row[0] if row else 0)
        except sqlite3.Error:
            continue
        finally:
            if conn is not None:
                conn.close()
            if tmp is not None:
                shutil.rmtree(tmp, ignore_errors=True)
    return total


def discover_browser_profiles(home: Path | None = None) -> list[BrowserProfile]:
    root = Path(home) if home is not None else Path.home()
    found: list[BrowserProfile] = []
    seen: set[str] = set()
    for browser_id, name, rel, packaging in CHROMIUM_ROOTS:
        for child in _chromium_profile_dirs(root / rel):
            key = str(child.resolve()) if child.exists() else str(child)
            if key in seen:
                continue
            seen.add(key)
            profile = BrowserProfile(
                browser_id,
                "chromium",
                name,
                str(child),
                packaging,
                profile_name=child.name,
            )
            profile.entry_count = count_profile_entries(profile)
            found.append(profile)
    for browser_id, name, rel, packaging in FIREFOX_ROOTS:
        base = root / rel
        for child in _firefox_profile_dirs(base):
            key = str(child.resolve()) if child.exists() else str(child)
            if key in seen:
                continue
            seen.add(key)
            profile = BrowserProfile(
                browser_id,
                "firefox",
                name,
                str(child),
                packaging,
                profile_name=_firefox_profile_label(base, child),
            )
            profile.entry_count = count_profile_entries(profile)
            found.append(profile)
    return found


def list_import_profiles(home: Path | None = None) -> list[BrowserProfile]:
    return discover_browser_profiles(home=home)


def picker_profile_rows(
    profiles: list[BrowserProfile],
) -> list[tuple[BrowserProfile, bool]]:
    ordered = sorted(
        profiles,
        key=lambda profile: (
            -int(profile.entry_count or 0),
            profile.name.lower(),
            (profile.profile_name or "").lower(),
            profile.packaging,
        ),
    )
    return [(profile, profile.entry_count > 0) for profile in ordered]


def profile_from_folder(path: str | Path) -> BrowserProfile:
    folder = Path(path)
    family = "firefox" if (folder / "logins.json").exists() or (folder / "key4.db").exists() else "chromium"
    profile = BrowserProfile(
        "custom",
        family,
        "Custom profile",
        str(folder),
        "manual",
        profile_name=folder.name,
    )
    profile.entry_count = count_profile_entries(profile)
    return profile


def import_firefox_logins_json(
    text: str,
    profile_path: str | None = None,
    primary_password: str | None = None,
) -> ImportResult:
    payload = json.loads(text)
    result = ImportResult(source="firefox-logins")
    encrypted = False
    for item in payload.get("logins") or []:
        username = item.get("username") or ""
        password = item.get("password") or ""
        if profile_path and (item.get("encryptedUsername") or item.get("encryptedPassword")):
            try:
                if item.get("encryptedUsername"):
                    username = decrypt_firefox_secret(
                        profile_path, item["encryptedUsername"], primary_password=primary_password
                    )
                if item.get("encryptedPassword"):
                    password = decrypt_firefox_secret(
                        profile_path, item["encryptedPassword"], primary_password=primary_password
                    )
            except PrimaryPasswordRequired:
                result.needs_primary_password = True
                result.guidance = "This Firefox profile uses a Primary Password. Enter it to import directly."
                return result
            except Exception:
                result.failed += 1
                encrypted = True
                continue
        elif not username and item.get("encryptedUsername"):
            encrypted = True
            result.failed += 1
            continue
        elif not password and item.get("encryptedPassword"):
            encrypted = True
            result.failed += 1
            continue
        url = item.get("hostname") or item.get("formSubmitURL") or ""
        if not (url or username or password):
            continue
        result.logins.append(
            _entry(title=url or username, username=username, password=password, url=url, entry_type="login")
        )
    if encrypted and not result.logins:
        result.guidance = CSV_GUIDANCE
    elif encrypted:
        result.guidance = "Some Firefox logins could not be decrypted. CSV export remains available as a fallback."
    return result


def _decode_chromium_blob(blob: bytes | str | None, browser_id: str) -> str:
    if blob is None:
        return ""
    raw = blob if isinstance(blob, bytes) else str(blob).encode("utf-8", errors="ignore")
    if _looks_encrypted(raw):
        return decrypt_chromium_secret(raw, browser_id=browser_id)
    if isinstance(blob, str):
        return blob
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _chromium_login_dbs(path: Path) -> list[Path]:
    found: list[Path] = []
    for name in ("Login Data", "Login Data For Account"):
        candidate = path / name
        if candidate.exists():
            found.append(candidate)
    return found


def _chromium_login_rows(login_db: Path) -> list[tuple[str, str, bytes | str | None]]:
    conn = None
    tmp = None
    try:
        conn, tmp = _copy_sqlite(login_db)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(logins)")}
        if "blacklisted_by_user" in columns:
            rows = conn.execute(
                "SELECT origin_url, username_value, password_value FROM logins "
                "WHERE IFNULL(blacklisted_by_user, 0) = 0"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT origin_url, username_value, password_value FROM logins"
            ).fetchall()
        return rows
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


def _import_chromium_profile(profile: BrowserProfile) -> ImportResult:
    path = Path(profile.profile_path)
    result = ImportResult(source=f"{profile.browser_id}-profile")
    seen: set[tuple[str, str, str]] = set()
    for login_db in _chromium_login_dbs(path):
        for url, username, password_blob in _chromium_login_rows(login_db):
            try:
                password = _decode_chromium_blob(password_blob, profile.browser_id)
            except Exception:
                result.failed += 1
                continue
            if not password:
                continue
            if not (url or username or password):
                continue
            key = ((url or "").rstrip("/").lower(), (username or "").lower(), password)
            if key in seen:
                continue
            seen.add(key)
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
        conn = None
        tmp = None
        try:
            conn, tmp = _copy_sqlite(web_db)
            rows = conn.execute(
                "SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted, nickname "
                "FROM credit_cards"
            ).fetchall()
        except sqlite3.Error:
            rows = []
        finally:
            if conn is not None:
                conn.close()
            if tmp is not None:
                shutil.rmtree(tmp, ignore_errors=True)
        for name, month, year, number_blob, nickname in rows:
            try:
                number = _decode_chromium_blob(number_blob, profile.browser_id)
            except Exception:
                result.failed += 1
                continue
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
    if result.failed and not result.entries:
        result.guidance = CSV_GUIDANCE
    elif result.failed:
        result.guidance = "Some Chromium secrets could not be decrypted. CSV export remains available as a fallback."
    return result


def _import_firefox_profile(profile: BrowserProfile, primary_password: str | None = None) -> ImportResult:
    path = Path(profile.profile_path)
    logins = path / "logins.json"
    if not logins.exists():
        return ImportResult(
            source=f"{profile.browser_id}-profile",
            guidance="This Firefox profile has no logins.json file. CSV export remains available as a fallback.",
        )
    copied = _copy_firefox_profile(path)
    try:
        if not (copied / "key4.db").exists() and not (copied / "key3.db").exists():
            return ImportResult(
                source=f"{profile.browser_id}-profile",
                guidance="This Firefox profile has no key4.db file. CSV export remains available as a fallback.",
                failed=1,
            )
        result = import_firefox_logins_json(
            (copied / "logins.json").read_text(encoding="utf-8")
            if (copied / "logins.json").exists()
            else logins.read_text(encoding="utf-8"),
            profile_path=str(copied),
            primary_password=primary_password,
        )
    finally:
        shutdown_nss()
        shutil.rmtree(copied, ignore_errors=True)
    result.source = f"{profile.browser_id}-profile"
    return result


def import_from_profile(profile: BrowserProfile, primary_password: str | None = None) -> ImportResult:
    if profile.family == "firefox":
        return _import_firefox_profile(profile, primary_password=primary_password)
    return _import_chromium_profile(profile)


def _login_key(entry) -> tuple[str, str, str]:
    return ((entry.url or "").rstrip("/").lower(), (entry.username or "").lower(), entry.password or "")


def _card_key(entry) -> tuple[str, str, str, str]:
    from cyberdeck_passwords.vault.cards import card_from_entry

    card = card_from_entry(entry)
    digits = "".join(ch for ch in (card.get("number") or "") if ch.isdigit())
    return (
        digits,
        (card.get("exp_month") or "").lstrip("0"),
        card.get("exp_year") or "",
        (card.get("cardholder") or "").lower(),
    )


def import_selected_profiles(
    vault,
    profiles: list[BrowserProfile],
    primary_password: str | None = None,
) -> DirectImportSummary:
    existing = {
        _login_key(entry)
        for entry in vault.entries()
        if getattr(entry, "entry_type", "login") != "card"
    }
    existing_cards = {_card_key(entry) for entry in vault.entries() if getattr(entry, "entry_type", "") == "card"}
    summary = DirectImportSummary()
    for profile in profiles:
        result = import_from_profile(profile, primary_password=primary_password)
        if result.needs_primary_password:
            if summary.imported:
                vault.save()
            summary.needs_primary_password = True
            summary.message = result.guidance
            return summary
        summary.failed += result.failed
        from cyberdeck_passwords.vault.cards import CARD_GROUP, is_card
        from cyberdeck_passwords.vault.importers import merge_imported

        fresh = []
        for entry in result.entries:
            if is_card(entry):
                key = _card_key(entry)
                if key in existing_cards:
                    summary.skipped += 1
                    continue
                existing_cards.add(key)
                fresh.append(entry)
                continue
            key = _login_key(entry)
            if key in existing:
                summary.skipped += 1
                continue
            existing.add(key)
            fresh.append(entry)
        if fresh:
            merge_imported(vault.database, fresh)
            summary.imported += len(fresh)
    vault.save()
    summary.message = (
        f"Imported {summary.imported}, skipped {summary.skipped} duplicates, failed {summary.failed}."
    )
    return summary
