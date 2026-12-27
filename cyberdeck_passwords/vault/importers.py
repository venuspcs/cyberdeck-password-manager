"""Importers for browser CSV, Bitwarden, 1Password, and KeePass."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Iterable

from cyberdeck_passwords.vault.kdbx import Database, Entry, _new_uuid, ensure_group, load_kdbx


def _entry(**kwargs) -> Entry:
    return Entry(uuid=_new_uuid(), **kwargs)


def import_chrome_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        url = row.get("url") or row.get("origin") or row.get("login_uri") or ""
        username = row.get("username") or row.get("username_value") or ""
        password = row.get("password") or row.get("password_value") or ""
        title = row.get("name") or row.get("title") or url
        if not (url or username or password):
            continue
        entries.append(_entry(title=title, username=username, password=password, url=url, entry_type="login"))
    return entries


def import_bitwarden_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        entries.append(
            _entry(
                title=row.get("name") or "",
                username=row.get("login_username") or "",
                password=row.get("login_password") or "",
                url=row.get("login_uri") or "",
                notes=row.get("notes") or "",
                otp=row.get("login_totp") or "",
                tags=[t for t in (row.get("folder") or "").split("/") if t],
                entry_type="login",
            )
        )
    return entries


def import_bitwarden_json(text: str) -> list[Entry]:
    payload = json.loads(text)
    items = payload.get("items") or payload.get("Items") or []
    folders = {f.get("id"): f.get("name") for f in payload.get("folders") or [] if f}
    entries: list[Entry] = []
    for item in items:
        login = item.get("login") or {}
        uris = login.get("uris") or []
        url = ""
        if uris:
            url = uris[0].get("uri") or ""
        folder = folders.get(item.get("folderId") or item.get("folder_id"), "")
        entries.append(
            _entry(
                title=item.get("name") or "",
                username=login.get("username") or "",
                password=login.get("password") or "",
                url=url,
                notes=item.get("notes") or "",
                otp=login.get("totp") or "",
                tags=[folder] if folder else [],
                entry_type="note" if item.get("type") == 2 else "login",
            )
        )
    return entries


def import_1password_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        title = row.get("Title") or row.get("title") or ""
        username = row.get("Username") or row.get("username") or ""
        password = row.get("Password") or row.get("password") or ""
        url = row.get("URL") or row.get("Url") or row.get("url") or ""
        notes = row.get("Notes") or row.get("notes") or ""
        otp = row.get("OTPAuth") or row.get("one-time password") or row.get("TOTP") or ""
        entries.append(
            _entry(title=title, username=username, password=password, url=url, notes=notes, otp=otp)
        )
    return entries


def import_kdbx(path: str, password: str, keyfile: str | None = None) -> Database:
    return load_kdbx(path, password, keyfile)


def detect_and_import(path: str, password: str | None = None) -> list[Entry] | Database:
    p = Path(path)
    suffix = p.suffix.lower()
    text = ""
    if suffix != ".kdbx":
        text = p.read_text(encoding="utf-8-sig")
    if suffix == ".kdbx":
        if not password:
            raise ValueError("KeePass import needs the source vault password")
        return import_kdbx(str(p), password)
    if suffix == ".json":
        return import_bitwarden_json(text)
    header = text.splitlines()[0].lower() if text else ""
    if "login_username" in header or "login_password" in header:
        return import_bitwarden_csv(text)
    if "username" in header and "password" in header and ("url" in header or "origin" in header):
        if "otpauth" in header or "title" in header.split(",")[0]:
            return import_1password_csv(text)
        return import_chrome_csv(text)
    if "title" in header and "password" in header:
        return import_1password_csv(text)
    raise ValueError(f"Unrecognized import format: {p.name}")


def merge_imported(db: Database, entries: Iterable[Entry], folder: str = "Imported") -> int:
    group = ensure_group(db.root, folder)
    count = 0
    for entry in entries:
        entry.group_path = folder
        group.entries.append(entry)
        count += 1
    return count
