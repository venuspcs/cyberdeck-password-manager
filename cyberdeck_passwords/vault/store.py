"""High-level vault session: unlock, lock, search, auto-lock."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable, Optional

from cyberdeck_passwords.vault.health import HealthReport, audit_entries
from cyberdeck_passwords.vault.kdbx import (
    Database,
    Entry,
    Group,
    KdbxError,
    KdfParams,
    _new_uuid,
    dumps_kdbx,
    ensure_group,
    find_group,
    iter_entries,
    load_kdbx,
    save_kdbx,
)
from cyberdeck_passwords.vault.memory import secure_bytes, zeroize


class VaultError(Exception):
    pass


class LockedError(VaultError):
    pass


class Vault:
    def __init__(self, path: str | Path, auto_lock_seconds: int = 300) -> None:
        self.path = Path(path)
        self.auto_lock_seconds = auto_lock_seconds
        self._db: Optional[Database] = None
        self._password: Optional[bytearray] = None
        self._keyfile: Optional[str] = None
        self._lock = threading.RLock()
        self._last_activity = time.time()
        self._listeners: list[Callable[[str], None]] = []

    @property
    def locked(self) -> bool:
        return self._db is None

    def on_event(self, callback: Callable[[str], None]) -> None:
        self._listeners.append(callback)

    def _emit(self, event: str) -> None:
        for cb in list(self._listeners):
            try:
                cb(event)
            except Exception:
                pass

    def touch(self) -> None:
        self._last_activity = time.time()

    def maybe_autolock(self) -> bool:
        if self.locked or self.auto_lock_seconds <= 0:
            return False
        if time.time() - self._last_activity >= self.auto_lock_seconds:
            self.lock()
            return True
        return False

    def create(self, password: str, name: str = "Cyberdeck Passwords", kdf: KdfParams | None = None) -> None:
        with self._lock:
            db = Database(name=name)
            if kdf is not None:
                db.kdf = kdf
            db.root = Group(uuid=_new_uuid(), name="Root")
            for folder, icon in (
                ("Logins", 0),
                ("TOTP", 0),
                ("Passkeys", 0),
                ("Payment Cards", 0),
                ("Wi-Fi", 0),
                ("SSH", 0),
                ("Notes", 0),
                ("System", 0),
            ):
                ensure_group(db.root, folder)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            save_kdbx(str(self.path), db, password)
            self._db = db
            self._password = secure_bytes(password)
            self.touch()
            self._emit("unlocked")

    def unlock(self, password: str, keyfile: str | None = None) -> None:
        with self._lock:
            try:
                db = load_kdbx(str(self.path), password, keyfile)
            except KdbxError as exc:
                raise VaultError(str(exc)) from exc
            self._db = db
            self._password = secure_bytes(password)
            self._keyfile = keyfile
            self.touch()
            self._emit("unlocked")

    def lock(self) -> None:
        with self._lock:
            if self._password is not None:
                zeroize(self._password)
            self._password = None
            self._db = None
            self._emit("locked")

    def save(self) -> None:
        with self._lock:
            db = self._require()
            if self._password is None:
                raise LockedError("Vault is locked")
            save_kdbx(str(self.path), db, self._password.decode("utf-8"), self._keyfile)
            self.touch()
            self._emit("saved")

    def _require(self) -> Database:
        self.maybe_autolock()
        if self._db is None:
            raise LockedError("Vault is locked")
        self.touch()
        return self._db

    @property
    def database(self) -> Database:
        return self._require()

    def entries(self) -> list[Entry]:
        db = self._require()
        return list(iter_entries(db.root))

    def search(self, query: str = "", folder: str = "", tag: str = "", entry_type: str = "") -> list[Entry]:
        q = query.strip().lower()
        results = []
        for entry in self.entries():
            if folder and not (entry.group_path == folder or entry.group_path.startswith(folder + "/")):
                continue
            if tag and tag not in entry.tags:
                continue
            if entry_type and entry.entry_type != entry_type:
                continue
            hay = " ".join(
                [
                    entry.title,
                    entry.username,
                    entry.url,
                    entry.notes,
                    " ".join(entry.tags),
                    entry.group_path,
                    " ".join(entry.custom.values()),
                ]
            ).lower()
            if q and q not in hay:
                continue
            results.append(entry)
        return results

    def get(self, entry_uuid: str) -> Entry:
        for entry in self.entries():
            if entry.uuid == entry_uuid:
                return entry
        raise VaultError("Entry not found")

    def add_entry(self, entry: Entry, folder: str = "Logins") -> Entry:
        db = self._require()
        if not entry.uuid:
            entry.uuid = _new_uuid()
        group = ensure_group(db.root, folder or "Logins")
        entry.group_path = folder or "Logins"
        group.entries.append(entry)
        self.save()
        return entry

    def update_entry(self, entry: Entry) -> None:
        db = self._require()
        current = self.get(entry.uuid)
        history_copy = current.clone_public()
        current.history.append(history_copy)
        current.title = entry.title
        current.username = entry.username
        current.password = entry.password
        current.url = entry.url
        current.notes = entry.notes
        current.tags = list(entry.tags)
        current.custom = dict(entry.custom)
        current.custom_protected = dict(entry.custom_protected)
        current.otp = entry.otp
        current.entry_type = entry.entry_type
        current.modified = entry.modified
        if entry.group_path and entry.group_path != current.group_path:
            self._move(current, entry.group_path)
        self.save()

    def _move(self, entry: Entry, folder: str) -> None:
        db = self._require()
        self._remove_from_groups(db.root, entry.uuid)
        group = ensure_group(db.root, folder)
        entry.group_path = folder
        group.entries.append(entry)

    def _remove_from_groups(self, group: Group, entry_uuid: str) -> bool:
        before = len(group.entries)
        group.entries = [e for e in group.entries if e.uuid != entry_uuid]
        if len(group.entries) != before:
            return True
        for child in group.groups:
            if self._remove_from_groups(child, entry_uuid):
                return True
        return False

    def delete_entry(self, entry_uuid: str) -> None:
        db = self._require()
        if not self._remove_from_groups(db.root, entry_uuid):
            raise VaultError("Entry not found")
        self.save()

    def folders(self) -> list[str]:
        db = self._require()
        names: list[str] = []

        def walk(group: Group, prefix: str) -> None:
            for child in group.groups:
                path = f"{prefix}/{child.name}" if prefix else child.name
                names.append(path)
                walk(child, path)

        walk(db.root, "")
        return names

    def health(self) -> HealthReport:
        return audit_entries(self.entries())

    def export_bytes(self) -> bytes:
        db = self._require()
        if self._password is None:
            raise LockedError("Vault is locked")
        return dumps_kdbx(db, self._password.decode("utf-8"), self._keyfile)

    def find_folder(self, path: str) -> Group | None:
        return find_group(self._require().root, path)
