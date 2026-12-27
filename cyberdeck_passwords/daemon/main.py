"""Daemon entry: vault session, IPC, Secret Service, auto-lock."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
from typing import Any

from cyberdeck_passwords.daemon.ipc import IpcServer
from cyberdeck_passwords.paths import default_vault_path, settings_path
from cyberdeck_passwords.vault.generator import GeneratorOptions, generate_password
from cyberdeck_passwords.vault.kdbx import Entry, _new_uuid
from cyberdeck_passwords.vault.store import LockedError, Vault, VaultError
from cyberdeck_passwords.vault.totp import totp_from_entry_secret


def load_settings() -> dict[str, Any]:
    path = settings_path()
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


class Daemon:
    def __init__(self, vault_path: str | None = None) -> None:
        settings = load_settings()
        self.vault = Vault(vault_path or default_vault_path(), auto_lock_seconds=int(settings.get("auto_lock_seconds", 300)))
        self.ipc = IpcServer(self.handle)
        self.secrets = None
        self._stop = threading.Event()

    def handle(self, request: dict[str, Any], client: str) -> dict[str, Any]:
        op = request.get("op")
        try:
            if op == "status":
                settings = load_settings()
                return {
                    "ok": True,
                    "locked": self.vault.locked,
                    "path": str(self.vault.path),
                    "exists": self.vault.path.exists(),
                    "client": client,
                    "replace_browser_passwords": bool(settings.get("replace_browser_passwords")),
                }
            if op == "create":
                self.vault.create(request["password"], name=request.get("name") or "Cyberdeck Passwords")
                return {"ok": True}
            if op == "unlock":
                if not self.vault.path.exists():
                    return {"ok": False, "error": "Vault file does not exist"}
                self.vault.unlock(request["password"])
                if self.secrets:
                    self.secrets.refresh_items()
                return {"ok": True}
            if op == "lock":
                self.vault.lock()
                return {"ok": True}
            if op == "search":
                url = request.get("url") or ""
                query = request.get("query") or url
                entries = self.vault.search(query=query if not url else "")
                if url:
                    entries = [e for e in self.vault.entries() if _url_match(e.url, url)] or self.vault.search(query=query)
                return {"ok": True, "entries": [_public_entry(e) for e in entries]}
            if op == "list":
                return {"ok": True, "entries": [_public_entry(e) for e in self.vault.entries()], "folders": self.vault.folders()}
            if op == "get":
                entry = self.vault.get(request["uuid"])
                data = _public_entry(entry)
                if request.get("reveal"):
                    data["password"] = entry.password
                    data["notes"] = entry.notes
                    data["otp"] = entry.otp
                    data["custom"] = entry.custom
                return {"ok": True, "entry": data}
            if op == "save_login":
                raw = request.get("entry") or {}
                entry = Entry(
                    uuid=raw.get("uuid") or _new_uuid(),
                    title=raw.get("title") or raw.get("url") or "Login",
                    username=raw.get("username") or "",
                    password=raw.get("password") or "",
                    url=raw.get("url") or "",
                    notes=raw.get("notes") or "",
                    otp=raw.get("otp") or "",
                    tags=list(raw.get("tags") or []),
                    custom=dict(raw.get("custom") or {}),
                    entry_type=raw.get("entry_type") or "login",
                )
                folder = raw.get("folder") or _folder_for(entry.entry_type)
                if raw.get("uuid"):
                    try:
                        self.vault.update_entry(entry)
                    except VaultError:
                        self.vault.add_entry(entry, folder=folder)
                else:
                    self.vault.add_entry(entry, folder=folder)
                if self.secrets:
                    self.secrets.refresh_items()
                return {"ok": True, "uuid": entry.uuid}
            if op == "delete":
                self.vault.delete_entry(request["uuid"])
                return {"ok": True}
            if op == "generate":
                opts = request.get("options") or {}
                password = generate_password(
                    GeneratorOptions(
                        length=int(opts.get("length", 20)),
                        passphrase=bool(opts.get("passphrase", False)),
                        words=int(opts.get("words", 6)),
                    )
                )
                return {"ok": True, "password": password}
            if op == "totp":
                entry = self.vault.get(request["uuid"])
                if not entry.otp:
                    return {"ok": False, "error": "Entry has no TOTP secret"}
                code, remaining = totp_from_entry_secret(entry.otp)
                return {"ok": True, "code": code, "remaining": remaining}
            if op == "health":
                report = self.vault.health()
                return {
                    "ok": True,
                    "score": report.score,
                    "weak": report.weak,
                    "reused": report.reused,
                    "issues": [issue.__dict__ for issue in report.issues],
                }
            return {"ok": False, "error": f"Unknown operation {op}"}
        except LockedError:
            return {"ok": False, "error": "Vault is locked", "locked": True}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def start(self, with_dbus: bool = True) -> None:
        self.ipc.start()
        if with_dbus:
            try:
                import dbus
                from dbus.mainloop.glib import DBusGMainLoop
                from gi.repository import GLib

                DBusGMainLoop(set_as_default=True)
                bus = dbus.SessionBus()
                from cyberdeck_passwords.daemon.secrets_service import SecretService

                self.secrets = SecretService(bus, self.vault)
                self._glib = GLib.MainLoop()
                threading.Thread(target=self._glib.run, daemon=True).start()
            except Exception as exc:
                print(f"Secret Service did not start: {exc}", flush=True)
        threading.Thread(target=self._autolock_loop, daemon=True).start()

    def _autolock_loop(self) -> None:
        while not self._stop.is_set():
            self.vault.maybe_autolock()
            time.sleep(1)

    def stop(self) -> None:
        self._stop.set()
        self.ipc.stop()
        self.vault.lock()


def _public_entry(entry: Entry) -> dict[str, Any]:
    return {
        "uuid": entry.uuid,
        "title": entry.title,
        "username": entry.username,
        "url": entry.url,
        "tags": entry.tags,
        "folder": entry.group_path,
        "entry_type": entry.entry_type,
        "has_totp": bool(entry.otp),
        "has_password": bool(entry.password),
    }


def _folder_for(entry_type: str) -> str:
    return {
        "login": "Logins",
        "totp": "TOTP",
        "passkey": "Passkeys",
        "wifi": "Wi-Fi",
        "ssh": "SSH",
        "note": "Notes",
        "secret": "System",
    }.get(entry_type, "Logins")


def _url_match(stored: str, page: str) -> bool:
    if not stored or not page:
        return False
    a = stored.lower().replace("https://", "").replace("http://", "").split("/")[0]
    b = page.lower().replace("https://", "").replace("http://", "").split("/")[0]
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def main() -> int:
    daemon = Daemon()
    daemon.start(with_dbus=os.environ.get("CYBERDECK_PASSWORDS_NO_DBUS") != "1")

    def _stop(*_args):
        daemon.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print("Cyberdeck Password Manager daemon is running", flush=True)
    while True:
        time.sleep(1)


if __name__ == "__main__":
    raise SystemExit(main())
