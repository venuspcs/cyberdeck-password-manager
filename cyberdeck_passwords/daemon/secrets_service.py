"""freedesktop.org Secret Service (org.freedesktop.secrets) implementation."""

from __future__ import annotations

import ast
import uuid
from typing import Any, Optional

import dbus
import dbus.service

from cyberdeck_passwords.vault.kdbx import Entry, _new_uuid
from cyberdeck_passwords.vault.store import LockedError, Vault

SERVICE_NAME = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
COLLECTION_PATH = "/org/freedesktop/secrets/collection/login"
SESSION_PREFIX = "/org/freedesktop/secrets/session/"
ITEM_PREFIX = "/org/freedesktop/secrets/collection/login/"
PROMPT_PREFIX = "/org/freedesktop/secrets/prompt/"

IFACE_SERVICE = "org.freedesktop.Secret.Service"
IFACE_COLLECTION = "org.freedesktop.Secret.Collection"
IFACE_ITEM = "org.freedesktop.Secret.Item"
IFACE_SESSION = "org.freedesktop.Secret.Session"
IFACE_PROMPT = "org.freedesktop.Secret.Prompt"
IFACE_PROPS = "org.freedesktop.DBus.Properties"


class SecretService(dbus.service.Object):
    def __init__(self, bus: dbus.Bus, vault: Vault) -> None:
        self.vault = vault
        self.sessions: dict[str, Session] = {}
        self.items: dict[str, Item] = {}
        self.prompts: dict[str, Prompt] = {}
        # Keep the well-known name alive for the lifetime of the service object.
        self._bus_name = dbus.service.BusName(SERVICE_NAME, bus, do_not_queue=True)
        super().__init__(self._bus_name, SERVICE_PATH)
        self.collection = Collection(self._bus_name, COLLECTION_PATH, self)

    def refresh_items(self) -> None:
        if self.vault.locked:
            return
        live = set()
        for entry in self.vault.entries():
            path = ITEM_PREFIX + entry.uuid.replace("-", "")
            live.add(path)
            if path not in self.items:
                self.items[path] = Item(self.connection, path, self, entry.uuid)
        for path in list(self.items):
            if path not in live:
                try:
                    self.items[path].remove_from_connection()
                except Exception:
                    pass
                del self.items[path]

    @dbus.service.method(IFACE_SERVICE, in_signature="sv", out_signature="vo")
    def OpenSession(self, algorithm, input):  # noqa: A002
        sid = uuid.uuid4().hex
        path = SESSION_PREFIX + sid
        session = Session(self.connection, path, self)
        self.sessions[path] = session
        # Plain sessions return an empty variant. DH sessions are accepted as plain
        # over the session bus; the bus itself is restricted to the local user.
        return dbus.String("", variant_level=1), dbus.ObjectPath(path)

    @dbus.service.method(IFACE_SERVICE, in_signature="a{ss}s", out_signature="oo")
    def CreateCollection(self, properties, alias):
        return dbus.ObjectPath(COLLECTION_PATH), dbus.ObjectPath("/")

    @dbus.service.method(IFACE_SERVICE, in_signature="a{ss}", out_signature="aoao")
    def SearchItems(self, attributes):
        unlocked, locked = [], []
        if self.vault.locked:
            return dbus.Array([], signature="o"), dbus.Array([], signature="o")
        self.refresh_items()
        attrs = {str(k): str(v) for k, v in dict(attributes).items()}
        for path, item in self.items.items():
            if item.matches(attrs):
                unlocked.append(dbus.ObjectPath(path))
        return dbus.Array(unlocked, signature="o"), dbus.Array(locked, signature="o")

    @dbus.service.method(IFACE_SERVICE, in_signature="ao", out_signature="aoo")
    def Unlock(self, objects):
        if not self.vault.locked:
            return dbus.Array(objects, signature="o"), dbus.ObjectPath("/")
        prompt = self._prompt("unlock", objects)
        return dbus.Array([], signature="o"), dbus.ObjectPath(prompt)

    @dbus.service.method(IFACE_SERVICE, in_signature="ao", out_signature="aoo")
    def Lock(self, objects):
        self.vault.lock()
        return dbus.Array(objects, signature="o"), dbus.ObjectPath("/")

    @dbus.service.method(IFACE_SERVICE, in_signature="aoo", out_signature="a{o(oayays)}")
    def GetSecrets(self, items, session):
        result = {}
        session_path = str(session)
        for item_path in items:
            item = self.items.get(str(item_path))
            if item is None:
                continue
            result[dbus.ObjectPath(str(item_path))] = item.secret_struct(session_path)
        return result

    @dbus.service.method(IFACE_SERVICE, in_signature="s", out_signature="o")
    def ReadAlias(self, name):
        if str(name) in {"default", "login", "session"}:
            return dbus.ObjectPath(COLLECTION_PATH)
        return dbus.ObjectPath("/")

    @dbus.service.method(IFACE_SERVICE, in_signature="so", out_signature="")
    def SetAlias(self, name, collection):
        return

    @dbus.service.method(IFACE_PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        return self.GetAll(interface).get(prop)

    @dbus.service.method(IFACE_PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != IFACE_SERVICE:
            return {}
        return {
            "Collections": dbus.Array([dbus.ObjectPath(COLLECTION_PATH)], signature="o"),
        }

    def _prompt(self, kind: str, objects) -> str:
        pid = uuid.uuid4().hex
        path = PROMPT_PREFIX + pid
        self.prompts[path] = Prompt(self.connection, path, self, kind, objects)
        return path


class Session(dbus.service.Object):
    def __init__(self, bus_name, path, service: SecretService) -> None:
        super().__init__(bus_name, path)
        self.service = service
        self.path = path

    @dbus.service.method(IFACE_SESSION, in_signature="", out_signature="")
    def Close(self):
        self.service.sessions.pop(self.path, None)
        self.remove_from_connection()


class Collection(dbus.service.Object):
    def __init__(self, bus_name, path, service: SecretService) -> None:
        super().__init__(bus_name, path)
        self.service = service
        self.path = path

    @dbus.service.method(IFACE_COLLECTION, in_signature="", out_signature="o")
    def Delete(self):
        return dbus.ObjectPath("/")

    @dbus.service.method(IFACE_COLLECTION, in_signature="a{ss}", out_signature="ao")
    def SearchItems(self, attributes):
        unlocked, _locked = self.service.SearchItems(attributes)
        return unlocked

    @dbus.service.method(IFACE_COLLECTION, in_signature="a{sv}(oayays)b", out_signature="oo")
    def CreateItem(self, properties, secret, replace):
        if self.service.vault.locked:
            prompt = self.service._prompt("unlock", [])
            return dbus.ObjectPath("/"), dbus.ObjectPath(prompt)
        props = dict(properties)
        label = str(props.get("org.freedesktop.Secret.Item.Label", "Secret"))
        attrs = props.get("org.freedesktop.Secret.Item.Attributes", {})
        attributes = {str(k): str(v) for k, v in dict(attrs).items()}
        _session, _params, value, content_type = secret
        password = bytes(value).decode("utf-8", errors="replace")
        entry = Entry(
            uuid=_new_uuid(),
            title=label,
            username=attributes.get("username") or attributes.get("user") or "",
            password=password,
            url=attributes.get("url") or attributes.get("server") or "",
            notes=attributes.get("notes") or "",
            entry_type="wifi" if attributes.get("xdg:schema", "").endswith("Network") else "secret",
            custom={"secret-attributes": str(attributes), "content-type": str(content_type)},
        )
        if replace:
            existing = self._find_replace(attributes)
            if existing is not None:
                existing.password = password
                existing.title = label
                self.service.vault.update_entry(existing)
                path = ITEM_PREFIX + existing.uuid.replace("-", "")
                self.service.refresh_items()
                return dbus.ObjectPath(path), dbus.ObjectPath("/")
        self.service.vault.add_entry(entry, folder="System")
        self.service.refresh_items()
        path = ITEM_PREFIX + entry.uuid.replace("-", "")
        return dbus.ObjectPath(path), dbus.ObjectPath("/")

    def _find_replace(self, attributes: dict[str, str]) -> Optional[Entry]:
        for entry in self.service.vault.entries():
            stored = entry.custom.get("secret-attributes")
            if stored and stored == str(attributes):
                return entry
        return None

    @dbus.service.method(IFACE_PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        return self.GetAll(interface).get(prop)

    @dbus.service.method(IFACE_PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        locked = self.service.vault.locked
        items = []
        if not locked:
            self.service.refresh_items()
            items = [dbus.ObjectPath(p) for p in self.service.items]
        return {
            "Items": dbus.Array(items, signature="o"),
            "Label": "Login",
            "Locked": dbus.Boolean(locked),
            "Created": dbus.UInt64(0),
            "Modified": dbus.UInt64(0),
        }

class Item(dbus.service.Object):
    def __init__(self, bus_name, path, service: SecretService, entry_uuid: str) -> None:
        super().__init__(bus_name, path)
        self.service = service
        self.path = path
        self.entry_uuid = entry_uuid

    def _entry(self) -> Entry:
        return self.service.vault.get(self.entry_uuid)

    def matches(self, attributes: dict[str, str]) -> bool:
        entry = self._entry()
        current = {
            "username": entry.username,
            "url": entry.url,
            "Title": entry.title,
            "xdg:schema": "org.cyberdeck.Password",
        }
        stored = entry.custom.get("secret-attributes")
        if stored:
            try:
                parsed = ast.literal_eval(stored)
                if isinstance(parsed, dict):
                    current.update({str(k): str(v) for k, v in parsed.items()})
            except Exception:
                pass
        for key, value in attributes.items():
            if current.get(key) != value and entry.custom.get(key) != value:
                if not (key == "username" and entry.username == value):
                    if current.get(key) != value:
                        return False
        return True

    def secret_struct(self, session_path: str):
        entry = self._entry()
        value = entry.password.encode("utf-8")
        return (
            dbus.ObjectPath(session_path),
            dbus.Array([], signature="y"),
            dbus.Array(value, signature="y"),
            dbus.String("text/plain"),
        )

    @dbus.service.method(IFACE_ITEM, in_signature="", out_signature="o")
    def Delete(self):
        self.service.vault.delete_entry(self.entry_uuid)
        self.service.refresh_items()
        return dbus.ObjectPath("/")

    @dbus.service.method(IFACE_ITEM, in_signature="o", out_signature="(oayays)")
    def GetSecret(self, session):
        if self.service.vault.locked:
            raise dbus.exceptions.DBusException(
                "Vault is locked", name="org.freedesktop.Secret.Error.IsLocked"
            )
        return self.secret_struct(str(session))

    @dbus.service.method(IFACE_ITEM, in_signature="(oayays)", out_signature="")
    def SetSecret(self, secret):
        _session, _params, value, _ctype = secret
        entry = self._entry()
        entry.password = bytes(value).decode("utf-8", errors="replace")
        self.service.vault.update_entry(entry)

    @dbus.service.method(IFACE_PROPS, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        return self.GetAll(interface).get(prop)

    @dbus.service.method(IFACE_PROPS, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        locked = self.service.vault.locked
        label = ""
        attrs = {}
        if not locked:
            try:
                entry = self._entry()
                label = entry.title
                attrs = {"username": entry.username, "url": entry.url}
            except Exception:
                pass
        return {
            "Locked": dbus.Boolean(locked),
            "Attributes": dbus.Dictionary(attrs, signature="ss"),
            "Label": label,
            "Created": dbus.UInt64(0),
            "Modified": dbus.UInt64(0),
        }

    @dbus.service.method(IFACE_PROPS, in_signature="ssv", out_signature="")
    def Set(self, interface, prop, value):
        if str(prop) == "Label" and not self.service.vault.locked:
            entry = self._entry()
            entry.title = str(value)
            self.service.vault.update_entry(entry)


class Prompt(dbus.service.Object):
    def __init__(self, bus_name, path, service: SecretService, kind: str, objects) -> None:
        super().__init__(bus_name, path)
        self.service = service
        self.path = path
        self.kind = kind
        self.objects = objects

    @dbus.service.method(IFACE_PROMPT, in_signature="s", out_signature="")
    def Prompt(self, window_id):
        # GUI or PAM helper completes unlock. Tests call Complete via the daemon IPC.
        self.Completed(False, dbus.Array(self.objects, signature="o"))

    @dbus.service.method(IFACE_PROMPT, in_signature="", out_signature="")
    def Dismiss(self):
        self.Completed(True, dbus.Array([], signature="o"))

    @dbus.service.signal(IFACE_PROMPT, signature="bv")
    def Completed(self, dismissed, result):
        self.service.prompts.pop(self.path, None)
        try:
            self.remove_from_connection()
        except Exception:
            pass
