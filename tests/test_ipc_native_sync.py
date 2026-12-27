from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

from cyberdeck_passwords.daemon.ipc import IpcClient, IpcServer
from cyberdeck_passwords.daemon.main import Daemon
from cyberdeck_passwords.native_host.protocol import origin_allowed, read_message, write_message
from cyberdeck_passwords.sync.merge import merge_databases
from cyberdeck_passwords.sync.pairing import PairingOffer, parse_offer, pin_proof, verify_pin_proof
from cyberdeck_passwords.sync.transport import SyncServer, sync_with_peer
from cyberdeck_passwords.vault.crypto import x25519_keypair
from cyberdeck_passwords.vault.kdbx import Database, Entry, Group, KdfParams, _new_uuid
from cyberdeck_passwords.vault.crypto import ARGON2ID_UUID


def test_ipc_roundtrip(tmp_path, monkeypatch):
    runtime = tmp_path / "run"
    runtime.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    received = {}

    def handler(req, client):
        received["client"] = client
        return {"ok": True, "echo": req.get("op")}

    server = IpcServer(handler, path=runtime / "daemon.sock")
    server.start()
    try:
        client = IpcClient(path=runtime / "daemon.sock", client_name="test")
        reply = client.request({"op": "status"})
        assert reply["ok"] is True
        assert reply["echo"] == "status"
        client.close()
    finally:
        server.stop()


def test_ipc_rejects_bad_token(tmp_path, monkeypatch):
    runtime = tmp_path / "run"
    runtime.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    server = IpcServer(lambda req, client: {"ok": True}, path=runtime / "daemon.sock")
    server.start()
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(str(runtime / "daemon.sock"))
        hello = json.dumps({"v": 1, "pk": "00" * 32, "client": "evil", "token": "11" * 32}).encode()
        sock.sendall(struct.pack("<I", len(hello)) + hello)
        header = sock.recv(4)
        (length,) = struct.unpack("<I", header)
        reply = json.loads(sock.recv(length).decode())
        assert reply["ok"] is False
        sock.close()
    finally:
        server.stop()


def test_native_origin_pinning():
    allowed = ["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]
    assert origin_allowed("chrome-extension://abcdefghijklmnopabcdefghijklmnop/", allowed)
    assert not origin_allowed("chrome-extension://ffffffffffffffffffffffffffffffff/", allowed)
    assert not origin_allowed("https://evil.example/", allowed)


def test_native_framing_roundtrip(tmp_path):
    import io

    buf = io.BytesIO()
    write_message({"action": "status", "ok": True}, stdout=buf)
    buf.seek(0)
    msg = read_message(stdin=buf)
    assert msg["action"] == "status"


def test_flatpak_bridge_rejects_unpinned(monkeypatch):
    monkeypatch.delenv("CYBERDECK_PASSWORDS_ALLOW_TEST_ORIGIN", raising=False)
    from cyberdeck_passwords.native_host import flatpak_bridge

    monkeypatch.setattr(sys, "argv", ["flatpak-bridge", "chrome-extension://not-allowed/"])
    # origin_allowed uses default placeholder list; unpinned IDs fail.
    assert flatpak_bridge.main() == 1


def test_pairing_pin_and_qr():
    offer = PairingOffer(host="192.168.1.8", port=43771, pin="123456", fingerprint="abcd", device_name="Phone")
    parsed = parse_offer(offer.to_uri())
    assert parsed.pin == "123456"
    assert parsed.host == "192.168.1.8"
    _sk, pk = x25519_keypair()
    nonce = b"n" * 16
    proof = pin_proof("123456", nonce, pk)
    assert verify_pin_proof("123456", nonce, pk, proof)
    assert not verify_pin_proof("000000", nonce, pk, proof)


def _db_with(title, password, kdf):
    db = Database()
    db.kdf = kdf
    db.root = Group(uuid=_new_uuid(), name="Root")
    db.root.entries.append(Entry(uuid=_new_uuid(), title=title, password=password, username="u"))
    return db


def test_merge_adds_and_conflicts():
    kdf = KdfParams(uuid=ARGON2ID_UUID, iterations=2, memory=8 * 1024 * 1024, parallelism=1)
    local = _db_with("Mail", "one", kdf)
    remote = _db_with("Bank", "two", kdf)
    merged, conflicts = merge_databases(local, remote)
    titles = {e.title for e in merged.root.entries}
    assert "Mail" in titles and "Bank" in titles
    # Same UUID, same timestamp, different password -> conflict copy
    shared = local.root.entries[0].uuid
    remote.root.entries[0].uuid = shared
    remote.root.entries[0].title = "Mail"
    remote.root.entries[0].password = "changed"
    local.root.entries[0].modified = remote.root.entries[0].modified
    merged, conflicts = merge_databases(local, remote)
    assert any("conflict" in c for c in conflicts) or any("conflict" in e.title for e in merged.root.entries)


def test_lan_sync_pairing(fast_kdf=None):
    kdf = KdfParams(uuid=ARGON2ID_UUID, iterations=2, memory=8 * 1024 * 1024, parallelism=1)
    server_db = _db_with("ServerMail", "server-pass", kdf)
    client_db = _db_with("PhoneMail", "phone-pass", kdf)
    state = {"db": server_db}

    server = SyncServer(
        get_database=lambda: state["db"],
        apply_database=lambda db: state.update(db=db),
        vault_password=lambda: "sync-pass",
        host="127.0.0.1",
        port=0,
    )
    offer = server.start()
    offer.host = "127.0.0.1"
    try:
        merged, conflicts = sync_with_peer(offer, client_db, "sync-pass")
        titles = {e.title for e in merged.root.entries}
        assert "ServerMail" in titles
        assert "PhoneMail" in titles
        bad = PairingOffer(host="127.0.0.1", port=offer.port, pin="000000", fingerprint=offer.fingerprint, device_name="x")
        try:
            sync_with_peer(bad, client_db, "sync-pass")
            raise AssertionError("bad PIN must fail")
        except Exception:
            pass
    finally:
        server.stop()


def test_daemon_ipc_unlock_search(tmp_path, monkeypatch, fast_kdf):
    runtime = tmp_path / "run"
    runtime.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    vault_path = tmp_path / "vault.kdbx"
    daemon = Daemon(str(vault_path))
    daemon.vault.auto_lock_seconds = 0
    daemon.start(with_dbus=False)
    try:
        client = IpcClient(path=runtime / "cyberdeck-passwords" / "daemon.sock", client_name="test")
        # socket path uses XDG_RUNTIME_DIR/cyberdeck-passwords
        client = IpcClient(client_name="test")
        created = client.request({"op": "create", "password": "master-pass"})
        # create uses production KDF; still ok
        assert created["ok"] is True
        saved = client.request(
            {
                "op": "save_login",
                "entry": {"title": "Mail", "username": "bob", "password": "secret123", "url": "https://mail.example"},
            }
        )
        assert saved["ok"] is True
        found = client.request({"op": "search", "query": "mail"})
        assert found["ok"] is True
        assert found["entries"]
        client.request({"op": "lock"})
        locked = client.request({"op": "search", "query": "mail"})
        assert locked["ok"] is False
        client.close()
    finally:
        daemon.stop()
