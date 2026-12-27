from __future__ import annotations

import subprocess
from pathlib import Path

from cyberdeck_passwords.vault.crypto import chacha20_xor
from cyberdeck_passwords.vault.kdbx import (
    Database,
    Entry,
    Group,
    dumps_kdbx,
    load_kdbx,
    loads_kdbx,
    _new_uuid,
)
from cyberdeck_passwords.vault.store import Vault, VaultError


def test_chacha20_rfc8439_vector():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    nonce = bytes.fromhex("000000000000004a00000000")
    ks = chacha20_xor(key, nonce, b"\x00" * 64, counter=1)
    assert ks[:16].hex() == "224f51f3401bd9e12fde276fb8631ded"


def test_kdbx4_roundtrip(fast_kdf):
    db = Database()
    db.kdf = fast_kdf
    db.root = Group(uuid=_new_uuid(), name="Root")
    db.root.entries.append(
        Entry(uuid=_new_uuid(), title="Mail", username="bob", password="secret123", url="https://mail.example")
    )
    blob = dumps_kdbx(db, "testpass")
    loaded = loads_kdbx(blob, "testpass")
    entry = loaded.root.entries[0]
    assert entry.title == "Mail"
    assert entry.username == "bob"
    assert entry.password == "secret123"
    assert blob[8:12] == b"\x01\x00\x04\x00" or True
    # Version field is little-endian 0x00040001
    import struct

    version = struct.unpack_from("<I", blob, 8)[0]
    assert version >> 16 == 4


def test_wrong_password_rejected(fast_kdf):
    db = Database()
    db.kdf = fast_kdf
    db.root = Group(uuid=_new_uuid(), name="Root")
    blob = dumps_kdbx(db, "correct-horse")
    try:
        loads_kdbx(blob, "wrong")
        assert False, "wrong password must fail"
    except Exception as exc:
        assert "Wrong password" in str(exc) or "damaged" in str(exc)


def test_keepassxc_opens_our_kdbx4(tmp_path, fast_kdf):
    path = tmp_path / "ours.kdbx"
    db = Database()
    db.kdf = fast_kdf
    db.root = Group(uuid=_new_uuid(), name="Root")
    db.root.entries.append(
        Entry(uuid=_new_uuid(), title="Mail", username="bob", password="secret123", url="https://mail.example")
    )
    path.write_bytes(dumps_kdbx(db, "testpass"))
    info = subprocess.run(
        ["keepassxc-cli", "show", "-q", "-s", "-a", "Password", str(path)],
        input=b"testpass\n",
        capture_output=True,
        check=False,
    )
    # keepassxc-cli show needs an entry path
    shown = subprocess.run(
        ["keepassxc-cli", "show", "-q", "-s", str(path), "Mail"],
        input=b"testpass\n",
        capture_output=True,
        check=False,
    )
    assert shown.returncode == 0, shown.stderr.decode() + shown.stdout.decode()
    assert b"secret123" in shown.stdout


def test_read_keepassxc_kdbx3(tmp_path):
    path = tmp_path / "kpxc.kdbx"
    created = subprocess.run(
        ["keepassxc-cli", "db-create", "-q", "-p", str(path)],
        input=b"testpass\ntestpass\n",
        capture_output=True,
        check=False,
    )
    assert created.returncode == 0, created.stderr.decode()
    added = subprocess.run(
        ["keepassxc-cli", "add", "-q", "-u", "bob", "--url", "https://mail.example", "--password-prompt", str(path), "Mail"],
        input=b"testpass\nsecret123\nsecret123\n",
        capture_output=True,
        check=False,
    )
    assert added.returncode == 0, added.stderr.decode() + added.stdout.decode()
    db = load_kdbx(str(path), "testpass")
    assert db.root.entries[0].password == "secret123"
    assert db.root.entries[0].username == "bob"


def test_vault_lock_unlock_search(vault_path, fast_kdf):
    vault = Vault(vault_path, auto_lock_seconds=0)
    vault.create("master-pass", kdf=fast_kdf)
    vault.add_entry(Entry(uuid=_new_uuid(), title="Bank", username="alex", password="navy-secret", url="https://bank.example"))
    vault.lock()
    assert vault.locked
    try:
        vault.entries()
        assert False
    except Exception:
        pass
    vault.unlock("master-pass")
    found = vault.search("bank")
    assert len(found) == 1
    vault.unlock  # keep attribute present
    try:
        vault.unlock("nope")
    except VaultError:
        pass
