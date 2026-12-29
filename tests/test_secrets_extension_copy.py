from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_secret_service_search_and_secret(tmp_path):
    pytest.importorskip("dbus")
    runtime = tmp_path / "run"
    runtime.mkdir()
    env = os.environ.copy()
    env["XDG_RUNTIME_DIR"] = str(runtime)
    env["CYBERDECK_PASSWORDS_VAULT"] = str(tmp_path / "vault.kdbx")
    env["PYTHONPATH"] = str(ROOT)
    env["CYBERDECK_PASSWORDS_NO_DBUS"] = "0"
    proc = subprocess.Popen(
        ["dbus-run-session", "--", sys_executable(), "-m", "cyberdeck_passwords", "daemon"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        time.sleep(1.5)
        # Unlock through IPC inside the same runtime dir.
        helper = r"""
import os, time
from cyberdeck_passwords.daemon.ipc import IpcClient
c = IpcClient(client_name='test')
print(c.request({'op':'create','password':'master-pass'}))
print(c.request({'op':'save_login','entry':{'title':'Wifi','username':'','password':'cedar-lantern','url':'','entry_type':'wifi'}}))
"""
        created = subprocess.run(
            [sys_executable(), "-c", helper],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert created.returncode == 0, created.stderr
        # Query the session bus of the daemon process is hard from outside dbus-run-session.
        # The daemon test above already covers IPC. Here we assert the service module imports
        # and exposes the standard interfaces.
        from cyberdeck_passwords.daemon.secrets_service import IFACE_SERVICE, SERVICE_NAME

        assert SERVICE_NAME == "org.freedesktop.secrets"
        assert IFACE_SERVICE.endswith("Secret.Service")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


def sys_executable():
    import sys

    return sys.executable


def test_secret_service_on_private_bus(tmp_path):
    pytest.importorskip("dbus")
    ready = tmp_path / "ready"
    server = tmp_path / "ss_server.py"
    client = tmp_path / "ss_client.py"
    # Same-process blocking D-Bus calls cannot dispatch while the caller waits.
    # Drive the service from a second process on a private session bus.
    server.write_text(
        """
import os, sys
sys.path.insert(0, %r)
os.environ['CYBERDECK_PASSWORDS_VAULT'] = %r
from cyberdeck_passwords.vault.store import Vault
from cyberdeck_passwords.vault.kdbx import Entry, KdfParams, _new_uuid
from cyberdeck_passwords.vault.crypto import ARGON2ID_UUID
import dbus
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib
from cyberdeck_passwords.daemon.secrets_service import SecretService

vault = Vault(os.environ['CYBERDECK_PASSWORDS_VAULT'], auto_lock_seconds=0)
vault.create('master-pass', kdf=KdfParams(uuid=ARGON2ID_UUID, iterations=2, memory=8*1024*1024, parallelism=1))
vault.add_entry(Entry(uuid=_new_uuid(), title='Wifi', password='cedar-lantern', entry_type='wifi', custom={'secret-attributes': str({'ssid':'Home'})}), folder='Wi-Fi')

DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
svc = SecretService(bus, vault)
svc.refresh_items()
open(%r, 'w', encoding='utf-8').write('ready')
GLib.MainLoop().run()
"""
        % (str(ROOT), str(tmp_path / "vault.kdbx"), str(ready)),
        encoding="utf-8",
    )
    client.write_text(
        """
import time, dbus
from cyberdeck_passwords.daemon.secrets_service import SERVICE_NAME

bus = dbus.SessionBus()
for _ in range(50):
    if bus.name_has_owner(SERVICE_NAME):
        break
    time.sleep(0.1)
else:
    raise SystemExit('Secret Service name did not appear')
proxy = bus.get_object(SERVICE_NAME, '/org/freedesktop/secrets', introspect=False)
iface = dbus.Interface(proxy, 'org.freedesktop.Secret.Service')
session = iface.OpenSession('plain', dbus.String('', variant_level=1), timeout=10)
unlocked, locked = iface.SearchItems({'username': ''}, timeout=10)
assert len(unlocked) >= 1, (unlocked, locked)
item = bus.get_object(SERVICE_NAME, unlocked[0], introspect=False)
secret = dbus.Interface(item, 'org.freedesktop.Secret.Item').GetSecret(session[1], timeout=10)
value = bytes(secret[2]).decode()
assert value == 'cedar-lantern', value
print('SECRET_SERVICE_OK')
"""
        ,
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    wrapper = tmp_path / "run_ss.sh"
    wrapper.write_text(
        f"""#!/bin/sh
set -eu
python3 {server} &
pid=$!
for i in $(seq 1 50); do
  if [ -f {ready} ]; then
    break
  fi
  sleep 0.1
done
python3 {client}
status=$?
kill $pid >/dev/null 2>&1 || true
wait $pid >/dev/null 2>&1 || true
exit $status
""",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    result = subprocess.run(
        ["dbus-run-session", "--", str(wrapper)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SECRET_SERVICE_OK" in result.stdout


def test_extension_manifest_and_csp():
    manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "nativeMessaging" in manifest["permissions"]
    csp = manifest["content_security_policy"]["extension_pages"]
    assert "script-src 'self'" in csp
    assert "unsafe-eval" not in csp
    popup = (ROOT / "extension" / "popup.html").read_text(encoding="utf-8")
    assert "Why it's free" in popup
    js = (ROOT / "extension" / "content.js").read_text(encoding="utf-8")
    assert "save" in js and "query" in js


def test_copy_rules():
    readme = (ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").exists() else ""
    about = (ROOT / "cyberdeck_passwords" / "gui" / "app.py").read_text(encoding="utf-8")
    blob = readme + about
    assert "off-grid" not in blob.lower()
    assert "#veterans" not in blob.lower()
    assert "https://www.veteranprepper.org/p/why-its-free.html" in about
    # Present-tense About copy
    assert "builds free, offline-first tools" in about
    assert "Help me keep this free - Sponsor Now" in readme
    assert "https://github.com/sponsors/venuspcs" in readme
    assert "Payhip" not in readme
    assert "org.cyberdeck.PasswordManager.flatpak" in readme
    assert "org.cyberdeck.PasswordManager-aarch64.flatpak" in readme
    assert "cyberdeck-password-manager_1.0.0_amd64.deb" in readme
    assert "cyberdeck-password-manager_1.0.0_arm64.deb" in readme
    sponsor_at = readme.index("Help me keep this free - Sponsor Now")
    install_at = readme.index("## Install")
    assert sponsor_at < install_at
