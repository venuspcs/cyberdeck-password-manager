"""XDG paths used by the daemon, GUI, and helpers."""

from __future__ import annotations

import os
from pathlib import Path


def home() -> Path:
    return Path(os.path.expanduser("~"))


def config_dir() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", home() / ".config"))
    path = base / "cyberdeck-passwords"
    path.mkdir(parents=True, exist_ok=True)
    return path


def data_dir() -> Path:
    base = Path(os.environ.get("XDG_DATA_HOME", home() / ".local" / "share"))
    path = base / "cyberdeck-passwords"
    path.mkdir(parents=True, exist_ok=True)
    return path


def runtime_dir() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        path = Path(runtime) / "cyberdeck-passwords"
    else:
        path = Path(f"/tmp/cyberdeck-passwords-{os.getuid()}")
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def default_vault_path() -> Path:
    override = os.environ.get("CYBERDECK_PASSWORDS_VAULT")
    if override:
        return Path(override)
    return data_dir() / "vault.kdbx"


def daemon_socket_path() -> Path:
    override = os.environ.get("CYBERDECK_PASSWORDS_SOCKET")
    if override:
        return Path(override)
    return runtime_dir() / "daemon.sock"


def session_token_path() -> Path:
    return runtime_dir() / "session.token"


def settings_path() -> Path:
    return config_dir() / "settings.json"


def peers_path() -> Path:
    return config_dir() / "peers.json"


def sync_identity_path() -> Path:
    return config_dir() / "sync-identity.json"
