"""PAM helper: unlock the vault at login using the login password."""

from __future__ import annotations

import os
import sys

from cyberdeck_passwords.daemon.ipc import IpcClient


def main() -> int:
    password = os.environ.get("PAM_AUTHTOK") or ""
    if not password and not sys.stdin.isatty():
        password = sys.stdin.read().rstrip("\n")
    if not password:
        return 0
    try:
        client = IpcClient(client_name="pam")
        client.connect()
        status = client.request({"op": "status"})
        if not status.get("exists"):
            return 0
        client.request({"op": "unlock", "password": password})
    except Exception:
        # Login must continue even if the vault password differs.
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
