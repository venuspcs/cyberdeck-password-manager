"""Native messaging host process launched by Brave, Chrome, Chromium, CyberSurf."""

from __future__ import annotations

import os
import sys
from typing import Any

from cyberdeck_passwords.daemon.ipc import IpcClient, IpcError
from cyberdeck_passwords.native_host.protocol import origin_allowed, read_message, write_message


def _caller_origin() -> str:
    # Chromium passes the extension origin as argv[1]. Firefox passes the manifest
    # path as argv[1] and the extension id as argv[2].
    if len(sys.argv) > 2 and sys.argv[1].endswith(".json"):
        return sys.argv[2]
    if len(sys.argv) > 1:
        return sys.argv[1]
    return os.environ.get("CYBERDECK_PASSWORDS_ORIGIN", "")


def handle_request(client: IpcClient, message: dict[str, Any]) -> dict[str, Any]:
    action = message.get("action") or message.get("cmd")
    if action in {"ping", "status"}:
        return client.request({"op": "status"})
    if action == "unlock":
        return client.request({"op": "unlock", "password": message.get("password", "")})
    if action == "lock":
        return client.request({"op": "lock"})
    if action in {"query", "search"}:
        return client.request(
            {
                "op": "search",
                "query": message.get("query", ""),
                "url": message.get("url", ""),
            }
        )
    if action == "get":
        return client.request({"op": "get", "uuid": message.get("uuid", ""), "reveal": True})
    if action == "save":
        return client.request({"op": "save_login", "entry": message.get("entry") or {}})
    if action == "generate":
        return client.request({"op": "generate", "options": message.get("options") or {}})
    if action == "totp":
        return client.request({"op": "totp", "uuid": message.get("uuid", "")})
    return {"ok": False, "error": f"Unknown action {action}"}


def main() -> int:
    origin = _caller_origin()
    allow_unpinned = os.environ.get("CYBERDECK_PASSWORDS_ALLOW_TEST_ORIGIN") == "1"
    if not allow_unpinned and not origin_allowed(origin):
        write_message({"ok": False, "error": "Native messaging origin is not pinned"})
        return 1
    client = IpcClient(client_name=f"native:{origin}")
    try:
        client.connect()
    except Exception as exc:
        write_message({"ok": False, "error": f"Daemon unavailable: {exc}"})
        return 1
    while True:
        try:
            message = read_message()
        except Exception as exc:
            write_message({"ok": False, "error": str(exc)})
            break
        if message is None:
            break
        try:
            reply = handle_request(client, message)
        except IpcError as exc:
            reply = {"ok": False, "error": str(exc)}
        write_message(reply)
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
