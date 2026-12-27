"""Flatpak browser bridge.

Flatpak Brave/Chrome/Chromium cannot execute the host native-messaging binary
directly. This helper is installed as the Flatpak native messaging host. It
authenticates the caller origin, then talks to the host daemon over the
user-runtime Unix socket. It never opens a TCP port.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

from cyberdeck_passwords.native_host.protocol import origin_allowed, write_message


def _in_flatpak() -> bool:
    return os.path.exists("/.flatpak-info") or bool(os.environ.get("FLATPAK_ID"))


def main() -> int:
    origin = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("CYBERDECK_PASSWORDS_ORIGIN", "")
    allow_unpinned = os.environ.get("CYBERDECK_PASSWORDS_ALLOW_TEST_ORIGIN") == "1"
    if not allow_unpinned and not origin_allowed(origin):
        write_message({"ok": False, "error": "Flatpak bridge rejected unpinned origin"})
        return 1
    token_path = os.environ.get("CYBERDECK_PASSWORDS_TOKEN_PATH")
    if token_path and not os.path.exists(token_path):
        write_message({"ok": False, "error": "Flatpak bridge cannot read the session token"})
        return 1

    host_bin = os.environ.get("CYBERDECK_PASSWORDS_HOST_BIN", "/usr/bin/cyberdeck-passwords")
    if _in_flatpak():
        spawn = shutil.which("flatpak-spawn")
        if not spawn:
            write_message({"ok": False, "error": "flatpak-spawn is missing inside the sandbox"})
            return 1
        cmd = [spawn, "--host", host_bin, "native-host", origin]
    else:
        cmd = [host_bin, "native-host", origin]
    proc = subprocess.Popen(cmd, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr)
    return proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
