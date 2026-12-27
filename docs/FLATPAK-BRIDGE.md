# Flatpak browser bridge

Flatpak Brave, Chrome, and Chromium cannot execute a host native-messaging binary and cannot see the host Unix socket unless the sandbox receives an explicit override.

## What the installer does

1. Writes a native messaging manifest that points at `cyberdeck-passwords-flatpak-bridge`.
2. Runs `flatpak override --user --filesystem=xdg-run/cyberdeck-passwords:ro` for each installed browser.
3. The bridge checks the caller origin against the pinned extension ID list.
4. Inside the sandbox the bridge calls `flatpak-spawn --host /usr/bin/cyberdeck-passwords native-host <origin>`.
5. The host process authenticates to the daemon with the session token and the X25519 IPC handshake.

The design never binds `127.0.0.1` for browser traffic.

## CyberSurf

CyberSurf reads the same native messaging host name `org.cyberdeck.passwords`. Managed policy lives under `/etc/cybersurf/policies/managed/`.
