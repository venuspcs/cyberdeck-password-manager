# Architecture

Cyberdeck Password Manager keeps every secret on the local computer. The vault file uses KeePass KDBX 4 with Argon2id, AES-256 or ChaCha20, and authenticated headers.

## Processes

- `cyberdeck-passwords gui` opens the desktop app.
- `cyberdeck-passwords daemon` holds the unlocked vault, serves `org.freedesktop.secrets`, and listens on a 0600 Unix socket.
- `cyberdeck-passwords native-host` speaks Chrome native messaging and forwards requests over the encrypted IPC session.
- `cyberdeck-passwords flatpak-bridge` is the Flatpak-facing host. It pins the extension origin and uses `flatpak-spawn --host` so the sandbox never opens a TCP port.
- PAM unlock at login runs `pam_helper`, which sends the login password to the daemon over the same socket.

## IPC

Clients authenticate with a per-session token stored in `$XDG_RUNTIME_DIR/cyberdeck-passwords/session.token` (mode 0600). After the token check, both sides complete an X25519 handshake and encrypt frames with ChaCha20-Poly1305.

## LAN sync

Phone Edition sync uses mDNS plus a UDP discovery fallback, a QR or 6-digit PIN pairing offer, TLS 1.3, and a second ChaCha20-Poly1305 layer keyed from the PIN. Entry merge keeps a conflict copy when both sides change the same entry.

## Browser policy

Managed policy files disable built-in password saving in Brave, Chrome, Chromium, and CyberSurf so this app is the only password store.
