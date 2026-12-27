# Security audit

Audit date: 27 December 2026. Scope: vault crypto, KDF, IPC, Flatpak boundary, memory and clipboard hygiene, browser extension permissions, and dependencies.

This audit records findings and the mitigations that ship in 1.0.0. A public release still waits for Richard's approval.

## Crypto primitives

| Area | Choice | Notes |
| --- | --- | --- |
| Vault format | KDBX 4.1 | Interoperable with KeePassXC. Authenticated outer header (SHA-256 + HMAC-SHA-256) and HMAC block stream. |
| KDF | Argon2id | Default 64 MiB, 3 iterations, parallelism 4, version 0x13. Reader also accepts Argon2d and AES-KDF for import. |
| Cipher | ChaCha20 (write default) or AES-256-CBC | KeePass uses unauthenticated ChaCha20 plus the HMAC block stream (encrypt-then-MAC). |
| Inner protection | ChaCha20 stream | Protects password fields inside the XML. |
| IPC | X25519 + HKDF-SHA-256 + ChaCha20-Poly1305 | Per-session token plus handshake. Nonces are counters. |
| LAN sync | TLS 1.3 plus ChaCha20-Poly1305 | PIN proof uses HMAC-SHA-256. Certificate fingerprint is in the QR offer. |

ChaCha20 keystream matches the RFC 8439 test vector. Wrong vault passwords fail HMAC verification.

## Findings and mitigations

### 1. Secret Service sessions use the `plain` algorithm

**Risk:** A local process on the session bus can read secrets after the vault unlocks.

**Mitigation:** The session bus is already limited to the local user. The daemon still requires an unlocked vault. DH session encryption remains a follow-up hardening item before a public release if a multi-user threat model matters.

### 2. PAM unlock uses the login password

**Risk:** The vault unlocks only when the master password matches the login password.

**Mitigation:** The helper fails closed and never blocks login. Users who want a distinct master password unlock in the GUI.

### 3. Flatpak browsers are sandboxed

**Risk:** A naive localhost HTTP bridge would be reachable by any local process.

**Mitigation:** The Flatpak bridge uses origin pinning, `flatpak-spawn --host`, a 0700 runtime directory, a 0600 Unix socket, and a 0600 session token. No TCP port is opened for browser IPC.

### 4. Native messaging origin pinning

**Risk:** Another extension could launch the host.

**Mitigation:** The host checks `argv[1]` against the pinned origin list. The placeholder ID in the development manifest must be replaced with the signed extension ID before store publication.

### 5. Clipboard and memory

**Risk:** Copied passwords linger, and CPython cannot guarantee full zeroization.

**Mitigation:** Clipboard auto-clear defaults to 15 seconds. Secret buffers use `bytearray` overwrite and best-effort `mlock`. Auto-lock clears the in-memory vault handle.

### 6. LAN sync bind address

**Risk:** The sync server listens on the LAN.

**Mitigation:** Pairing requires the current PIN and certificate fingerprint. Vault payloads travel inside TLS 1.3 and a second AEAD layer keyed from the PIN. Sync stays off until the user starts pairing.

### 7. Extension permissions

**Risk:** Host permissions cover `http://*/*` and `https://*/*` so autofill works on login pages.

**Mitigation:** Manifest V3, CSP `script-src 'self'`, no remote code, native messaging only to the pinned host. Managed policy disables the browser's own password store.

### 8. Dependencies

Runtime crypto uses `cryptography`, `argon2-cffi`, and `PyNaCl`. GTK, D-Bus, and KeePassXC are distribution packages. No telemetry SDK is present.

## Residual work before public release

- Replace the development extension ID with the signed ID and pin it in every native messaging manifest.
- Add Secret Service `dh-ietf1024-sha256-aes128-cbc-pkcs7` sessions for clients that refuse `plain`.
- Commission an external review of the KDBX writer against KeePass 2.x and KeePassXC on arm64 hardware.
- Wait for Richard's publish approval. Do not upload packages or open a public store listing before that approval.

## Why it's free

This project is free. Read why here: [Why It's Free!](https://www.veteranprepper.org/p/why-its-free.html)
