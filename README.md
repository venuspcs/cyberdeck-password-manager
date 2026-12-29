# Cyberdeck Password Manager

**[Help me keep this free - Sponsor Now](https://github.com/sponsors/venuspcs)**

Cyberdeck Password Manager is the offline-first password manager for Cyberdeck OS. It replaces KWallet and browser password managers with a local KeePass KDBX 4 vault, a freedesktop Secret Service daemon, a Manifest V3 browser extension, and local-network sync. It uses no cloud account and no telemetry.

I'm a disabled Navy vet who builds free, offline-first tools.

This repository stays private until Richard approves a public release. Do not publish packages or a web build before that approval.

## Features

- **KDBX 4 vault.** Argon2id key derivation, AES-256 or ChaCha20, authenticated headers, auto-lock, and clipboard auto-clear. KeePassXC opens vaults this app writes.
- **Credential types.** Logins, TOTP/2FA, passkeys, payment cards, notes, Wi-Fi and system secrets, SSH keys, custom fields, tags, and folders.
- **Search, health, generator.** Weak and reused password audit plus a password and passphrase generator.
- **Importers.** Import Directly from Chrome/Firefox and other Chromium or Firefox-family browsers, including native, Flatpak, and Snap profiles. CSV export remains a fallback. Also imports Bitwarden JSON/CSV, 1Password CSV/1PIF/JSON, KeePass KDBX, and payment card exports from Google, Apple, Bitwarden, and 1Password.
- **Secret Service.** The daemon implements `org.freedesktop.secrets` so desktop apps and Wi-Fi secrets use this vault instead of KWallet.
- **PAM unlock.** A login helper unlocks the vault when the login password matches.
- **Browsers.** Manifest V3 extensions for Chromium browsers and Firefox, with autofill, capture, TOTP copy, and a generator. Settings can replace the default browser password manager when those browsers are installed.
- **Flatpak bridge.** Flatpak browsers talk to the host daemon through an authenticated Unix-socket bridge. The design opens no unauthenticated localhost port.
- **LAN sync.** PC-to-phone sync uses mDNS or local discovery, QR or 6-digit PIN pairing, TLS 1.3, and entry-level merge.

## Install

```sh
sudo apt install ./cyberdeck-password-manager_1.0.0_amd64.deb
cyberdeck-passwords-setup
```

On arm64 Cyberdeck OS hardware, install `cyberdeck-password-manager_1.0.0_arm64.deb`.

Open **Cyberdeck Password Manager** from the application menu, or run `cyberdeck-passwords gui`.

## Develop

```sh
python3 -m pip install -r requirements.txt
python3 -m pytest -q
python3 -m cyberdeck_passwords gui
```

## Why it's free

Cyberdeck Password Manager is free for everyone. Read why here: [Why It's Free!](https://www.veteranprepper.org/p/why-its-free.html)

Website: https://www.veteranprepper.org
