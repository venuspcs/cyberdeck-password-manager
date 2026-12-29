# Cyberdeck Password Manager

<p align="center">
  <a href="https://github.com/sponsors/venuspcs"><img src="https://img.shields.io/badge/Help%20me%20keep%20this%20free%20-%20Sponsor%20Now-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Help me keep this free - Sponsor Now"></a>
</p>

**[Help me keep this free - Sponsor Now](https://github.com/sponsors/venuspcs)**

Cyberdeck Password Manager is the offline-first password manager for Cyberdeck OS. It replaces KWallet and browser password managers with a local KeePass KDBX 4 vault, a freedesktop Secret Service daemon, a Manifest V3 browser extension, and local-network sync. It uses no cloud account and no telemetry.

I'm a disabled Navy vet who builds free, offline-first tools.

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

Cyberdeck Password Manager 1.0.0 installs on Linux (x86_64 and ARM64). Download the files from the [Cyberdeck Password Manager 1.0.0 release](https://github.com/venuspcs/cyberdeck-password-manager/releases/tag/v1.0.0).

### Flatpak bundle

On amd64 / x86_64:

```sh
curl -LO https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/org.cyberdeck.PasswordManager.flatpak
flatpak install --user ./org.cyberdeck.PasswordManager.flatpak
flatpak run org.cyberdeck.PasswordManager
```

On arm64 / aarch64:

```sh
curl -LO https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/org.cyberdeck.PasswordManager-aarch64.flatpak
flatpak install --user ./org.cyberdeck.PasswordManager-aarch64.flatpak
flatpak run org.cyberdeck.PasswordManager
```

The Flatpak uses the GNOME 50 runtime. Flatpak offers to install it from Flathub when it is missing.

### Debian packages

On amd64:

```sh
curl -LO https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/cyberdeck-password-manager_1.0.0_amd64.deb
sudo apt install ./cyberdeck-password-manager_1.0.0_amd64.deb
cyberdeck-passwords-setup
```

On arm64:

```sh
curl -LO https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/cyberdeck-password-manager_1.0.0_arm64.deb
sudo apt install ./cyberdeck-password-manager_1.0.0_arm64.deb
cyberdeck-passwords-setup
```

Open **Cyberdeck Password Manager** from the application menu, or run `cyberdeck-passwords gui`.

### Checksums (SHA-256)

| File | SHA-256 |
| --- | --- |
| [org.cyberdeck.PasswordManager.flatpak](https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/org.cyberdeck.PasswordManager.flatpak) (x86_64) | `1b0b229daa27c2cce6c2e1a5f3377cc62e6e0521a8873c6339c7c51edea92ecb` |
| [org.cyberdeck.PasswordManager-aarch64.flatpak](https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/org.cyberdeck.PasswordManager-aarch64.flatpak) (aarch64) | `87a32fa14d9857cb495f4e2f153a07bd1f9c2bfd6874d9d8b5e3c518c819c627` |
| [cyberdeck-password-manager_1.0.0_amd64.deb](https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/cyberdeck-password-manager_1.0.0_amd64.deb) | `d653ee843e8fa98b30cc18ec4eb755f36d087b30aa11b397aef80e3160d47277` |
| [cyberdeck-password-manager_1.0.0_arm64.deb](https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/cyberdeck-password-manager_1.0.0_arm64.deb) | `630f3b78f79250275acde5d460d588c9560f3d68819dbdd6969122ea6bf1798f` |

Download [SHA256SUMS](https://github.com/venuspcs/cyberdeck-password-manager/releases/download/v1.0.0/SHA256SUMS) and run `sha256sum -c SHA256SUMS` in the download folder to check every file.

## Develop

```sh
python3 -m pip install -r requirements.txt
python3 -m pytest -q
python3 -m cyberdeck_passwords gui
```

## Why it's free

Cyberdeck Password Manager is free for everyone. Read why here: [Why It's Free!](https://www.veteranprepper.org/p/why-its-free.html)

Website: https://www.veteranprepper.org
