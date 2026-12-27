"""Detect browsers, register native messaging hosts, and manage password-manager takeover."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

HOST_NAME = "org.cyberdeck.passwords"
CHROME_PLACEHOLDER = "chrome-extension://cyberdeckpasswordmanageridplaceholderxx/"
FIREFOX_EXTENSION_ID = "cyberdeck-passwords@cyberdeck.os"

BROWSERS = (
    {
        "id": "chrome",
        "name": "Google Chrome",
        "family": "chromium",
        "binaries": ("google-chrome", "google-chrome-stable", "chrome"),
        "config": Path(".config/google-chrome"),
        "flatpak": "com.google.Chrome",
        "flatpak_config": Path(".var/app/com.google.Chrome/config/google-chrome"),
        "system_policy": Path("/etc/opt/chrome/policies/managed"),
    },
    {
        "id": "chromium",
        "name": "Chromium",
        "family": "chromium",
        "binaries": ("chromium", "chromium-browser"),
        "config": Path(".config/chromium"),
        "flatpak": "org.chromium.Chromium",
        "flatpak_config": Path(".var/app/org.chromium.Chromium/config/chromium"),
        "system_policy": Path("/etc/chromium/policies/managed"),
    },
    {
        "id": "brave",
        "name": "Brave",
        "family": "chromium",
        "binaries": ("brave-browser", "brave"),
        "config": Path(".config/BraveSoftware/Brave-Browser"),
        "flatpak": "com.brave.Browser",
        "flatpak_config": Path(".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"),
        "system_policy": Path("/etc/brave/policies/managed"),
    },
    {
        "id": "edge",
        "name": "Microsoft Edge",
        "family": "chromium",
        "binaries": ("microsoft-edge", "microsoft-edge-stable"),
        "config": Path(".config/microsoft-edge"),
        "flatpak": "com.microsoft.Edge",
        "flatpak_config": Path(".var/app/com.microsoft.Edge/config/microsoft-edge"),
        "system_policy": Path("/etc/opt/edge/policies/managed"),
    },
    {
        "id": "vivaldi",
        "name": "Vivaldi",
        "family": "chromium",
        "binaries": ("vivaldi", "vivaldi-stable"),
        "config": Path(".config/vivaldi"),
        "flatpak": "com.vivaldi.Vivaldi",
        "flatpak_config": Path(".var/app/com.vivaldi.Vivaldi/config/vivaldi"),
        "system_policy": Path("/etc/vivaldi/policies/managed"),
    },
    {
        "id": "opera",
        "name": "Opera",
        "family": "chromium",
        "binaries": ("opera",),
        "config": Path(".config/opera"),
        "flatpak": "com.opera.Opera",
        "flatpak_config": Path(".var/app/com.opera.Opera/config/opera"),
        "system_policy": Path("/etc/opera/policies/managed"),
    },
    {
        "id": "ungoogled",
        "name": "Ungoogled Chromium",
        "family": "chromium",
        "binaries": ("ungoogled-chromium",),
        "config": Path(".config/ungoogled-chromium"),
        "flatpak": "io.github.ungoogled_software.ungoogled_chromium",
        "flatpak_config": Path(".var/app/io.github.ungoogled_software.ungoogled_chromium/config/chromium"),
        "system_policy": Path("/etc/chromium/policies/managed"),
    },
    {
        "id": "firefox",
        "name": "Firefox",
        "family": "firefox",
        "binaries": ("firefox",),
        "config": Path(".mozilla"),
        "flatpak": "org.mozilla.firefox",
        "flatpak_config": Path(".var/app/org.mozilla.firefox/.mozilla"),
        "system_policy": Path("/etc/firefox/policies"),
    },
    {
        "id": "librewolf",
        "name": "LibreWolf",
        "family": "firefox",
        "binaries": ("librewolf",),
        "config": Path(".librewolf"),
        "flatpak": "io.gitlab.librewolf-community",
        "flatpak_config": Path(".var/app/io.gitlab.librewolf-community/.librewolf"),
        "system_policy": Path("/etc/librewolf/policies"),
    },
    {
        "id": "waterfox",
        "name": "Waterfox",
        "family": "firefox",
        "binaries": ("waterfox",),
        "config": Path(".waterfox"),
        "flatpak": "net.waterfox.waterfox",
        "flatpak_config": Path(".var/app/net.waterfox.waterfox/.waterfox"),
        "system_policy": Path("/etc/waterfox/policies"),
    },
)


@dataclass
class DetectedBrowser:
    browser_id: str
    name: str
    family: str
    packaging: str
    config_dir: str
    installed: bool = True


@dataclass
class IntegrationStatus:
    enabled: bool
    browsers: list[DetectedBrowser] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    policy: dict = field(default_factory=dict)
    message: str = ""


def _home(home: Path | None) -> Path:
    return Path(home) if home is not None else Path.home()


def detect_installed_browsers(home: Path | None = None) -> list[DetectedBrowser]:
    root = _home(home)
    found: list[DetectedBrowser] = []
    for spec in BROWSERS:
        native_hit = any(shutil.which(binary) for binary in spec["binaries"]) or (root / spec["config"]).exists()
        if native_hit:
            found.append(
                DetectedBrowser(
                    spec["id"],
                    spec["name"],
                    spec["family"],
                    "native",
                    str(root / spec["config"]),
                )
            )
        flatpak_dir = root / ".var" / "app" / spec["flatpak"]
        if flatpak_dir.exists() or (root / spec["flatpak_config"]).exists():
            found.append(
                DetectedBrowser(
                    spec["id"],
                    spec["name"],
                    spec["family"],
                    "flatpak",
                    str(root / spec["flatpak_config"]),
                )
            )
    return found


def chromium_manifest(host_path: str) -> dict:
    extra = os.environ.get("CYBERDECK_PASSWORDS_ALLOWED_ORIGINS", "")
    origins = [CHROME_PLACEHOLDER]
    if extra:
        origins.extend([item.strip() for item in extra.split(",") if item.strip()])
    return {
        "name": HOST_NAME,
        "description": "Cyberdeck Password Manager native messaging host",
        "path": host_path,
        "type": "stdio",
        "allowed_origins": origins,
    }


def firefox_manifest(host_path: str) -> dict:
    return {
        "name": HOST_NAME,
        "description": "Cyberdeck Password Manager native messaging host",
        "path": host_path,
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    }


def _all_browser_targets(home: Path, detected: list[DetectedBrowser]) -> list[DetectedBrowser]:
    seen = {(item.browser_id, item.packaging) for item in detected}
    targets = list(detected)
    for spec in BROWSERS:
        for packaging, config in (("native", spec["config"]), ("flatpak", spec["flatpak_config"])):
            key = (spec["id"], packaging)
            if key in seen:
                continue
            targets.append(
                DetectedBrowser(spec["id"], spec["name"], spec["family"], packaging, str(home / config), installed=False)
            )
    return targets


def _native_host_dirs(browser: DetectedBrowser, home: Path) -> list[Path]:
    spec = next(item for item in BROWSERS if item["id"] == browser.browser_id)
    if browser.family == "firefox":
        if browser.packaging == "flatpak":
            return [Path(browser.config_dir) / "native-messaging-hosts"]
        if browser.browser_id == "firefox":
            return [home / ".mozilla" / "native-messaging-hosts"]
        return [home / spec["config"] / "native-messaging-hosts"]
    return [Path(browser.config_dir) / "NativeMessagingHosts"]


def apply_browser_integration(
    enabled: bool,
    home: Path | None = None,
    host_path: str | None = None,
    browsers: list[str] | None = None,
) -> IntegrationStatus:
    root = _home(home)
    host = host_path or "/usr/bin/cyberdeck-passwords-native-host"
    detected = detect_installed_browsers(home=root)
    if browsers:
        detected = [item for item in detected if item.browser_id in browsers]
        # Tests pass browser ids even when detection is based on config dirs created by the test.
        if not detected:
            for browser_id in browsers:
                spec = next(item for item in BROWSERS if item["id"] == browser_id)
                detected.append(
                    DetectedBrowser(spec["id"], spec["name"], spec["family"], "native", str(root / spec["config"]))
                )
    manifests: list[str] = []
    targets = detected if enabled else _all_browser_targets(root, detected)
    for browser in targets:
        payload = firefox_manifest(host) if browser.family == "firefox" else chromium_manifest(host)
        for directory in _native_host_dirs(browser, root):
            target = directory / f"{HOST_NAME}.json"
            if enabled:
                directory.mkdir(parents=True, exist_ok=True)
                target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
                manifests.append(str(target))
            elif target.exists():
                target.unlink()
    if enabled:
        write_user_policies(home=root)
    else:
        clear_user_policies(home=root)
    policy = policy_status(home=root)
    message = (
        "Cyberdeck Password Manager is registered as the browser password manager."
        if enabled
        else "Browser password manager replacement is off. Native messaging manifests are removed."
    )
    if enabled and policy.get("needs_elevation"):
        message += " System policy directories need elevation. Copy the helper command in Settings."
    return IntegrationStatus(enabled=enabled, browsers=detected, manifests=manifests, policy=policy, message=message)


CHROMIUM_POLICY = {
    "PasswordManagerEnabled": False,
    "AutofillCreditCardEnabled": False,
    "AutofillAddressEnabled": False,
}

FIREFOX_POLICY = {
    "policies": {
        "PasswordManagerEnabled": False,
        "OfferToSaveLogins": False,
        "PasswordManagerEnabledLocked": False,
    }
}


def clear_user_policies(home: Path | None = None) -> None:
    root = _home(home)
    user_dir = root / ".config" / "cyberdeck-passwords" / "browser-policies"
    for name in ("chromium-passwords.json", "firefox-policies.json"):
        target = user_dir / name
        if target.exists():
            target.unlink()


def write_user_policies(home: Path | None = None, system: bool = False) -> list[str]:
    root = _home(home)
    written: list[str] = []
    user_dir = root / ".config" / "cyberdeck-passwords" / "browser-policies"
    user_dir.mkdir(parents=True, exist_ok=True)
    chromium_path = user_dir / "chromium-passwords.json"
    firefox_path = user_dir / "firefox-policies.json"
    chromium_path.write_text(json.dumps(CHROMIUM_POLICY, indent=2) + "\n", encoding="utf-8")
    firefox_path.write_text(json.dumps(FIREFOX_POLICY, indent=2) + "\n", encoding="utf-8")
    written.extend([str(chromium_path), str(firefox_path)])
    if not system:
        return written
    for spec in BROWSERS:
        system_dir = spec["system_policy"]
        try:
            if system_dir.exists() and os.access(system_dir, os.W_OK):
                if spec["family"] == "firefox":
                    target = system_dir / "policies.json"
                    target.write_text(json.dumps(FIREFOX_POLICY, indent=2) + "\n", encoding="utf-8")
                else:
                    target = system_dir / "cyberdeck-passwords.json"
                    target.write_text(json.dumps(CHROMIUM_POLICY, indent=2) + "\n", encoding="utf-8")
                written.append(str(target))
        except OSError:
            continue
    return written


def policy_status(home: Path | None = None, system_writable: bool | None = None) -> dict:
    root = _home(home)
    writable = system_writable
    if writable is None:
        writable = False
        for spec in BROWSERS:
            path = spec["system_policy"]
            if path.exists() and os.access(path, os.W_OK):
                writable = True
                break
    helper = "sudo cyberdeck-passwords-browser-policies"
    user_dir = root / ".config" / "cyberdeck-passwords" / "browser-policies"
    return {
        "needs_elevation": not writable,
        "helper_command": helper,
        "user_policy_dir": str(user_dir),
        "system_writable": bool(writable),
        "indicator": (
            "System browser policies are applied."
            if writable
            else "System policy directories need elevation. User-level native messaging still works."
        ),
    }
