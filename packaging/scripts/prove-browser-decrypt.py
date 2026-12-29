#!/usr/bin/env python3
"""Create Chrome and Firefox test profiles with known logins and prove decryption."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cyberdeck_passwords.vault.browser_profiles import (  # noqa: E402
    BrowserProfile,
    discover_browser_profiles,
    import_from_profile,
)
from cyberdeck_passwords.vault.chromium_crypto import (  # noqa: E402
    encrypt_chromium_secret,
    lookup_safe_storage_key,
)
from cyberdeck_passwords.vault.firefox_nss import encrypt_firefox_secret, init_nss_profile  # noqa: E402

CHROME_PASSWORD = "cedar-lantern"
FIREFOX_PASSWORD = "weak-not-used"
FIREFOX_USER = "alex.navy"


def write_chrome_profile(profile: Path) -> None:
    profile.mkdir(parents=True, exist_ok=True)
    login_db = profile / "Login Data"
    if login_db.exists():
        login_db.unlink()
    key = lookup_safe_storage_key("chrome")
    version = "v11" if key else "v10"
    conn = sqlite3.connect(login_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        (
            "https://mail.example",
            "alex",
            encrypt_chromium_secret(CHROME_PASSWORD, version=version, key=key),
            "https://mail.example",
        ),
    )
    conn.commit()
    conn.close()
    (profile / "Preferences").write_text("{}", encoding="utf-8")


def write_firefox_profile(profile: Path) -> None:
    init_nss_profile(profile, password="")
    username = encrypt_firefox_secret(profile, FIREFOX_USER)
    password = encrypt_firefox_secret(profile, FIREFOX_PASSWORD)
    (profile / "logins.json").write_text(
        json.dumps(
            {
                "logins": [
                    {
                        "hostname": "https://bank.example",
                        "encryptedUsername": username,
                        "encryptedPassword": password,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def prove(home: Path) -> None:
    chrome = home / ".config" / "google-chrome" / "Default"
    firefox = home / ".mozilla" / "firefox" / "cdpw.default-release"
    write_chrome_profile(chrome)
    write_firefox_profile(firefox)
    found = discover_browser_profiles(home=home)
    chrome_hit = next(item for item in found if item.browser_id == "chrome")
    firefox_hit = next(item for item in found if item.browser_id == "firefox")
    chrome_result = import_from_profile(chrome_hit)
    firefox_result = import_from_profile(firefox_hit)
    if not chrome_result.logins or chrome_result.logins[0].password != CHROME_PASSWORD:
        raise SystemExit("Chrome profile decryption failed")
    if (
        not firefox_result.logins
        or firefox_result.logins[0].username != FIREFOX_USER
        or firefox_result.logins[0].password != FIREFOX_PASSWORD
    ):
        raise SystemExit("Firefox profile decryption failed")
    print(
        json.dumps(
            {
                "ok": True,
                "chrome_profile": chrome_hit.profile_path,
                "firefox_profile": firefox_hit.profile_path,
                "chrome_entries": chrome_hit.entry_count,
                "firefox_entries": firefox_hit.entry_count,
            }
        )
    )


def prove_existing(home: Path) -> None:
    found = discover_browser_profiles(home=home)
    chrome_hit = next((item for item in found if item.browser_id == "chrome"), None)
    firefox_hit = next((item for item in found if item.family == "firefox"), None)
    if chrome_hit is None or firefox_hit is None:
        raise SystemExit("Chrome and Firefox profiles were not both discovered")
    chrome_result = import_from_profile(chrome_hit)
    firefox_result = import_from_profile(firefox_hit)
    if not chrome_result.logins or chrome_result.logins[0].password != CHROME_PASSWORD:
        raise SystemExit("Chrome profile decryption failed")
    if not firefox_result.logins or firefox_result.logins[0].password != FIREFOX_PASSWORD:
        raise SystemExit("Firefox profile decryption failed")
    print(
        json.dumps(
            {
                "ok": True,
                "chrome_profile": chrome_hit.profile_path,
                "firefox_profile": firefox_hit.profile_path,
                "chrome_logins": len(chrome_result.logins),
                "firefox_logins": len(firefox_result.logins),
            }
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--home", required=True)
    parser.add_argument("--existing", action="store_true")
    args = parser.parse_args()
    home = Path(args.home)
    home.mkdir(parents=True, exist_ok=True)
    if args.existing:
        prove_existing(home)
    else:
        prove(home)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
