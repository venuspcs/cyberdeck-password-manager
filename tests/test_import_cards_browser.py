from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cyberdeck_passwords.browser_integration import (
    apply_browser_integration,
    detect_installed_browsers,
    policy_status,
    write_user_policies,
)
from cyberdeck_passwords.gui.theme import theme_toggle_label, theme_toggle_tooltip
from cyberdeck_passwords.vault.browser_profiles import discover_browser_profiles, import_from_profile
from cyberdeck_passwords.vault.cards import card_from_entry, entry_from_card, mask_card_number
from cyberdeck_passwords.vault.importers import (
    import_1password_1pif,
    import_1password_csv,
    import_1password_json,
    import_apple_csv,
    import_bitwarden_json,
    import_chrome_csv,
    import_firefox_csv,
    import_google_payments,
    import_google_payments_csv,
    import_path,
)
from cyberdeck_passwords.vault.kdbx import dumps_kdbx, loads_kdbx, Database, Group, _new_uuid
from cyberdeck_passwords.vault.store import Vault


FIREFOX_CSV = (
    "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n"
    "https://mail.example,alex,cedar-lantern,,https://mail.example,{guid},1,2,3\n"
)

CHROME_CSV = "name,url,username,password\nMail,https://mail.example,alex,cedar-lantern\n"

BITWARDEN_CARD_JSON = json.dumps(
    {
        "items": [
            {
                "name": "Navy Visa",
                "type": 3,
                "notes": "Primary card",
                "card": {
                    "cardholderName": "Alex Navy",
                    "brand": "Visa",
                    "number": "4111111111111111",
                    "expMonth": "12",
                    "expYear": "2029",
                    "code": "123",
                },
            }
        ]
    }
)

GOOGLE_PAY_JSON = json.dumps(
    {
        "paymentMethods": [
            {
                "nickname": "Travel card",
                "name": "Alex Navy",
                "cardNumber": "5555555555554444",
                "expiryMonth": 8,
                "expiryYear": 2028,
                "cvv": "321",
                "billingAddress": "1 Harbor Way",
                "brand": "Mastercard",
            }
        ]
    }
)

APPLE_CSV = (
    "Title,Username,Password,URL,OTPAuth,Notes,Type,Cardholder,Number,Expiration,CVV\n"
    "Mail,alex,cedar-lantern,https://mail.example,,,login,,,,\n"
    "Apple Card,,,,,Wallet card,payment,Alex Navy,378282246310005,04/2030,1234\n"
)

ONEPASSWORD_CARD_CSV = (
    "Title,Username,Password,URL,Notes,Type,cardholder name,number,expiry,cvv\n"
    "Sapphire,, ,,,Credit Card,Alex Navy,4111111111111111,11/2027,999\n"
)


def test_theme_toggle_label_states_destination_mode():
    assert theme_toggle_label("light") == "Dark Mode"
    assert theme_toggle_label("dark") == "Light Mode"
    assert "Dark Mode" in theme_toggle_tooltip("light")
    assert "Light Mode" in theme_toggle_tooltip("dark")


def test_firefox_and_chrome_csv_importers():
    firefox = import_firefox_csv(FIREFOX_CSV)
    assert firefox[0].username == "alex"
    assert firefox[0].password == "cedar-lantern"
    chrome = import_chrome_csv(CHROME_CSV)
    assert chrome[0].url.endswith("mail.example")


def test_payment_card_mask_and_kdbx_roundtrip(fast_kdf):
    assert mask_card_number("4111111111111111") == "•••• •••• •••• 1111"
    entry = entry_from_card(
        nickname="Navy Visa",
        cardholder="Alex Navy",
        number="4111111111111111",
        exp_month="12",
        exp_year="2029",
        cvv="123",
        brand="Visa",
        billing_address="1 Harbor Way",
        notes="Primary card",
    )
    assert entry.entry_type == "card"
    assert entry.custom_protected.get("CardNumber") is True
    assert entry.custom_protected.get("CVV") is True
    db = Database(kdf=fast_kdf)
    db.root = Group(uuid=_new_uuid(), name="Root")
    db.root.entries.append(entry)
    loaded = loads_kdbx(dumps_kdbx(db, "card-pass"), "card-pass")
    card = card_from_entry(loaded.root.entries[0])
    assert card["number"] == "4111111111111111"
    assert card["cvv"] == "123"
    assert card["cardholder"] == "Alex Navy"


def test_bitwarden_google_apple_and_1password_cards(tmp_path):
    cards = [e for e in import_bitwarden_json(BITWARDEN_CARD_JSON) if e.entry_type == "card"]
    assert cards[0].title == "Navy Visa"
    assert card_from_entry(cards[0])["number"].endswith("1111")

    google = import_google_payments(GOOGLE_PAY_JSON)
    assert google[0].entry_type == "card"
    assert card_from_entry(google[0])["brand"] == "Mastercard"

    apple_path = tmp_path / "apple.csv"
    apple_path.write_text(APPLE_CSV, encoding="utf-8")
    apple = import_path(str(apple_path))
    assert any(e.entry_type == "login" for e in apple.logins)
    assert any(e.entry_type == "card" for e in apple.cards)

    op_cards = [e for e in import_1password_csv(ONEPASSWORD_CARD_CSV) if e.entry_type == "card"]
    assert op_cards[0].title == "Sapphire"

    mixed = (
        "Title,Username,Password,URL,Notes,Type,cardholder name,number,expiry,cvv\n"
        "Mail,alex,secret,https://mail.example,,Login,,,,\n"
        "Sapphire,,,,,Credit Card,Alex Navy,4111111111111111,11/2027,999\n"
    )
    mixed_entries = import_1password_csv(mixed)
    assert any(e.entry_type == "login" and e.username == "alex" for e in mixed_entries)
    assert any(e.entry_type == "card" and e.title == "Sapphire" for e in mixed_entries)

    google_csv = import_google_payments_csv(
        "nickname,name,card_number,expiration_month,expiration_year,cvv,brand\n"
        "Travel,Alex Navy,5555555555554444,8,2028,321,Mastercard\n"
    )
    assert card_from_entry(google_csv[0])["number"].endswith("4444")

    pif = import_1password_1pif(
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        '{"title":"Mail","typeName":"webforms.WebForm","location":"https://mail.example",'
        '"secureContents":{"fields":[{"designation":"username","value":"alex"},'
        '{"designation":"password","value":"secret"}],"password":"secret"}}\n'
        "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        '{"title":"Sapphire","typeName":"wallet.financial.CreditCard",'
        '"secureContents":{"cardholder":"Alex Navy","ccnum":"4111111111111111",'
        '"cvv":"999","expiry_mm":"11","expiry_yy":"2027"}}\n'
    )
    assert pif.logins[0].username == "alex"
    assert pif.cards[0].title == "Sapphire"

    op_json = import_1password_json(
        json.dumps(
            {
                "accounts": [
                    {
                        "vaults": [
                            {
                                "items": [
                                    {
                                        "title": "Mail",
                                        "category": "LOGIN",
                                        "loginFields": [
                                            {"designation": "username", "value": "alex"},
                                            {"designation": "password", "value": "secret"},
                                        ],
                                        "urls": [{"href": "https://mail.example"}],
                                    },
                                    {
                                        "title": "Travel card",
                                        "category": "CREDIT_CARD",
                                        "fields": [
                                            {"id": "cardholder", "value": "Alex Navy"},
                                            {"id": "ccnum", "value": "5555555555554444"},
                                            {"id": "cvv", "value": "321"},
                                        ],
                                    },
                                ]
                            }
                        ]
                    }
                ]
            }
        )
    )
    assert op_json.logins[0].url.endswith("mail.example")
    assert op_json.cards[0].title == "Travel card"


def test_import_path_autodetects_firefox_csv_and_generic_card_csv(tmp_path):
    firefox_path = tmp_path / "firefox.csv"
    firefox_path.write_text(FIREFOX_CSV, encoding="utf-8")
    result = import_path(str(firefox_path))
    assert result.source == "firefox-csv"
    assert result.logins[0].username == "alex"

    card_path = tmp_path / "cards.csv"
    card_path.write_text(
        "nickname,cardholder,number,exp_month,exp_year,cvv,brand,billing_address,notes\n"
        "Cash,Alex Navy,4111111111111111,01,2031,111,Visa,1 Harbor Way,Backup\n",
        encoding="utf-8",
    )
    cards = import_path(str(card_path))
    assert cards.cards[0].title == "Cash"
    assert cards.logins == []


def test_discover_and_import_browser_profiles(tmp_path):
    home = tmp_path / "home"
    chrome_profile = home / ".config" / "google-chrome" / "Default"
    chrome_profile.mkdir(parents=True)
    login_db = chrome_profile / "Login Data"
    conn = sqlite3.connect(login_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://mail.example", "alex", b"cedar-lantern", "https://mail.example"),
    )
    conn.commit()
    conn.close()
    web_db = chrome_profile / "Web Data"
    conn = sqlite3.connect(web_db)
    conn.execute(
        "CREATE TABLE credit_cards (name_on_card TEXT, expiration_month INTEGER, expiration_year INTEGER, "
        "card_number_encrypted BLOB, nickname TEXT, billing_address_id TEXT)"
    )
    conn.execute(
        "INSERT INTO credit_cards VALUES (?, ?, ?, ?, ?, ?)",
        ("Alex Navy", 12, 2029, b"4111111111111111", "Navy Visa", ""),
    )
    conn.commit()
    conn.close()

    firefox_profile = home / ".mozilla" / "firefox" / "abcd.default-release"
    firefox_profile.mkdir(parents=True)
    (firefox_profile / "logins.json").write_text(
        json.dumps(
            {
                "logins": [
                    {
                        "hostname": "https://bank.example",
                        "username": "alex.navy",
                        "password": "weak-not-used",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (firefox_profile / "key4.db").write_bytes(b"sqlite")

    found = discover_browser_profiles(home=home)
    families = {item.family for item in found}
    assert "chromium" in families
    assert "firefox" in families

    chrome_hit = next(item for item in found if item.browser_id == "chrome")
    chrome_import = import_from_profile(chrome_hit)
    assert chrome_import.logins[0].password == "cedar-lantern"
    assert chrome_import.cards[0].title == "Navy Visa"

    firefox_hit = next(item for item in found if item.browser_id == "firefox")
    firefox_import = import_from_profile(firefox_hit)
    assert firefox_import.logins[0].username == "alex.navy"


def test_encrypted_chromium_profile_returns_csv_guidance(tmp_path):
    profile = tmp_path / "Default"
    profile.mkdir()
    login_db = profile / "Login Data"
    conn = sqlite3.connect(login_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://mail.example", "alex", b"v10encrypted", "https://mail.example"),
    )
    conn.commit()
    conn.close()
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(
        BrowserProfile(
            browser_id="chrome",
            family="chromium",
            name="Google Chrome",
            profile_path=str(profile),
            packaging="native",
        )
    )
    assert result.logins == []
    assert "CSV" in result.guidance
    assert "Browse" in result.guidance


def test_vault_stores_payment_cards_in_dedicated_group(vault_path, fast_kdf):
    vault = Vault(vault_path, auto_lock_seconds=0)
    vault.create("master-pass", kdf=fast_kdf)
    card = entry_from_card(nickname="Navy Visa", cardholder="Alex Navy", number="4111111111111111")
    vault.add_entry(card, folder="Payment Cards")
    found = vault.search("navy", entry_type="card")
    assert found[0].group_path == "Payment Cards"
    assert "Payment Cards" in vault.folders()


def test_browser_detection_native_and_flatpak(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".config" / "BraveSoftware" / "Brave-Browser").mkdir(parents=True)
    (home / ".mozilla" / "firefox").mkdir(parents=True)
    (home / ".var" / "app" / "org.mozilla.firefox").mkdir(parents=True)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    chrome = bindir / "google-chrome"
    chrome.write_text("#!/bin/sh\n", encoding="utf-8")
    chrome.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir))
    detected = detect_installed_browsers(home=home)
    ids = {item.browser_id for item in detected}
    assert "chrome" in ids
    assert "brave" in ids
    assert "firefox" in ids
    assert any(item.packaging == "flatpak" and item.browser_id == "firefox" for item in detected)


def test_enable_browser_integration_writes_and_removes_native_hosts(tmp_path):
    home = tmp_path / "home"
    (home / ".config" / "google-chrome").mkdir(parents=True)
    (home / ".mozilla").mkdir(parents=True)
    host_bin = tmp_path / "cyberdeck-passwords-native-host"
    host_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    status = apply_browser_integration(True, home=home, host_path=str(host_bin), browsers=["chrome", "firefox"])
    chrome_manifest = home / ".config" / "google-chrome" / "NativeMessagingHosts" / "org.cyberdeck.passwords.json"
    firefox_manifest = home / ".mozilla" / "native-messaging-hosts" / "org.cyberdeck.passwords.json"
    assert chrome_manifest.exists()
    assert firefox_manifest.exists()
    chrome_data = json.loads(chrome_manifest.read_text(encoding="utf-8"))
    firefox_data = json.loads(firefox_manifest.read_text(encoding="utf-8"))
    assert "allowed_origins" in chrome_data
    assert "allowed_extensions" in firefox_data
    assert status.enabled is True
    apply_browser_integration(False, home=home, host_path=str(host_bin), browsers=["chrome", "firefox"])
    assert not chrome_manifest.exists()
    assert not firefox_manifest.exists()
    policy_dir = home / ".config" / "cyberdeck-passwords" / "browser-policies"
    assert not (policy_dir / "chromium-passwords.json").exists()


def test_user_policy_helper_and_status(tmp_path):
    home = tmp_path / "home"
    written = write_user_policies(home=home)
    assert written
    status = policy_status(home=home, system_writable=False)
    assert status["needs_elevation"] is True
    assert "sudo" in status["helper_command"]
    assert any("policies" in path for path in written)
