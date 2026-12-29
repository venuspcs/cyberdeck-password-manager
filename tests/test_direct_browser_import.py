from __future__ import annotations

import base64
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from cyberdeck_passwords.vault.browser_profiles import (
    discover_browser_profiles,
    import_from_profile,
    import_selected_profiles,
    list_import_profiles,
)
from cyberdeck_passwords.vault.cards import card_from_entry
from cyberdeck_passwords.vault.chromium_crypto import decrypt_chromium_secret, encrypt_chromium_secret
from cyberdeck_passwords.vault.firefox_nss import decrypt_firefox_secret, encrypt_firefox_secret, init_nss_profile
from cyberdeck_passwords.vault.kdbx import Entry, _new_uuid
from cyberdeck_passwords.vault.store import Vault


ROOT = Path(__file__).resolve().parents[1]


def _write_chromium_login_db(profile: Path, password_blob: bytes, username: str = "alex") -> None:
    profile.mkdir(parents=True, exist_ok=True)
    login_db = profile / "Login Data"
    conn = sqlite3.connect(login_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://mail.example", username, password_blob, "https://mail.example"),
    )
    conn.commit()
    conn.close()


def test_gui_exposes_direct_chrome_firefox_import():
    app = (ROOT / "cyberdeck_passwords" / "gui" / "app.py").read_text(encoding="utf-8")
    assert app.count("Import Directly from Chrome/Firefox") >= 4
    assert "menu_import" in app
    assert "_open_direct_import" in app
    assert "CheckButton" in app or "Gtk.CheckButton" in app
    assert "entry count" in app.lower() or "entries" in app
    assert "Primary Password" in app or "primary password" in app.lower()
    assert "EllipsizeMode.NONE" in app or "set_ellipsize" in app
    assert "Detect browser profiles" not in app
    assert "Import detected profile" not in app
    assert "Choose a profile folder manually" in app


def test_discover_native_flatpak_and_snap_profiles(tmp_path):
    home = tmp_path / "home"
    chrome = home / ".config" / "google-chrome" / "Default"
    _write_chromium_login_db(chrome, b"plain-not-used")
    snap_chrome = home / "snap" / "chromium" / "common" / "chromium" / "Default"
    _write_chromium_login_db(snap_chrome, b"plain-snap")
    flatpak_brave = (
        home / ".var" / "app" / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser" / "Default"
    )
    _write_chromium_login_db(flatpak_brave, b"plain-brave")
    firefox = home / ".mozilla" / "firefox" / "abcd.default-release"
    firefox.mkdir(parents=True)
    (firefox / "logins.json").write_text(json.dumps({"logins": []}), encoding="utf-8")
    (firefox / "key4.db").write_bytes(b"sqlite")
    floorp = home / ".floorp" / "ijkl.default-release"
    floorp.mkdir(parents=True)
    (floorp / "logins.json").write_text(json.dumps({"logins": []}), encoding="utf-8")
    (floorp / "key4.db").write_bytes(b"sqlite")
    snap_firefox = home / "snap" / "firefox" / "common" / ".mozilla" / "firefox" / "mnop.default"
    snap_firefox.mkdir(parents=True)
    (snap_firefox / "logins.json").write_text(json.dumps({"logins": []}), encoding="utf-8")
    (snap_firefox / "key4.db").write_bytes(b"sqlite")

    found = discover_browser_profiles(home=home)
    ids = {(item.browser_id, item.packaging) for item in found}
    assert ("chrome", "native") in ids
    assert ("chromium", "snap") in ids
    assert ("brave", "flatpak") in ids
    assert ("firefox", "native") in ids
    assert ("floorp", "native") in ids
    assert ("firefox", "snap") in ids


def test_list_import_profiles_includes_entry_counts(tmp_path):
    home = tmp_path / "home"
    chrome = home / ".config" / "google-chrome" / "Profile 1"
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    _write_chromium_login_db(chrome, blob)
    listed = list_import_profiles(home=home)
    assert listed
    hit = next(item for item in listed if item.browser_id == "chrome")
    assert hit.entry_count == 1
    assert hit.profile_name == "Profile 1"


def test_picker_sorts_by_entry_count_and_preselects_nonempty_profiles(tmp_path):
    from cyberdeck_passwords.vault.browser_profiles import picker_profile_rows

    home = tmp_path / "home"
    brave = home / ".config" / "BraveSoftware" / "Brave-Browser" / "Default"
    brave.mkdir(parents=True)
    conn = sqlite3.connect(brave / "Login Data")
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.commit()
    conn.close()
    chrome = home / ".config" / "google-chrome" / "Default"
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    _write_chromium_login_db(chrome, blob)
    account = chrome / "Login Data For Account"
    conn = sqlite3.connect(account)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://account.example", "alex.navy", blob, "https://account.example"),
    )
    conn.commit()
    conn.close()
    firefox = home / ".mozilla" / "firefox" / "abcd.default-release"
    firefox.mkdir(parents=True)
    (firefox / "logins.json").write_text(
        json.dumps({"logins": [{"hostname": "https://bank.example", "username": "alex", "password": "x"}]}),
        encoding="utf-8",
    )
    (firefox / "key4.db").write_bytes(b"sqlite")

    rows = picker_profile_rows(list_import_profiles(home=home))
    counts = [profile.entry_count for profile, _selected in rows]
    assert counts == sorted(counts, reverse=True)
    assert counts[0] == 2
    assert rows[0][0].browser_id == "chrome"
    assert rows[0][1] is True
    empty = next(item for item in rows if item[0].browser_id == "brave")
    assert empty[0].entry_count == 0
    assert empty[1] is False
    nonempty = [selected for profile, selected in rows if profile.entry_count > 0]
    assert nonempty and all(nonempty)


def test_chromium_v10_decrypt_and_locked_db_copy(tmp_path):
    profile = tmp_path / "Default"
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    assert blob.startswith(b"v10")
    assert decrypt_chromium_secret(blob, browser_id="chrome") == "cedar-lantern"
    _write_chromium_login_db(profile, blob)
    lock = sqlite3.connect(profile / "Login Data")
    lock.execute("BEGIN EXCLUSIVE")
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(
        BrowserProfile("chrome", "chromium", "Google Chrome", str(profile), "native")
    )
    lock.rollback()
    lock.close()
    assert result.logins[0].password == "cedar-lantern"
    assert result.failed == 0


def test_chromium_v11_uses_safe_storage_key(tmp_path):
    key = b"brave-only-safe-storage-key"
    blob = encrypt_chromium_secret("brave-secret", version="v11", key=key)
    assert blob.startswith(b"v11")
    peanut_blob = encrypt_chromium_secret("brave-secret", version="v11")
    assert decrypt_chromium_secret(peanut_blob, browser_id="brave") == "brave-secret"
    from cyberdeck_passwords.vault.chromium_crypto import PEANUTS, _KEY_CACHE, _decrypt_with_secret

    with pytest.raises(Exception):
        _decrypt_with_secret(blob[3:], PEANUTS)
    _KEY_CACHE.clear()
    if _secret_service_available():
        _clear_safe_storage_keys("chrome", "chromium", "brave", "microsoft-edge", "edge")
    with pytest.raises(ValueError):
        decrypt_chromium_secret(blob, browser_id="brave", safe_storage_key=b"wrong-key")
    assert decrypt_chromium_secret(blob, browser_id="brave", safe_storage_key=key) == "brave-secret"


def _secret_service_available() -> bool:
    try:
        import gi

        gi.require_version("Secret", "1")
        from gi.repository import Secret

        Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION, None)
        return True
    except Exception:
        return False


def _secret_schema():
    import gi

    gi.require_version("Secret", "1")
    from gi.repository import Secret

    return Secret, Secret.Schema.new(
        "chrome_libsecret_os_crypt_password_v2",
        Secret.SchemaFlags.DONT_MATCH_NAME,
        {"application": Secret.SchemaAttributeType.STRING},
    )


def _clear_safe_storage_keys(*applications: str) -> None:
    Secret, schema = _secret_schema()
    for application in applications:
        try:
            Secret.password_clear_sync(schema, {"application": application}, None)
        except Exception:
            pass


def _store_safe_storage_key(application: str, label: str, value: str) -> None:
    Secret, schema = _secret_schema()
    stored = Secret.password_store_sync(
        schema,
        {"application": application},
        Secret.COLLECTION_SESSION,
        label,
        value,
        None,
    )
    assert stored


@pytest.fixture
def isolated_safe_storage_keys():
    if not _secret_service_available():
        pytest.skip("Secret Service is not available")
    from cyberdeck_passwords.vault.chromium_crypto import _KEY_CACHE

    apps = ("chrome", "chromium", "brave", "microsoft-edge", "edge", "vivaldi", "opera")
    _clear_safe_storage_keys(*apps)
    _KEY_CACHE.clear()
    yield
    _clear_safe_storage_keys(*apps)
    _KEY_CACHE.clear()


def test_safe_storage_lookup_does_not_reuse_chrome_key_for_other_browsers(isolated_safe_storage_keys):
    from cyberdeck_passwords.vault.chromium_crypto import lookup_safe_storage_key

    _store_safe_storage_key("chrome", "Chrome Safe Storage", "chrome-only-safe-storage-key")
    chrome_key = lookup_safe_storage_key("chrome")
    brave_key = lookup_safe_storage_key("brave")
    assert chrome_key == b"chrome-only-safe-storage-key"
    assert brave_key != chrome_key


def test_chromium_v11_decrypts_with_secret_service_key(isolated_safe_storage_keys):
    key = "brave-session-safe-storage-key"
    _store_safe_storage_key("brave", "Brave Safe Storage", key)
    blob = encrypt_chromium_secret("brave-secret", version="v11", key=key.encode("utf-8"))
    assert decrypt_chromium_secret(blob, browser_id="brave") == "brave-secret"


def test_edge_v11_uses_chromium_safe_storage_application(isolated_safe_storage_keys):
    from cyberdeck_passwords.vault.chromium_crypto import lookup_safe_storage_key

    _store_safe_storage_key("chrome", "Chrome Safe Storage", "chrome-only-safe-storage-key")
    _store_safe_storage_key("chromium", "Chromium Safe Storage", "edge-chromium-safe-storage-key")
    assert lookup_safe_storage_key("edge") == b"edge-chromium-safe-storage-key"
    blob = encrypt_chromium_secret("edge-secret", version="v11", key=b"edge-chromium-safe-storage-key")
    assert decrypt_chromium_secret(blob, browser_id="edge") == "edge-secret"


def test_firefox_nss_decrypts_logins_json(tmp_path):
    profile = tmp_path / "ff-profile"
    init_nss_profile(profile, password="")
    username = encrypt_firefox_secret(profile, "alex.navy")
    password = encrypt_firefox_secret(profile, "weak-not-used")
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
    assert decrypt_firefox_secret(profile, password) == "weak-not-used"
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(
        BrowserProfile("firefox", "firefox", "Firefox", str(profile), "native")
    )
    assert result.logins[0].username == "alex.navy"
    assert result.logins[0].password == "weak-not-used"


def test_firefox_locked_key4_db_is_copied_before_decrypt(tmp_path):
    profile = tmp_path / "ff-locked-db"
    init_nss_profile(profile, password="")
    username = encrypt_firefox_secret(profile, "alex.navy")
    password = encrypt_firefox_secret(profile, "weak-not-used")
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
    lock = sqlite3.connect(profile / "key4.db")
    lock.execute("BEGIN EXCLUSIVE")
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(BrowserProfile("firefox", "firefox", "Firefox", str(profile), "native"))
    lock.rollback()
    lock.close()
    assert result.logins[0].password == "weak-not-used"


def test_firefox_primary_password_required_then_unlocks(tmp_path):
    profile = tmp_path / "ff-locked"
    init_nss_profile(profile, password="primary-pass")
    username = encrypt_firefox_secret(profile, "alex", primary_password="primary-pass")
    password = encrypt_firefox_secret(profile, "cedar-lantern", primary_password="primary-pass")
    (profile / "logins.json").write_text(
        json.dumps(
            {
                "logins": [
                    {
                        "hostname": "https://mail.example",
                        "encryptedUsername": username,
                        "encryptedPassword": password,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    blocked = import_from_profile(
        BrowserProfile("firefox", "firefox", "Firefox", str(profile), "native")
    )
    assert blocked.logins == []
    assert blocked.needs_primary_password is True
    unlocked = import_from_profile(
        BrowserProfile("firefox", "firefox", "Firefox", str(profile), "native"),
        primary_password="primary-pass",
    )
    assert unlocked.logins[0].password == "cedar-lantern"


def test_firefox_profiles_ini_supplies_profile_name(tmp_path):
    home = tmp_path / "home"
    root = home / ".mozilla" / "firefox"
    profile = root / "abcd.default-release"
    profile.mkdir(parents=True)
    (profile / "logins.json").write_text(json.dumps({"logins": []}), encoding="utf-8")
    (profile / "key4.db").write_bytes(b"sqlite")
    (root / "profiles.ini").write_text(
        "[Profile0]\nName=default-release\nIsRelative=1\nPath=abcd.default-release\n",
        encoding="utf-8",
    )
    listed = list_import_profiles(home=home)
    hit = next(item for item in listed if item.browser_id == "firefox")
    assert hit.profile_name == "default-release"


def test_direct_import_saves_earlier_profiles_when_primary_password_is_needed(tmp_path, vault_path, fast_kdf):
    home = tmp_path / "home"
    chrome = home / ".config" / "google-chrome" / "Default"
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    _write_chromium_login_db(chrome, blob)
    firefox = home / ".mozilla" / "firefox" / "locked.default"
    init_nss_profile(firefox, password="primary-pass")
    username = encrypt_firefox_secret(firefox, "alex", primary_password="primary-pass")
    password = encrypt_firefox_secret(firefox, "weak-not-used", primary_password="primary-pass")
    (firefox / "logins.json").write_text(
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
    vault = Vault(vault_path, auto_lock_seconds=0)
    vault.create("master-pass", kdf=fast_kdf)
    profiles = list_import_profiles(home=home)
    chrome_first = [item for item in profiles if item.family == "chromium"] + [
        item for item in profiles if item.family == "firefox"
    ]
    summary = import_selected_profiles(vault, chrome_first)
    assert summary.needs_primary_password is True
    assert summary.imported == 1
    vault.lock()
    vault.unlock("master-pass")
    assert any(entry.password == "cedar-lantern" for entry in vault.entries())


def test_direct_import_skips_duplicates_and_summarizes(tmp_path, vault_path, fast_kdf):
    home = tmp_path / "home"
    chrome = home / ".config" / "google-chrome" / "Default"
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    _write_chromium_login_db(chrome, blob)
    vault = Vault(vault_path, auto_lock_seconds=0)
    vault.create("master-pass", kdf=fast_kdf)
    vault.add_entry(
        Entry(
            uuid=_new_uuid(),
            title="Mail",
            username="alex",
            password="cedar-lantern",
            url="https://mail.example",
            entry_type="login",
        ),
        folder="Logins",
    )
    profiles = list_import_profiles(home=home)
    summary = import_selected_profiles(vault, profiles)
    assert summary.imported == 0
    assert summary.skipped == 1
    assert summary.failed == 0
    assert "skipped" in summary.message.lower()


def test_import_reads_login_data_for_account_and_skips_blacklisted(tmp_path):
    profile = tmp_path / "Default"
    profile.mkdir()
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    login_db = profile / "Login Data"
    conn = sqlite3.connect(login_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, "
        "signon_realm TEXT, blacklisted_by_user INTEGER)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?, ?)",
        ("https://mail.example", "alex", blob, "https://mail.example", 0),
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?, ?)",
        ("https://blocked.example", "", b"", "https://blocked.example", 1),
    )
    conn.commit()
    conn.close()
    account_db = profile / "Login Data For Account"
    conn = sqlite3.connect(account_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://account.example", "alex.navy", encrypt_chromium_secret("account-secret", version="v10"), "https://account.example"),
    )
    conn.commit()
    conn.close()
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(BrowserProfile("chrome", "chromium", "Google Chrome", str(profile), "native"))
    urls = {entry.url for entry in result.logins}
    assert "https://mail.example" in urls
    assert "https://account.example" in urls
    assert "https://blocked.example" not in urls
    assert any(entry.password == "account-secret" for entry in result.logins)


def test_direct_import_skips_duplicate_cards(tmp_path, vault_path, fast_kdf):
    home = tmp_path / "home"
    chrome = home / ".config" / "google-chrome" / "Default"
    chrome.mkdir(parents=True)
    web_db = chrome / "Web Data"
    conn = sqlite3.connect(web_db)
    conn.execute(
        "CREATE TABLE credit_cards (name_on_card TEXT, expiration_month INTEGER, expiration_year INTEGER, "
        "card_number_encrypted BLOB, nickname TEXT)"
    )
    conn.execute(
        "INSERT INTO credit_cards VALUES (?, ?, ?, ?, ?)",
        ("Alex Navy", 12, 2029, b"4111111111111111", "Navy Visa"),
    )
    conn.commit()
    conn.close()
    vault = Vault(vault_path, auto_lock_seconds=0)
    vault.create("master-pass", kdf=fast_kdf)
    from cyberdeck_passwords.vault.cards import entry_from_card

    vault.add_entry(
        entry_from_card(
            nickname="Navy Visa",
            cardholder="Alex Navy",
            number="4111111111111111",
            exp_month="12",
            exp_year="2029",
        ),
        folder="Payment Cards",
    )
    profiles = list_import_profiles(home=home)
    summary = import_selected_profiles(vault, profiles)
    assert summary.imported == 0
    assert summary.skipped == 1
    cards = [entry for entry in vault.entries() if entry.entry_type == "card"]
    assert len(cards) == 1


def test_firefox_import_does_not_modify_live_profile(tmp_path):
    profile = tmp_path / "ff-live"
    init_nss_profile(profile, password="")
    username = encrypt_firefox_secret(profile, "alex.navy")
    password = encrypt_firefox_secret(profile, "weak-not-used")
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
    before = (profile / "key4.db").stat().st_mtime_ns
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(BrowserProfile("firefox", "firefox", "Firefox", str(profile), "native"))
    after = (profile / "key4.db").stat().st_mtime_ns
    assert result.logins[0].password == "weak-not-used"
    assert after == before


def test_flatpak_manifest_allows_browser_profile_reads_and_nss():
    manifest = (ROOT / "packaging" / "flatpak" / "org.cyberdeck.PasswordManager.yml").read_text(
        encoding="utf-8"
    )
    assert "--talk-name=org.freedesktop.secrets" in manifest
    assert "--filesystem=home:ro" in manifest or "--filesystem=~/.config/google-chrome:ro" in manifest
    assert "~/.var/app" in manifest
    assert "snap" in manifest
    assert "floorp" in manifest.lower() or ".floorp" in manifest
    assert "nss" in manifest.lower() or "libnss3" in manifest
    assert "~/.config/microsoft-edge/NativeMessagingHosts:create" in manifest
    assert "~/.config/vivaldi/NativeMessagingHosts:create" in manifest
    assert "~/.config/opera/NativeMessagingHosts:create" in manifest
    assert "~/.mozilla/native-messaging-hosts:create" in manifest
    assert "~/.var/app/org.mozilla.firefox" in manifest
    assert "NativeMessagingHosts:create" in manifest
    assert "~/.var/app/com.vivaldi.Vivaldi/config/vivaldi/NativeMessagingHosts:create" in manifest
    assert "~/.var/app/com.opera.Opera/config/opera/NativeMessagingHosts:create" in manifest
    assert "~/.var/app/net.waterfox.waterfox/.waterfox/native-messaging-hosts:create" in manifest
    assert "~/.var/app/one.ablaze.floorp/.floorp/native-messaging-hosts:create" in manifest
    assert 'runtime-version: "50"' in manifest
    assert 'runtime-version: "46"' not in manifest


def test_firefox_decrypt_does_not_open_nss_read_write(tmp_path, monkeypatch):
    profile = tmp_path / "ff-ro"
    init_nss_profile(profile, password="")
    blob = encrypt_firefox_secret(profile, "cedar-lantern")
    from cyberdeck_passwords.vault import firefox_nss

    firefox_nss.shutdown_nss()
    nss = firefox_nss._lib()
    calls = {"rw": 0}
    original = nss.NSS_InitReadWrite

    def wrapped(path):
        calls["rw"] += 1
        return original(path)

    monkeypatch.setattr(nss, "NSS_InitReadWrite", wrapped)
    assert decrypt_firefox_secret(profile, blob) == "cedar-lantern"
    firefox_nss.shutdown_nss()
    assert calls["rw"] == 0


def test_firefox_copy_failure_cleans_temp_dir(tmp_path, monkeypatch):
    profile = tmp_path / "ff-copy-fail"
    profile.mkdir()
    (profile / "logins.json").write_text("{}", encoding="utf-8")
    (profile / "key4.db").write_bytes(b"sqlite")
    before = set(Path("/tmp").glob("cyberdeck-firefox-*"))

    def boom(*_args, **_kwargs):
        raise OSError("copy failed")

    monkeypatch.setattr("cyberdeck_passwords.vault.browser_profiles.shutil.copy2", boom)
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile, _copy_firefox_profile

    with pytest.raises(OSError):
        _copy_firefox_profile(profile)
    after = set(Path("/tmp").glob("cyberdeck-firefox-*"))
    assert after == before


def test_chromium_import_skips_empty_passwords(tmp_path):
    profile = tmp_path / "Default"
    profile.mkdir()
    blob = encrypt_chromium_secret("cedar-lantern", version="v10")
    login_db = profile / "Login Data"
    conn = sqlite3.connect(login_db)
    conn.execute(
        "CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB, signon_realm TEXT)"
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://mail.example", "alex", blob, "https://mail.example"),
    )
    conn.execute(
        "INSERT INTO logins VALUES (?, ?, ?, ?)",
        ("https://empty.example", "alex", b"", "https://empty.example"),
    )
    conn.commit()
    conn.close()
    from cyberdeck_passwords.vault.browser_profiles import BrowserProfile

    result = import_from_profile(BrowserProfile("chrome", "chromium", "Google Chrome", str(profile), "native"))
    urls = {entry.url for entry in result.logins}
    assert urls == {"https://mail.example"}


def test_ci_installs_nss_tools_for_decryption_fixtures():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "libnss3" in workflow
    assert "pytest" in workflow
