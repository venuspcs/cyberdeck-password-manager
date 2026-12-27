from __future__ import annotations

from cyberdeck_passwords.vault.generator import generate_password, generate_passphrase, GeneratorOptions, estimate_entropy
from cyberdeck_passwords.vault.health import audit_entries
from cyberdeck_passwords.vault.importers import (
    import_1password_csv,
    import_bitwarden_csv,
    import_bitwarden_json,
    import_chrome_csv,
)
from cyberdeck_passwords.vault.kdbx import Entry, _new_uuid
from cyberdeck_passwords.vault.totp import totp


def test_generator_length_and_classes():
    password = generate_password(GeneratorOptions(length=24))
    assert len(password) == 24
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)
    phrase = generate_passphrase(6)
    assert phrase.count("-") == 5
    assert estimate_entropy(password) > 60


def test_totp_rfc6238_sha1():
    # RFC 6238 appendix B, secret "12345678901234567890" Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp(secret, timestamp=59, digits=8, period=30) == "94287082"


def test_importers():
    chrome = import_chrome_csv("name,url,username,password\nMail,https://mail.example,bob,secret\n")
    assert chrome[0].username == "bob"
    bw = import_bitwarden_csv(
        "folder,favorite,type,name,notes,fields,login_uri,login_username,login_password,login_totp\n"
        "Work,,login,Mail,, ,https://mail.example,bob,secret,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n"
    )
    assert bw[0].title == "Mail"
    js = import_bitwarden_json(
        '{"items":[{"name":"Mail","type":1,"login":{"username":"bob","password":"secret","uris":[{"uri":"https://mail.example"}]}}]}'
    )
    assert js[0].password == "secret"
    op = import_1password_csv("Title,Username,Password,URL,Notes\nMail,bob,secret,https://mail.example,\n")
    assert op[0].url.endswith("mail.example")


def test_health_reuse_and_weak():
    entries = [
        Entry(uuid=_new_uuid(), title="A", password="password"),
        Entry(uuid=_new_uuid(), title="B", password="password"),
        Entry(uuid=_new_uuid(), title="C", password="Correct-Horse-Battery-Staple-99"),
    ]
    report = audit_entries(entries)
    assert report.weak >= 2
    assert report.reused >= 2
    assert report.score < 100
