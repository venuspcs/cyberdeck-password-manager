"""Importers for browser CSV, Bitwarden, 1Password, KeePass, Firefox, and payment cards."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from cyberdeck_passwords.vault.cards import CARD_GROUP, entry_from_card, is_card
from cyberdeck_passwords.vault.kdbx import Database, Entry, _new_uuid, ensure_group, load_kdbx


@dataclass
class ImportResult:
    logins: list[Entry] = field(default_factory=list)
    cards: list[Entry] = field(default_factory=list)
    source: str = ""
    guidance: str = ""
    failed: int = 0
    skipped: int = 0
    needs_primary_password: bool = False

    @property
    def entries(self) -> list[Entry]:
        return [*self.logins, *self.cards]

    def summary(self) -> str:
        parts = [f"{len(self.logins)} login{'s' if len(self.logins) != 1 else ''}"]
        parts.append(f"{len(self.cards)} payment card{'s' if len(self.cards) != 1 else ''}")
        text = "Imported " + " and ".join(parts) + "."
        if self.guidance:
            text += " " + self.guidance
        return text


def _entry(**kwargs) -> Entry:
    return Entry(uuid=_new_uuid(), **kwargs)


def _split_expiry(value: str) -> tuple[str, str]:
    raw = (value or "").strip()
    if not raw:
        return "", ""
    for sep in ("/", "-", "."):
        if sep in raw:
            left, right = raw.split(sep, 1)
            return left.strip(), right.strip()
    if len(raw) == 4:
        return raw[:2], raw[2:]
    return raw, ""


def _digits(value: str) -> str:
    return "".join(ch for ch in (value or "") if ch.isdigit())


def _looks_like_card_row(row: dict[str, str]) -> bool:
    type_val = (row.get("Type") or row.get("type") or row.get("item_type") or row.get("category") or "").lower()
    if type_val in {"payment", "card", "credit card", "creditcard", "credit_card"}:
        return True
    number = (
        row.get("number")
        or row.get("Number")
        or row.get("cardNumber")
        or row.get("card_number")
        or row.get("ccnum")
        or ""
    )
    if len(_digits(number)) >= 12:
        return True
    cardholder = (
        row.get("cardholder")
        or row.get("Cardholder")
        or row.get("cardholder name")
        or row.get("name_on_card")
        or ""
    )
    username = row.get("Username") or row.get("username") or ""
    password = row.get("Password") or row.get("password") or ""
    return bool(cardholder.strip() and not username.strip() and not password.strip())


def _card_from_row(row: dict[str, str]) -> Entry:
    expiry = row.get("Expiration") or row.get("expiration") or row.get("expiry") or row.get("Expiry") or ""
    month = (
        row.get("exp_month")
        or row.get("expMonth")
        or row.get("expiryMonth")
        or row.get("expiration_month")
        or row.get("expiry_mm")
        or ""
    )
    year = (
        row.get("exp_year")
        or row.get("expYear")
        or row.get("expiryYear")
        or row.get("expiration_year")
        or row.get("expiry_yy")
        or ""
    )
    if expiry and not (month and year):
        month, year = _split_expiry(expiry)
    return entry_from_card(
        nickname=row.get("nickname") or row.get("Title") or row.get("title") or row.get("name") or "",
        cardholder=row.get("cardholder")
        or row.get("Cardholder")
        or row.get("cardholder name")
        or row.get("name_on_card")
        or row.get("name")
        or "",
        number=row.get("number")
        or row.get("Number")
        or row.get("cardNumber")
        or row.get("card_number")
        or row.get("ccnum")
        or "",
        exp_month=str(month or row.get("expiration_month") or row.get("expiry_mm") or ""),
        exp_year=str(year or row.get("expiration_year") or row.get("expiry_yy") or ""),
        cvv=row.get("cvv") or row.get("CVV") or row.get("code") or row.get("security_code") or "",
        brand=row.get("brand") or row.get("Brand") or row.get("issuer") or "",
        billing_address=row.get("billing_address") or row.get("billingAddress") or row.get("address") or "",
        notes=row.get("notes") or row.get("Notes") or "",
    )


def import_chrome_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        url = row.get("url") or row.get("origin") or row.get("login_uri") or ""
        username = row.get("username") or row.get("username_value") or ""
        password = row.get("password") or row.get("password_value") or ""
        title = row.get("name") or row.get("title") or url
        if not (url or username or password):
            continue
        entries.append(_entry(title=title, username=username, password=password, url=url, entry_type="login"))
    return entries


def import_firefox_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        url = row.get("url") or row.get("formActionOrigin") or ""
        username = row.get("username") or ""
        password = row.get("password") or ""
        if not (url or username or password):
            continue
        entries.append(
            _entry(
                title=url or username or "Firefox login",
                username=username,
                password=password,
                url=url,
                notes=row.get("httpRealm") or "",
                entry_type="login",
            )
        )
    return entries


def import_bitwarden_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        item_type = (row.get("type") or "").lower()
        if item_type in {"card", "3"} or row.get("card_number") or row.get("cardNumber"):
            entries.append(
                entry_from_card(
                    nickname=row.get("name") or "",
                    cardholder=row.get("card_cardholderName") or row.get("cardholder") or "",
                    number=row.get("card_number") or row.get("cardNumber") or "",
                    exp_month=row.get("card_expMonth") or "",
                    exp_year=row.get("card_expYear") or "",
                    cvv=row.get("card_code") or "",
                    brand=row.get("card_brand") or "",
                    notes=row.get("notes") or "",
                )
            )
            continue
        entries.append(
            _entry(
                title=row.get("name") or "",
                username=row.get("login_username") or "",
                password=row.get("login_password") or "",
                url=row.get("login_uri") or "",
                notes=row.get("notes") or "",
                otp=row.get("login_totp") or "",
                tags=[t for t in (row.get("folder") or "").split("/") if t],
                entry_type="login",
            )
        )
    return entries


def import_bitwarden_json(text: str) -> list[Entry]:
    payload = json.loads(text)
    items = payload.get("items") or payload.get("Items") or []
    folders = {f.get("id"): f.get("name") for f in payload.get("folders") or [] if f}
    entries: list[Entry] = []
    for item in items:
        if item.get("type") == 3 or item.get("card"):
            card = item.get("card") or {}
            entries.append(
                entry_from_card(
                    nickname=item.get("name") or "",
                    cardholder=card.get("cardholderName") or "",
                    number=card.get("number") or "",
                    exp_month=str(card.get("expMonth") or ""),
                    exp_year=str(card.get("expYear") or ""),
                    cvv=card.get("code") or "",
                    brand=card.get("brand") or "",
                    notes=item.get("notes") or "",
                )
            )
            continue
        login = item.get("login") or {}
        uris = login.get("uris") or []
        url = ""
        if uris:
            url = uris[0].get("uri") or ""
        folder = folders.get(item.get("folderId") or item.get("folder_id"), "")
        entries.append(
            _entry(
                title=item.get("name") or "",
                username=login.get("username") or "",
                password=login.get("password") or "",
                url=url,
                notes=item.get("notes") or "",
                otp=login.get("totp") or "",
                tags=[folder] if folder else [],
                entry_type="note" if item.get("type") == 2 else "login",
            )
        )
    return entries


def import_1password_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    entries: list[Entry] = []
    for row in reader:
        if _looks_like_card_row(row) or (row.get("Type") or "").lower() in {"credit card", "card"}:
            entries.append(_card_from_row(row))
            continue
        title = row.get("Title") or row.get("title") or ""
        username = row.get("Username") or row.get("username") or ""
        password = row.get("Password") or row.get("password") or ""
        url = row.get("URL") or row.get("Url") or row.get("url") or ""
        notes = row.get("Notes") or row.get("notes") or ""
        otp = row.get("OTPAuth") or row.get("one-time password") or row.get("TOTP") or ""
        entries.append(
            _entry(title=title, username=username, password=password, url=url, notes=notes, otp=otp)
        )
    return entries


def import_apple_csv(text: str) -> ImportResult:
    reader = csv.DictReader(io.StringIO(text))
    result = ImportResult(source="apple-csv")
    for row in reader:
        if _looks_like_card_row(row) or (row.get("Type") or "").lower() == "payment":
            result.cards.append(_card_from_row(row))
            continue
        title = row.get("Title") or row.get("title") or ""
        username = row.get("Username") or row.get("username") or ""
        password = row.get("Password") or row.get("password") or ""
        url = row.get("URL") or row.get("url") or ""
        if not (title or username or password or url):
            continue
        result.logins.append(
            _entry(
                title=title or url,
                username=username,
                password=password,
                url=url,
                notes=row.get("Notes") or "",
                otp=row.get("OTPAuth") or "",
                entry_type="login",
            )
        )
    return result


def _field_map(fields: list) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for field in fields or []:
        if not isinstance(field, dict):
            continue
        key = str(field.get("designation") or field.get("id") or field.get("name") or field.get("label") or "").lower()
        value = field.get("value")
        if isinstance(value, dict):
            value = value.get("concealed") or value.get("string") or value.get("totp") or ""
        if key:
            mapped[key] = str(value or "")
    return mapped


def _entry_from_1password_item(item: dict) -> Entry | None:
    category = str(item.get("category") or item.get("typeName") or item.get("type") or "").lower()
    title = item.get("title") or item.get("overview", {}).get("title") or ""
    secure = item.get("secureContents") or item.get("details") or {}
    fields = _field_map(item.get("fields") or secure.get("fields") or item.get("loginFields") or [])
    if "credit" in category or category in {"card", "payment"} or fields.get("ccnum") or secure.get("ccnum"):
        expiry = str(secure.get("expiry") or fields.get("expiry") or "")
        month = str(secure.get("expiry_mm") or fields.get("expiry_mm") or "")
        year = str(secure.get("expiry_yy") or fields.get("expiry_yy") or "")
        if expiry and not (month and year):
            month, year = _split_expiry(expiry)
        return entry_from_card(
            nickname=title,
            cardholder=str(secure.get("cardholder") or fields.get("cardholder") or fields.get("cardholder name") or ""),
            number=str(secure.get("ccnum") or fields.get("ccnum") or fields.get("number") or ""),
            exp_month=month,
            exp_year=year,
            cvv=str(secure.get("cvv") or fields.get("cvv") or ""),
            brand=str(secure.get("type") or fields.get("type") or ""),
            notes=str(item.get("notesPlain") or secure.get("notesPlain") or ""),
        )
    username = fields.get("username") or secure.get("username") or ""
    password = fields.get("password") or secure.get("password") or ""
    urls = item.get("urls") or []
    url = item.get("location") or item.get("url") or ""
    if not url and urls:
        first = urls[0]
        if isinstance(first, str):
            url = first
        elif isinstance(first, dict):
            url = first.get("href") or first.get("url") or ""
    if not (title or username or password or url):
        return None
    return _entry(
        title=title or url or "1Password login",
        username=str(username),
        password=str(password),
        url=str(url or ""),
        notes=str(item.get("notesPlain") or secure.get("notesPlain") or ""),
        otp=str(fields.get("totp") or secure.get("totp") or ""),
        entry_type="login",
    )


def import_1password_1pif(text: str) -> ImportResult:
    result = ImportResult(source="1password-1pif")
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("***"):
            continue
        try:
            item = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        entry = _entry_from_1password_item(item)
        if entry is None:
            continue
        if entry.entry_type == "card":
            result.cards.append(entry)
        else:
            result.logins.append(entry)
    return result


def import_1password_json(text: str) -> ImportResult:
    payload = json.loads(text)
    result = ImportResult(source="1password-json")
    items: list[dict] = []
    if isinstance(payload, list):
        items = [item for item in payload if isinstance(item, dict)]
    elif isinstance(payload, dict):
        if payload.get("accounts"):
            for account in payload.get("accounts") or []:
                for vault in (account or {}).get("vaults") or []:
                    items.extend([item for item in (vault or {}).get("items") or [] if isinstance(item, dict)])
        elif payload.get("items"):
            items = [item for item in payload.get("items") or [] if isinstance(item, dict)]
    for item in items:
        entry = _entry_from_1password_item(item)
        if entry is None:
            continue
        if entry.entry_type == "card":
            result.cards.append(entry)
        else:
            result.logins.append(entry)
    return result


def import_google_payments_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    return [_card_from_row(row) for row in reader if any((v or "").strip() for v in row.values())]


def import_google_payments(text: str) -> list[Entry]:
    payload = json.loads(text)
    items = (
        payload.get("paymentMethods")
        or payload.get("cards")
        or payload.get("payment_methods")
        or (payload if isinstance(payload, list) else [])
    )
    entries: list[Entry] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        entries.append(
            entry_from_card(
                nickname=item.get("nickname") or item.get("name") or "",
                cardholder=item.get("cardholderName") or item.get("name") or item.get("billingName") or "",
                number=str(item.get("cardNumber") or item.get("number") or item.get("pan") or ""),
                exp_month=str(item.get("expiryMonth") or item.get("expirationMonth") or item.get("expMonth") or ""),
                exp_year=str(item.get("expiryYear") or item.get("expirationYear") or item.get("expYear") or ""),
                cvv=str(item.get("cvv") or item.get("cvc") or ""),
                brand=item.get("brand") or item.get("network") or "",
                billing_address=item.get("billingAddress") or item.get("address") or "",
                notes=item.get("notes") or "",
            )
        )
    return entries


def import_generic_cards_csv(text: str) -> list[Entry]:
    reader = csv.DictReader(io.StringIO(text))
    return [_card_from_row(row) for row in reader if any((v or "").strip() for v in row.values())]


def import_generic_cards_json(text: str) -> list[Entry]:
    payload = json.loads(text)
    if isinstance(payload, dict) and (
        payload.get("paymentMethods") or payload.get("cards") or payload.get("payment_methods")
    ):
        return import_google_payments(text)
    items = payload if isinstance(payload, list) else payload.get("items") or []
    entries: list[Entry] = []
    for item in items:
        if isinstance(item, dict):
            entries.append(_card_from_row({k: str(v) for k, v in item.items()}))
    return entries


def import_kdbx(path: str, password: str, keyfile: str | None = None) -> Database:
    return load_kdbx(path, password, keyfile)


def _header(text: str) -> str:
    return text.splitlines()[0].lower() if text else ""


def import_path(path: str, password: str | None = None) -> ImportResult:
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix == ".1pif":
        return import_1password_1pif(p.read_text(encoding="utf-8-sig"))
    if suffix == ".kdbx":
        if not password:
            raise ValueError("KeePass import needs the source vault password")
        db = import_kdbx(str(p), password)
        from cyberdeck_passwords.vault.kdbx import iter_entries

        result = ImportResult(source="kdbx")
        for entry in iter_entries(db.root):
            if is_card(entry):
                result.cards.append(entry)
            else:
                result.logins.append(entry)
        return result
    text = p.read_text(encoding="utf-8-sig")
    header = _header(text)
    if suffix == ".json":
        payload = json.loads(text)
        if isinstance(payload, dict) and (payload.get("items") or payload.get("Items")):
            entries = import_bitwarden_json(text)
            return ImportResult(
                logins=[e for e in entries if e.entry_type != "card"],
                cards=[e for e in entries if e.entry_type == "card"],
                source="bitwarden-json",
            )
        if isinstance(payload, dict) and (
            payload.get("paymentMethods") or payload.get("cards") or payload.get("payment_methods")
        ):
            return ImportResult(cards=import_google_payments(text), source="google-payments")
        if isinstance(payload, dict) and payload.get("logins"):
            from cyberdeck_passwords.vault.browser_profiles import import_firefox_logins_json

            return import_firefox_logins_json(text)
        if isinstance(payload, dict) and payload.get("accounts"):
            return import_1password_json(text)
        if isinstance(payload, list) and payload and isinstance(payload[0], dict) and (
            payload[0].get("typeName") or payload[0].get("secureContents")
        ):
            return import_1password_json(text)
        return ImportResult(cards=import_generic_cards_json(text), source="card-json")
    if "httprealm" in header and "formactionorigin" in header:
        return ImportResult(logins=import_firefox_csv(text), source="firefox-csv")
    if "login_username" in header or "login_password" in header:
        entries = import_bitwarden_csv(text)
        return ImportResult(
            logins=[e for e in entries if e.entry_type != "card"],
            cards=[e for e in entries if e.entry_type == "card"],
            source="bitwarden-csv",
        )
    if "card_number" in header or "cardnumber" in header or (
        "expiration_month" in header and ("name_on_card" in header or "cardholder" in header)
    ):
        return ImportResult(cards=import_google_payments_csv(text), source="google-payments-csv")
    if "otpauth" in header or ("title" in header and "username" in header and "type" in header):
        apple = import_apple_csv(text)
        if apple.cards or "type" in header:
            apple.source = "apple-csv" if "otpauth" in header else "1password-csv"
            if not apple.cards:
                entries = import_1password_csv(text)
                return ImportResult(
                    logins=[e for e in entries if e.entry_type != "card"],
                    cards=[e for e in entries if e.entry_type == "card"],
                    source="1password-csv",
                )
            return apple
    if "cardholder" in header or "card_number" in header or "exp_month" in header or (
        "cvv" in header and "number" in header
    ):
        return ImportResult(cards=import_generic_cards_csv(text), source="card-csv")
    if "username" in header and "password" in header and ("url" in header or "origin" in header):
        if "otpauth" in header or header.split(",")[0] == "title":
            entries = import_1password_csv(text)
            return ImportResult(
                logins=[e for e in entries if e.entry_type != "card"],
                cards=[e for e in entries if e.entry_type == "card"],
                source="1password-csv",
            )
        return ImportResult(logins=import_chrome_csv(text), source="chrome-csv")
    if "title" in header and "password" in header:
        entries = import_1password_csv(text)
        return ImportResult(
            logins=[e for e in entries if e.entry_type != "card"],
            cards=[e for e in entries if e.entry_type == "card"],
            source="1password-csv",
        )
    raise ValueError(f"Unrecognized import format: {p.name}")


def detect_and_import(path: str, password: str | None = None) -> list[Entry] | Database:
    p = Path(path)
    if p.suffix.lower() == ".kdbx":
        if not password:
            raise ValueError("KeePass import needs the source vault password")
        return import_kdbx(str(p), password)
    result = import_path(path, password=password)
    return result.entries


def merge_imported(db: Database, entries: Iterable[Entry], folder: str = "Imported") -> int:
    count = 0
    for entry in entries:
        target = CARD_GROUP if is_card(entry) else (folder or "Imported")
        group = ensure_group(db.root, target)
        entry.group_path = target
        group.entries.append(entry)
        count += 1
    return count
