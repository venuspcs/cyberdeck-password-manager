"""Payment card helpers stored as KDBX 4 entries."""

from __future__ import annotations

from cyberdeck_passwords.vault.kdbx import Entry, _new_uuid

CARD_GROUP = "Payment Cards"
PROTECTED_CARD_FIELDS = ("CardNumber", "CVV")


def mask_card_number(number: str) -> str:
    digits = "".join(ch for ch in (number or "") if ch.isdigit())
    if len(digits) < 4:
        return "••••"
    last4 = digits[-4:]
    groups = ["••••"] * max(1, (len(digits) - 4 + 3) // 4)
    return " ".join(groups + [last4])


def entry_from_card(
    *,
    nickname: str = "",
    cardholder: str = "",
    number: str = "",
    exp_month: str = "",
    exp_year: str = "",
    cvv: str = "",
    brand: str = "",
    billing_address: str = "",
    notes: str = "",
    uuid: str | None = None,
) -> Entry:
    title = nickname or brand or (f"Card {mask_card_number(number)}" if number else "Payment card")
    custom = {
        "Cardholder": cardholder,
        "CardNumber": number,
        "ExpiryMonth": str(exp_month or ""),
        "ExpiryYear": str(exp_year or ""),
        "CVV": cvv,
        "Brand": brand,
        "BillingAddress": billing_address,
        "Nickname": nickname or title,
    }
    protected = {key: True for key in PROTECTED_CARD_FIELDS}
    return Entry(
        uuid=uuid or _new_uuid(),
        title=title,
        username=cardholder,
        password=number,
        notes=notes,
        custom=custom,
        custom_protected=protected,
        entry_type="card",
        group_path=CARD_GROUP,
    )


def card_from_entry(entry: Entry) -> dict[str, str]:
    custom = entry.custom or {}
    return {
        "nickname": custom.get("Nickname") or entry.title,
        "cardholder": custom.get("Cardholder") or entry.username,
        "number": custom.get("CardNumber") or entry.password,
        "exp_month": custom.get("ExpiryMonth") or "",
        "exp_year": custom.get("ExpiryYear") or "",
        "cvv": custom.get("CVV") or "",
        "brand": custom.get("Brand") or "",
        "billing_address": custom.get("BillingAddress") or "",
        "notes": entry.notes,
        "masked": mask_card_number(custom.get("CardNumber") or entry.password),
    }


def is_card(entry: Entry) -> bool:
    return entry.entry_type == "card" or entry.group_path == CARD_GROUP
