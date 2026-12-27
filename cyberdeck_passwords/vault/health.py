"""Password health, reuse, and weakness audit."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from cyberdeck_passwords.vault.generator import estimate_entropy, strength_label
from cyberdeck_passwords.vault.kdbx import Entry

COMMON = {
    "password",
    "password1",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "abc123",
    "letmein",
    "welcome",
    "admin",
    "iloveyou",
    "monkey",
    "dragon",
    "login",
    "passw0rd",
}


@dataclass
class HealthIssue:
    entry_uuid: str
    title: str
    kind: str
    detail: str


@dataclass
class HealthReport:
    total: int = 0
    weak: int = 0
    reused: int = 0
    expired: int = 0
    missing_totp_hint: int = 0
    issues: list[HealthIssue] = field(default_factory=list)

    @property
    def score(self) -> int:
        if self.total == 0:
            return 100
        penalty = (self.weak * 12) + (self.reused * 10) + (self.expired * 6)
        return max(0, 100 - min(100, penalty))


def audit_entries(entries: list[Entry]) -> HealthReport:
    scored = [entry for entry in entries if entry.entry_type != "card"]
    report = HealthReport(total=len(scored))
    by_password: dict[str, list[Entry]] = defaultdict(list)
    for entry in scored:
        if entry.password:
            by_password[entry.password].append(entry)
        label = strength_label(entry.password) if entry.password else "Weak"
        entropy = estimate_entropy(entry.password) if entry.password else 0
        if entry.password and (entry.password.lower() in COMMON or entropy < 40 or len(entry.password) < 8):
            report.weak += 1
            report.issues.append(
                HealthIssue(entry.uuid, entry.title or "(untitled)", "weak", f"{label} password")
            )
        if entry.expires:
            report.expired += 1
            report.issues.append(
                HealthIssue(entry.uuid, entry.title or "(untitled)", "expired", "Entry is marked expired")
            )
        if entry.url and not entry.otp and entry.entry_type == "login":
            report.missing_totp_hint += 1
    for password, group in by_password.items():
        if password and len(group) > 1:
            report.reused += len(group)
            titles = ", ".join(e.title or "(untitled)" for e in group)
            for entry in group:
                report.issues.append(
                    HealthIssue(entry.uuid, entry.title or "(untitled)", "reused", f"Reused across: {titles}")
                )
    return report
