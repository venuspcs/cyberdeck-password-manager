"""Package version."""

from pathlib import Path

_VERSION_FILE = Path(__file__).resolve().parent.parent / "VERSION"


def _read_version() -> str:
    try:
        return _VERSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return "1.0.0"


VERSION = _read_version()
APP_NAME = "Cyberdeck Password Manager"
APP_ID = "org.cyberdeck.PasswordManager"
