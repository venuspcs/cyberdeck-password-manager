"""Theme helpers shared by the desktop UI and tests."""

from __future__ import annotations


def theme_toggle_label(current: str) -> str:
    """Return the mode the toggle will switch to."""
    return "Light Mode" if current == "dark" else "Dark Mode"


def theme_toggle_tooltip(current: str) -> str:
    destination = theme_toggle_label(current)
    return f"Switch to {destination}"
