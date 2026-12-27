"""Clipboard helper with auto-clear."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from typing import Optional

_timer: Optional[threading.Timer] = None
_last: str = ""


def _copy_cmd() -> list[str] | None:
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--input"]
    return None


def copy_text(text: str, clear_after: int = 15) -> bool:
    global _timer, _last
    cmd = _copy_cmd()
    if cmd is None:
        return False
    subprocess.run(cmd, input=text.encode("utf-8"), check=False)
    _last = text
    if _timer is not None:
        _timer.cancel()
    if clear_after > 0:
        _timer = threading.Timer(clear_after, clear_if_unchanged, args=(text,))
        _timer.daemon = True
        _timer.start()
    return True


def clear_if_unchanged(expected: str) -> None:
    # Best-effort clear. Reading clipboard may fail without a display.
    cmd_paste: list[str] | None = None
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-paste"):
        cmd_paste = ["wl-paste", "--no-newline"]
    elif shutil.which("xclip"):
        cmd_paste = ["xclip", "-selection", "clipboard", "-o"]
    current = expected
    if cmd_paste:
        try:
            current = subprocess.check_output(cmd_paste, stderr=subprocess.DEVNULL).decode("utf-8")
        except Exception:
            current = expected
    if current == expected:
        copy_text("", clear_after=0)
