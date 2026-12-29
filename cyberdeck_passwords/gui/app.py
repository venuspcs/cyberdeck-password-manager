"""GTK4 desktop application for Cyberdeck Password Manager."""

from __future__ import annotations

import json
import os
import sys
import webbrowser
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from cyberdeck_passwords.browser_integration import (
    apply_browser_integration,
    detect_installed_browsers,
    policy_status,
    write_user_policies,
)
from cyberdeck_passwords.gui.file_dialog import PATH_FIELDS, choose_path
from cyberdeck_passwords.gui.theme import theme_toggle_label, theme_toggle_tooltip
from cyberdeck_passwords.paths import default_vault_path, settings_path
from cyberdeck_passwords.vault.browser_profiles import (
    import_selected_profiles,
    list_import_profiles,
    picker_profile_rows,
    profile_from_folder,
)
from cyberdeck_passwords.vault.cards import CARD_GROUP, card_from_entry, entry_from_card, mask_card_number
from cyberdeck_passwords.vault.clipboard import copy_text
from cyberdeck_passwords.vault.generator import GeneratorOptions, generate_password, strength_label
from cyberdeck_passwords.vault.importers import import_path, merge_imported
from cyberdeck_passwords.vault.kdbx import Entry, _new_uuid
from cyberdeck_passwords.vault.store import Vault, VaultError
from cyberdeck_passwords.vault.totp import totp_from_entry_secret
from cyberdeck_passwords.version import APP_NAME, VERSION

WHY_FREE = "https://www.veteranprepper.org/p/why-its-free.html"
COMPACT_WIDTH = 900


class PathField(Gtk.Overlay):
    """Single-line path value that wraps so the full path stays visible."""

    def __init__(self, placeholder: str = "") -> None:
        super().__init__()
        self.add_css_class("path-field")
        self.set_hexpand(True)
        self.view = Gtk.TextView()
        self.view.set_wrap_mode(Gtk.WrapMode.CHAR)
        self.view.set_accepts_tab(False)
        self.view.set_hexpand(True)
        self.view.set_top_margin(6)
        self.view.set_bottom_margin(6)
        self.view.set_left_margin(8)
        self.view.set_right_margin(8)
        self.view.add_css_class("path-field-view")
        self.set_child(self.view)
        self._hint = Gtk.Label(label=placeholder)
        self._hint.add_css_class("muted")
        self._hint.set_halign(Gtk.Align.START)
        self._hint.set_valign(Gtk.Align.CENTER)
        self._hint.set_margin_start(10)
        self._hint.set_can_target(False)
        self._hint.set_wrap(True)
        self.add_overlay(self._hint)
        keys = Gtk.EventControllerKey()
        keys.connect("key-pressed", self._on_key)
        self.view.add_controller(keys)
        self._fit_pending = False
        self._fit_retries = 0
        self.view.get_buffer().connect("changed", self._on_text_changed)
        self.connect("map", self._on_map)
        self.connect("notify::width", lambda *_: self._queue_fit())
        self.view.connect("notify::width", lambda *_: self._queue_fit())
        self._sync_hint()

    def _on_key(self, _controller, keyval, _keycode, _state) -> bool:
        return keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter)

    def _on_text_changed(self, *_args) -> None:
        self._sync_hint()
        self._queue_fit()

    def _sync_hint(self) -> None:
        self._hint.set_visible(not self.get_text())

    def _on_map(self, *_args) -> None:
        self._queue_fit()
        GLib.timeout_add(60, self._refit_once)
        GLib.timeout_add(220, self._refit_once)

    def _refit_once(self) -> bool:
        self._queue_fit()
        return False

    def _queue_fit(self) -> None:
        if self._fit_pending:
            return
        self._fit_pending = True
        GLib.idle_add(self._fit_height)

    def _wrap_width(self) -> int:
        width = self.view.get_width()
        if width <= 1:
            width = self.get_width()
        root = self.get_root()
        if root is not None and root.get_width() > 1 and width > 1:
            # A parent can stay wider than the window for a frame and clip the path.
            width = min(width, max(48, root.get_width() - 16))
        return width

    def _fit_height(self) -> bool:
        """Grow the field so a wrapped path stays fully visible."""
        self._fit_pending = False
        width = self._wrap_width()
        if width <= 1:
            if self._fit_retries < 8:
                self._fit_retries += 1
                GLib.timeout_add(40, self._refit_once)
            return False
        text = self.get_text() or " "
        layout = self.view.create_pango_layout(text)
        inner = max(8, width - self.view.get_left_margin() - self.view.get_right_margin())
        layout.set_width(inner * Pango.SCALE)
        layout.set_wrap(Pango.WrapMode.CHAR)
        _pixel_w, pixel_h = layout.get_pixel_size()
        height = pixel_h + self.view.get_top_margin() + self.view.get_bottom_margin() + 4
        height = max(height, int(36 * read_text_scale()))
        if self.view.get_size_request()[1] != height:
            self.view.set_size_request(-1, height)
        if self.get_size_request()[1] != height:
            self.set_size_request(-1, height)
        allocated = self.view.get_height()
        if allocated > 1 and allocated + 1 < height and self._fit_retries < 8:
            self._fit_retries += 1
            GLib.timeout_add(40, self._refit_once)
        else:
            self._fit_retries = 0
        return False

    def get_text(self) -> str:
        buf = self.view.get_buffer()
        start, end = buf.get_bounds()
        return buf.get_text(start, end, True).replace("\n", "")

    def set_text(self, text: str) -> None:
        self.view.get_buffer().set_text(text or "")
        self._queue_fit()

    def set_placeholder_text(self, text: str) -> None:
        self._hint.set_text(text)
        self._sync_hint()


def layout_is_compact(width: int, forced: bool = False) -> bool:
    return bool(forced) or (width > 1 and width < COMPACT_WIDTH)


def compact_nav_uses_picker(scale: float | None = None) -> bool:
    """At 200% text, a stacked compact nav hides the page. Use one page picker."""
    value = read_text_scale() if scale is None else scale
    return value >= 1.75


def read_text_scale() -> float:
    override = os.environ.get("CYBERDECK_TEXT_SCALE", "").strip()
    if override:
        try:
            return max(1.0, float(override))
        except ValueError:
            return 1.0
    try:
        import subprocess

        raw = subprocess.check_output(
            ["gsettings", "get", "org.gnome.desktop.interface", "text-scaling-factor"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return max(1.0, float(raw))
    except Exception:
        return 1.0

LIGHT = {
    "bg": "#F3F4F6",
    "surface": "#FFFFFF",
    "text": "#1A1A1A",
    "muted": "#3F3F46",
    "border": "#6B7280",
    "hover": "#E5E7EB",
    "accent": "#0B5F8A",
    "accentText": "#FFFFFF",
    "accentSoft": "#D6EAF5",
    "input": "#FFFFFF",
    "focus": "#0B5F8A",
    "ok": "#0F6B3C",
    "warn": "#8A4B08",
    "bad": "#9B1C1C",
    "badSoft": "#FDECEC",
}

DARK = {
    "bg": "#1B1B1B",
    "surface": "#252525",
    "text": "#F5F5F5",
    "muted": "#D4D4D8",
    "border": "#A1A1AA",
    "hover": "#333333",
    "accent": "#4DB8E8",
    "accentText": "#10202A",
    "accentSoft": "#1E3A4A",
    "input": "#1F1F1F",
    "focus": "#7DD3FC",
    "ok": "#6EE7B7",
    "warn": "#FBBF24",
    "bad": "#FCA5A5",
    "badSoft": "#3F1D1D",
}


def load_settings() -> dict:
    path = settings_path()
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {"theme": "system", "auto_lock_seconds": 300, "clipboard_seconds": 15}


def save_settings(data: dict) -> None:
    settings_path().write_text(json.dumps(data, indent=2), encoding="utf-8")


def system_prefers_dark() -> bool:
    settings = Gtk.Settings.get_default()
    if settings is not None:
        try:
            return bool(settings.get_property("gtk-application-prefer-dark-theme"))
        except Exception:
            pass
    return os.environ.get("GTK_THEME", "").lower().endswith("dark")


class PasswordApp(Gtk.Application):
    def __init__(
        self,
        demo: bool = False,
        theme: str | None = None,
        compact: bool = False,
        page: str | None = None,
    ) -> None:
        super().__init__(application_id="org.cyberdeck.PasswordManager", flags=Gio.ApplicationFlags.FLAGS_NONE)
        self.demo = demo
        self.force_theme = theme
        self.force_compact = compact
        self.compact = compact
        self._layout_busy = False
        self.start_page = page or "vault"
        self.settings = load_settings()
        self.vault = Vault(default_vault_path() if not demo else Path("/tmp/cyberdeck-passwords-demo.kdbx"))
        self.selected: Entry | None = None
        self.provider = Gtk.CssProvider()
        self.window: Gtk.ApplicationWindow | None = None

    def do_activate(self) -> None:  # noqa: N802
        if self.demo:
            self._prepare_demo()
        self.window = Gtk.ApplicationWindow(application=self, title=APP_NAME)
        self.window.add_css_class("cdpw")
        if self.compact:
            self.window.add_css_class("compact")
        self.window.set_default_size(480 if self.compact else 1280, 800 if self.compact else 860)
        self.window.set_size_request(320, 480)
        self.window.connect("notify::default-width", self._on_window_width)
        GLib.timeout_add(200, self._watch_window_width)
        self._apply_theme()
        if self.vault.path.exists() and self.vault.locked and not self.demo:
            self._show_unlock()
        elif self.vault.locked:
            self._show_unlock()
        else:
            self._show_main()
        self.window.present()

    def _prepare_demo(self) -> None:
        path = Path("/tmp/cyberdeck-passwords-demo.kdbx")
        if path.exists():
            path.unlink()
        from cyberdeck_passwords.vault.kdbx import KdfParams
        from cyberdeck_passwords.vault.crypto import ARGON2ID_UUID

        self.vault = Vault(path, auto_lock_seconds=0)
        self.vault.create(
            "demo-password",
            kdf=KdfParams(uuid=ARGON2ID_UUID, iterations=2, memory=8 * 1024 * 1024, parallelism=1),
        )
        samples = [] if os.environ.get("CYBERDECK_DEMO_EMPTY") == "1" else [
            Entry(uuid=_new_uuid(), title="Mail", username="alex", password="CorrectHorseBattery!", url="https://mail.example", otp="JBSWY3DPEHPK3PXP", entry_type="login"),
            Entry(uuid=_new_uuid(), title="Bank", username="alex.navy", password="weak", url="https://bank.example", entry_type="login"),
            Entry(uuid=_new_uuid(), title="Home Wi-Fi", username="", password="cedar-lantern-frost", entry_type="wifi"),
            Entry(uuid=_new_uuid(), title="Git SSH", username="git", password="", notes="ed25519 key stored as attachment", entry_type="ssh"),
            Entry(uuid=_new_uuid(), title="Recovery notes", notes="Offline recovery codes live in this note.", entry_type="note"),
            entry_from_card(
                nickname="Navy Visa",
                cardholder="Alex Navy",
                number="4111111111111111",
                exp_month="12",
                exp_year="2029",
                cvv="123",
                brand="Visa",
                billing_address="1 Harbor Way",
                notes="Demo payment card",
            ),
        ]
        folders = {"login": "Logins", "wifi": "Wi-Fi", "ssh": "SSH", "note": "Notes", "card": CARD_GROUP}
        for entry in samples:
            self.vault.add_entry(entry, folder=folders.get(entry.entry_type, "Logins"))

    def _theme_name(self) -> str:
        if self.force_theme in {"light", "dark"}:
            return self.force_theme
        choice = self.settings.get("theme", "system")
        if choice == "system":
            return "dark" if system_prefers_dark() else "light"
        return choice

    def _apply_theme(self) -> None:
        palette = DARK if self._theme_name() == "dark" else LIGHT
        css = Path(__file__).with_name("theme.css").read_text(encoding="utf-8")
        # Replace longer tokens first so @accent does not clobber @accentText/@accentSoft.
        for key, value in sorted(palette.items(), key=lambda item: len(item[0]), reverse=True):
            css = css.replace(f"@{key}", value)
        scale = read_text_scale()
        if scale > 1.01:
            css += (
                f"\nwindow.cdpw, window.cdpw * {{ font-size: {11 * scale:.1f}px; }}\n"
                f"window.cdpw .title {{ font-size: {20 * scale:.1f}px; }}\n"
                f"window.cdpw .subtitle, window.cdpw .muted {{ font-size: {13 * scale:.1f}px; }}\n"
                f"window.cdpw .health-score {{ font-size: {32 * scale:.1f}px; }}\n"
                f"window.cdpw button.why-free {{ font-size: {11 * scale:.1f}px; }}\n"
            )
        self.provider.load_from_data(css.encode("utf-8"))
        display = Gdk.Display.get_default()
        if display is not None:
            Gtk.StyleContext.add_provider_for_display(display, self.provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        gtk_settings = Gtk.Settings.get_default()
        if gtk_settings is not None:
            gtk_settings.set_property("gtk-application-prefer-dark-theme", self._theme_name() == "dark")
        self._refresh_theme_button()

    def _watch_window_width(self) -> bool:
        if self.window is not None:
            self._on_window_width(self.window, None)
        return True

    def _on_window_width(self, window, _pspec) -> None:
        if self._layout_busy or self.vault.locked:
            return
        width = window.get_width()
        want = layout_is_compact(width, self.force_compact)
        if want == self.compact:
            return
        page = "vault"
        if hasattr(self, "stack"):
            page = self.stack.get_visible_child_name() or "vault"
        self.compact = want
        if want:
            window.add_css_class("compact")
        else:
            window.remove_css_class("compact")
        self.start_page = page
        self._layout_busy = True
        try:
            self._show_main()
        finally:
            self._layout_busy = False

    def _refresh_theme_button(self) -> None:
        btn = getattr(self, "theme_btn", None)
        if btn is None:
            return
        current = self._theme_name()
        btn.set_label(theme_toggle_label(current))
        btn.set_tooltip_text(theme_toggle_tooltip(current))

    def _clear(self) -> Gtk.Box:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        root.add_css_class("cdpw-root")
        root.set_overflow(Gtk.Overflow.HIDDEN)
        assert self.window is not None
        self.window.set_child(root)
        return root

    def _why_button(self) -> Gtk.Button:
        btn = Gtk.Button(label="Why it's free")
        btn.add_css_class("why-free")
        btn.set_halign(Gtk.Align.END)
        btn.set_tooltip_text("Why It's Free!")
        btn.connect("clicked", lambda *_: webbrowser.open(WHY_FREE))
        return btn

    def _show_unlock(self) -> None:
        root = self._clear()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(48)
        box.set_margin_bottom(16)
        box.set_margin_start(24)
        box.set_margin_end(24)
        box.set_valign(Gtk.Align.CENTER)
        title = Gtk.Label(label=APP_NAME)
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        sub = Gtk.Label(label="Unlock the local vault. Nothing leaves this computer.")
        sub.add_css_class("subtitle")
        sub.set_halign(Gtk.Align.START)
        sub.set_wrap(True)
        self.unlock_error = Gtk.Label(label="")
        self.unlock_error.add_css_class("banner-error")
        self.unlock_error.set_visible(False)
        self.password_entry = Gtk.PasswordEntry()
        self.password_entry.set_property("placeholder-text", "Master password")
        self.password_entry.set_show_peek_icon(True)
        self.password_entry.connect("activate", lambda *_: self._unlock())
        unlock_btn = Gtk.Button(label="Unlock")
        unlock_btn.add_css_class("primary")
        unlock_btn.connect("clicked", lambda *_: self._unlock())
        create_btn = Gtk.Button(label="Create vault")
        create_btn.add_css_class("secondary")
        create_btn.connect("clicked", lambda *_: self._create())
        actions = self._button_grid([unlock_btn, create_btn], columns=2)
        box.append(title)
        box.append(sub)
        box.append(self.password_entry)
        box.append(self.unlock_error)
        box.append(actions)
        root.append(box)
        spacer = Gtk.Box()
        spacer.set_vexpand(True)
        root.append(spacer)
        footer = Gtk.Box()
        footer.set_margin_end(12)
        footer.set_margin_bottom(12)
        footer.append(self._why_button())
        root.append(footer)
        self.password_entry.grab_focus()

    def _unlock(self) -> None:
        password = self.password_entry.get_text()
        try:
            if not self.vault.path.exists():
                self._set_unlock_error("No vault exists yet. Create one to get started.")
                return
            self.vault.unlock(password)
            self._show_main()
        except VaultError as exc:
            self._set_unlock_error(str(exc))

    def _create(self) -> None:
        password = self.password_entry.get_text()
        if len(password) < 8:
            self._set_unlock_error("Use a master password with at least 8 characters.")
            return
        self.vault.create(password)
        self._show_main()

    def _set_unlock_error(self, message: str) -> None:
        self.unlock_error.set_text(message)
        self.unlock_error.set_visible(True)

    def _show_main(self) -> None:
        root = self._clear()
        toolbar = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL if self.compact else Gtk.Orientation.HORIZONTAL,
            spacing=8,
        )
        toolbar.add_css_class("toolbar")
        brand = Gtk.Label(label=APP_NAME)
        brand.add_css_class("title")
        brand.set_halign(Gtk.Align.START)
        brand.set_hexpand(True)
        brand.set_wrap(True)
        brand.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        self.search = Gtk.SearchEntry()
        self.search.set_placeholder_text("Search vault")
        self.search.set_hexpand(True)
        self.search.set_size_request(72, -1)
        self.search.connect("search-changed", lambda *_: self._refresh_list())
        lock_btn = Gtk.Button(label="Lock")
        lock_btn.add_css_class("secondary")
        lock_btn.connect("clicked", lambda *_: self._lock())
        theme_btn = Gtk.Button(label=theme_toggle_label(self._theme_name()))
        theme_btn.add_css_class("secondary")
        theme_btn.set_tooltip_text(theme_toggle_tooltip(self._theme_name()))
        theme_btn.set_hexpand(False)
        theme_btn.connect("clicked", lambda *_: self._cycle_theme())
        self.theme_btn = theme_btn
        direct_btn = Gtk.Button(label="Import Directly from Chrome/Firefox")
        direct_btn.add_css_class("primary")
        direct_btn.set_tooltip_text("Import logins from installed Chrome, Chromium, Brave, Edge, Firefox, and forks")
        direct_btn.connect("clicked", lambda *_: self._open_direct_import())
        self._keep_full_label(direct_btn)
        self.direct_import_btn = direct_btn
        menu_btn = Gtk.MenuButton()
        menu_btn.set_label("Menu")
        menu_btn.set_tooltip_text("App menu")
        menu_pop = Gtk.Popover()
        menu_import = Gtk.Button(label="Import Directly from Chrome/Firefox")
        menu_import.add_css_class("secondary")
        self._keep_full_label(menu_import)
        menu_import.connect("clicked", lambda *_: (menu_pop.popdown(), self._open_direct_import()))
        menu_pop.set_child(menu_import)
        menu_btn.set_popover(menu_pop)
        self.menu_import_btn = menu_import
        if self.compact:
            toolbar.append(brand)
            self.search.set_hexpand(True)
            toolbar.append(self.search)
            for btn in (menu_btn, theme_btn, lock_btn):
                child = btn.get_child() if isinstance(btn, Gtk.Button) else None
                if isinstance(btn, Gtk.MenuButton):
                    child = btn.get_child()
                if isinstance(child, Gtk.Label):
                    child.set_wrap(True)
                    child.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            tool_columns = 1 if read_text_scale() >= 1.75 else 3
            toolbar.append(self._button_grid([menu_btn, theme_btn, lock_btn], columns=tool_columns, homogeneous=False))
            direct_btn.set_hexpand(True)
            toolbar.append(direct_btn)
        else:
            toolbar.append(brand)
            toolbar.append(self.search)
            toolbar.append(direct_btn)
            toolbar.append(menu_btn)
            toolbar.append(theme_btn)
            toolbar.append(lock_btn)
        root.append(toolbar)

        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        body.set_vexpand(True)
        content = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL if not self.compact else Gtk.Orientation.VERTICAL)
        content.set_vexpand(True)
        content.set_hexpand(True)
        content.set_halign(Gtk.Align.FILL)
        content.set_overflow(Gtk.Overflow.HIDDEN)
        self.nav_buttons = {}
        self.nav_drop = None
        self._nav_sync = False
        nav_items = (
            ("vault", "Vault"),
            ("generator", "Generator"),
            ("health", "Health"),
            ("cards", "Payment Cards"),
            ("import", "Import"),
            ("sync", "Sync"),
            ("settings", "Settings"),
            ("about", "About"),
        )
        self.nav_keys = [key for key, _label in nav_items]
        if self.compact and compact_nav_uses_picker():
            sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            sidebar.add_css_class("sidebar")
            page_label = Gtk.Label(label="Page")
            page_label.set_halign(Gtk.Align.START)
            page_label.add_css_class("muted")
            drop = Gtk.DropDown.new_from_strings([label for _key, label in nav_items])
            drop.set_hexpand(True)
            drop.set_tooltip_text("Choose a page")
            drop.connect("notify::selected", self._on_nav_drop)
            sidebar.append(page_label)
            sidebar.append(drop)
            self.nav_drop = drop
        elif self.compact:
            sidebar = Gtk.Grid()
            sidebar.set_column_spacing(4)
            sidebar.set_row_spacing(4)
            sidebar.set_column_homogeneous(True)
            sidebar.add_css_class("sidebar")
            nav_columns = 2
            for index, (key, label) in enumerate(nav_items):
                btn = Gtk.Button(label=label)
                btn.add_css_class("nav-btn")
                btn.set_hexpand(True)
                self._wrap_button_label(btn)
                btn.connect("clicked", lambda _b, k=key: self._show_page(k))
                sidebar.attach(btn, index % nav_columns, index // nav_columns, 1, 1)
                self.nav_buttons[key] = btn
        else:
            sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            sidebar.add_css_class("sidebar")
            sidebar.set_size_request(max(140, int(148 * read_text_scale())), -1)
            for key, label in nav_items:
                btn = Gtk.Button(label=label)
                btn.add_css_class("nav-btn")
                self._wrap_button_label(btn)
                btn.connect("clicked", lambda _b, k=key: self._show_page(k))
                sidebar.append(btn)
                self.nav_buttons[key] = btn
        body.set_hexpand(True)
        body.set_halign(Gtk.Align.FILL)
        body.set_overflow(Gtk.Overflow.HIDDEN)
        content.append(sidebar)
        self.stack = Gtk.Stack()
        self.stack.set_hexpand(True)
        self.stack.set_vexpand(True)
        self.stack.set_halign(Gtk.Align.FILL)
        self.stack.set_overflow(Gtk.Overflow.HIDDEN)
        self.stack.set_vhomogeneous(False)
        self.stack.set_hhomogeneous(False)
        self.stack.add_named(self._page_vault(), "vault")
        self.stack.add_named(self._page_generator(), "generator")
        self.stack.add_named(self._page_health(), "health")
        self.stack.add_named(self._page_cards(), "cards")
        self.stack.add_named(self._page_import(), "import")
        self.stack.add_named(self._page_sync(), "sync")
        self.stack.add_named(self._page_settings(), "settings")
        self.stack.add_named(self._page_about(), "about")
        content.append(self.stack)
        body.append(content)
        body_scroll = Gtk.ScrolledWindow()
        body_scroll.set_child(body)
        body_scroll.set_vexpand(True)
        body_scroll.set_hexpand(True)
        body_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        body_scroll.set_propagate_natural_width(False)
        body_scroll.set_propagate_natural_height(False)
        body_scroll.set_min_content_width(80)
        body_scroll.set_min_content_height(72)
        body_scroll.set_overflow(Gtk.Overflow.HIDDEN)
        viewport = body_scroll.get_child()
        if viewport is not None:
            viewport.set_overflow(Gtk.Overflow.HIDDEN)
        self.body_scroll = body_scroll
        root.append(body_scroll)
        why_row = Gtk.Box()
        why_row.add_css_class("footer")
        why_row.set_margin_end(12)
        why_row.set_margin_bottom(8)
        why_row.set_margin_top(4)
        why_spacer = Gtk.Box()
        why_spacer.set_hexpand(True)
        why_row.append(why_spacer)
        why_row.append(self._why_button())
        root.append(why_row)
        start = self.start_page if self.start_page in self.nav_keys else "vault"
        if self.start_page == "direct-import":
            start = "import"
        self._show_page(start)
        self._refresh_list()
        if self.start_page == "direct-import":
            GLib.idle_add(lambda: (self._open_direct_import(), False)[1])
        first = self.listbox.get_row_at_index(0)
        if first is not None:
            self.listbox.select_row(first)

    def _on_nav_drop(self, dropdown: Gtk.DropDown, _pspec) -> None:
        if self._nav_sync:
            return
        index = int(dropdown.get_selected())
        if 0 <= index < len(self.nav_keys):
            self._show_page(self.nav_keys[index])

    def _show_page(self, name: str) -> None:
        self.stack.set_visible_child_name(name)
        for key, btn in self.nav_buttons.items():
            if key == name:
                btn.add_css_class("active")
            else:
                btn.remove_css_class("active")
        if self.nav_drop is not None and name in self.nav_keys:
            index = self.nav_keys.index(name)
            if int(self.nav_drop.get_selected()) != index:
                self._nav_sync = True
                try:
                    self.nav_drop.set_selected(index)
                finally:
                    self._nav_sync = False
        if name == "health":
            self._refresh_health()
        if name == "cards":
            self._refresh_cards()
        if name == "settings" and hasattr(self, "settings_scroll"):
            def _scroll_settings_top() -> bool:
                adj = self.settings_scroll.get_vadjustment()
                adj.set_value(0)
                return False

            GLib.idle_add(_scroll_settings_top)

    def _page_vault(self) -> Gtk.Widget:
        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL if not self.compact else Gtk.Orientation.VERTICAL)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        left.add_css_class("content")
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        add_btn = Gtk.Button(label="Add entry")
        add_btn.add_css_class("primary")
        add_btn.connect("clicked", lambda *_: self._new_entry())
        header.append(add_btn)
        left.append(header)
        self.listbox = Gtk.ListBox()
        self.listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.listbox.connect("row-selected", self._on_select)
        scroll = Gtk.ScrolledWindow()
        scroll.set_child(self.listbox)
        scroll.set_vexpand(True)
        self._shrink_scroll(scroll)
        left.append(scroll)
        self.empty_label = Gtk.Label(label="No entries match this search.")
        self.empty_label.add_css_class("banner-empty")
        self.empty_label.set_wrap(True)
        self.empty_label.set_halign(Gtk.Align.START)
        left.append(self.empty_label)
        self.empty_import_btn = Gtk.Button(label="Import Directly from Chrome/Firefox")
        self.empty_import_btn.add_css_class("primary")
        self.empty_import_btn.set_hexpand(True)
        self.empty_import_btn.set_tooltip_text("Import logins from installed browsers without exporting a CSV")
        self.empty_import_btn.connect("clicked", lambda *_: self._open_direct_import())
        self._keep_full_label(self.empty_import_btn)
        left.append(self.empty_import_btn)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        right.add_css_class("content")
        self.detail_title = Gtk.Label(label="Select an entry")
        self.detail_title.add_css_class("title")
        self.detail_title.set_halign(Gtk.Align.START)
        self._wrap_label(self.detail_title)
        self.field_title = self._labeled_entry("Title")
        self.field_user = self._labeled_entry("Username")
        self.field_pass = self._labeled_entry("Password", password=True)
        self.field_url = self._labeled_entry("URL")
        self.field_otp = self._labeled_entry("TOTP secret")
        self.field_notes = Gtk.TextView()
        self.field_notes.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        notes_scroll = Gtk.ScrolledWindow()
        notes_scroll.set_min_content_height(96 if read_text_scale() >= 1.75 else 56)
        notes_scroll.set_child(self.field_notes)
        notes_scroll.set_propagate_natural_height(self.compact)
        notes_scroll.set_propagate_natural_width(False)
        if self.compact:
            notes_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.NEVER)
        self.totp_label = Gtk.Label(label="")
        self.totp_label.add_css_class("subtitle")
        self.totp_label.set_halign(Gtk.Align.START)
        save_btn = Gtk.Button(label="Save")
        save_btn.add_css_class("primary")
        save_btn.connect("clicked", lambda *_: self._save_entry())
        copy_btn = Gtk.Button(label="Copy password")
        copy_btn.add_css_class("secondary")
        copy_btn.connect("clicked", lambda *_: self._copy_password())
        totp_btn = Gtk.Button(label="Copy TOTP")
        totp_btn.add_css_class("secondary")
        totp_btn.connect("clicked", lambda *_: self._copy_totp())
        del_btn = Gtk.Button(label="Delete")
        del_btn.add_css_class("secondary")
        del_btn.connect("clicked", lambda *_: self._delete_entry())
        action_columns = 1 if read_text_scale() >= 1.75 else 2
        actions = self._button_grid([save_btn, copy_btn, totp_btn, del_btn], columns=action_columns)
        right.append(self.detail_title)
        right.append(self.field_title[0])
        right.append(self.field_user[0])
        right.append(self.field_pass[0])
        right.append(self.field_url[0])
        right.append(self.field_otp[0])
        right.append(Gtk.Label(label="Notes", xalign=0))
        right.append(notes_scroll)
        right.append(self.totp_label)
        right.append(actions)
        left.set_size_request(96, -1)
        right.set_size_request(96, -1)
        if self.compact:
            # A vertical paned clips the entry list at large text sizes.
            # Stack the list and the editor so the body scroller can reach both.
            vault_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            vault_box.set_hexpand(True)
            vault_box.append(left)
            vault_box.append(right)
            return vault_box
        right_scroll = Gtk.ScrolledWindow()
        right_scroll.set_child(right)
        right_scroll.set_hexpand(True)
        right_scroll.set_vexpand(True)
        self._shrink_scroll(right_scroll)
        paned.set_hexpand(True)
        paned.set_start_child(left)
        paned.set_end_child(right_scroll)
        paned.set_resize_start_child(True)
        paned.set_resize_end_child(True)
        paned.set_shrink_start_child(True)
        paned.set_shrink_end_child(True)
        paned.set_position(420)
        return paned

    def _wrap_button_label(self, button: Gtk.Button) -> None:
        child = button.get_child()
        if isinstance(child, Gtk.Label):
            child.set_ellipsize(Pango.EllipsizeMode.NONE)
            child.set_wrap(True)
            child.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            child.set_justify(Gtk.Justification.CENTER)

    def _keep_full_label(self, button: Gtk.Button) -> None:
        button.set_hexpand(True)
        self._wrap_button_label(button)

    def _wrap_label(self, label: Gtk.Label) -> Gtk.Label:
        label.set_wrap(True)
        label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        label.set_halign(Gtk.Align.START)
        label.set_xalign(0)
        return label

    def _button_grid(self, widgets: list[Gtk.Widget], columns: int = 2, homogeneous: bool = True) -> Gtk.Grid:
        grid = Gtk.Grid()
        grid.set_column_spacing(8)
        grid.set_row_spacing(8)
        grid.set_column_homogeneous(homogeneous)
        grid.set_hexpand(True)
        for index, widget in enumerate(widgets):
            widget.set_hexpand(True)
            grid.attach(widget, index % columns, index // columns, 1, 1)
        return grid

    def _shrink_scroll(self, scroll: Gtk.ScrolledWindow) -> Gtk.ScrolledWindow:
        scroll.set_propagate_natural_width(False)
        scroll.set_min_content_width(80)
        scroll.set_hexpand(True)
        # Compact windows scroll the body as one column. Nested page scrollers
        # keep a viewport taller than the visible body, which hides the last controls.
        if self.compact:
            scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.NEVER)
            scroll.set_propagate_natural_height(True)
            scroll.set_min_content_height(0)
            scroll.set_vexpand(False)
        else:
            scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            scroll.set_propagate_natural_height(False)
            scroll.set_min_content_height(72)
            scroll.set_vexpand(True)
        return scroll

    def _labeled_entry(self, label: str, password: bool = False):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        lab = Gtk.Label(label=label)
        lab.set_halign(Gtk.Align.START)
        widget = Gtk.PasswordEntry() if password else Gtk.Entry()
        if password:
            widget.set_show_peek_icon(True)
        widget.set_hexpand(True)
        if hasattr(widget, "set_width_chars"):
            widget.set_width_chars(8)
        box.append(lab)
        box.append(widget)
        return box, widget

    def _refresh_list(self) -> None:
        child = self.listbox.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self.listbox.remove(child)
            child = nxt
        query = self.search.get_text() if hasattr(self, "search") else ""
        entries = self.vault.search(query=query)
        empty = len(entries) == 0
        self.empty_label.set_visible(empty)
        if hasattr(self, "empty_import_btn"):
            vault_empty = len(self.vault.entries()) == 0
            self.empty_import_btn.set_visible(vault_empty)
            if vault_empty:
                self.empty_label.set_text("This vault is empty. Import Directly from Chrome/Firefox to get started.")
        for entry in entries:
            row = Gtk.ListBoxRow()
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.add_css_class("entry-row")
            title = Gtk.Label(label=entry.title or "(untitled)")
            title.set_halign(Gtk.Align.START)
            self._wrap_label(title)
            if entry.entry_type == "card":
                meta_text = mask_card_number(card_from_entry(entry)["number"])
            else:
                meta_text = f"{entry.username}  {entry.url}".strip()
            meta = Gtk.Label(label=meta_text)
            meta.add_css_class("muted")
            meta.set_halign(Gtk.Align.START)
            self._wrap_label(meta)
            box.append(title)
            box.append(meta)
            row.set_child(box)
            row.entry_uuid = entry.uuid  # type: ignore[attr-defined]
            self.listbox.append(row)

    def _on_select(self, _list, row) -> None:
        if row is None:
            return
        entry = self.vault.get(row.entry_uuid)
        self.selected = entry
        self.detail_title.set_text(entry.title or "(untitled)")
        self.field_title[1].set_text(entry.title)
        self.field_user[1].set_text(entry.username)
        self.field_pass[1].set_text(entry.password)
        self.field_url[1].set_text(entry.url)
        self.field_otp[1].set_text(entry.otp)
        buf = self.field_notes.get_buffer()
        buf.set_text(entry.notes)
        if entry.otp:
            try:
                code, remaining = totp_from_entry_secret(entry.otp)
                self.totp_label.set_text(f"TOTP {code}  ({remaining}s)")
            except Exception:
                self.totp_label.set_text("TOTP secret is not valid")
        else:
            self.totp_label.set_text("")

    def _new_entry(self) -> None:
        entry = Entry(uuid=_new_uuid(), title="New login", password=generate_password(), entry_type="login")
        self.vault.add_entry(entry, folder="Logins")
        self._refresh_list()

    def _save_entry(self) -> None:
        if not self.selected:
            return
        start, end = self.field_notes.get_buffer().get_bounds()
        notes = self.field_notes.get_buffer().get_text(start, end, True)
        self.selected.title = self.field_title[1].get_text()
        self.selected.username = self.field_user[1].get_text()
        self.selected.password = self.field_pass[1].get_text()
        self.selected.url = self.field_url[1].get_text()
        self.selected.otp = self.field_otp[1].get_text()
        self.selected.notes = notes
        self.vault.update_entry(self.selected)
        self._refresh_list()

    def _copy_password(self) -> None:
        if self.selected:
            copy_text(self.selected.password, clear_after=int(self.settings.get("clipboard_seconds", 15)))

    def _copy_totp(self) -> None:
        if self.selected and self.selected.otp:
            code, _ = totp_from_entry_secret(self.selected.otp)
            copy_text(code, clear_after=int(self.settings.get("clipboard_seconds", 15)))

    def _delete_entry(self) -> None:
        if self.selected:
            self.vault.delete_entry(self.selected.uuid)
            self.selected = None
            self._refresh_list()

    def _page_generator(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Password generator")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        self.gen_output = Gtk.Entry()
        self.gen_output.set_editable(False)
        self.gen_strength = Gtk.Label(label="")
        self.gen_strength.set_halign(Gtk.Align.START)
        gen_btn = Gtk.Button(label="Generate password")
        gen_btn.add_css_class("primary")
        gen_btn.connect("clicked", lambda *_: self._generate(False))
        self._keep_full_label(gen_btn)
        phrase_btn = Gtk.Button(label="Generate passphrase")
        phrase_btn.add_css_class("secondary")
        phrase_btn.connect("clicked", lambda *_: self._generate(True))
        self._keep_full_label(phrase_btn)
        copy_btn = Gtk.Button(label="Copy")
        copy_btn.add_css_class("secondary")
        copy_btn.connect("clicked", lambda *_: copy_text(self.gen_output.get_text()))
        box.append(title)
        box.append(self.gen_output)
        box.append(self.gen_strength)
        box.append(self._button_grid([gen_btn, phrase_btn, copy_btn], columns=1 if read_text_scale() >= 1.75 else 2))
        self._generate(False)
        return box

    def _generate(self, passphrase: bool) -> None:
        value = generate_password(GeneratorOptions(passphrase=passphrase, length=20, words=6))
        self.gen_output.set_text(value)
        self.gen_strength.set_text(f"Strength: {strength_label(value)}")

    def _page_health(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Password health")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        self.health_score = Gtk.Label(label="")
        self.health_score.add_css_class("health-score")
        self.health_score.set_halign(Gtk.Align.START)
        self.health_list = Gtk.Label(label="")
        self.health_list.set_halign(Gtk.Align.START)
        self.health_list.set_wrap(True)
        box.append(title)
        box.append(self.health_score)
        box.append(self.health_list)
        return box

    def _refresh_health(self) -> None:
        report = self.vault.health()
        self.health_score.set_text(str(report.score))
        if not report.issues:
            self.health_list.set_text("No weak, reused, or expired passwords.")
            return
        lines = [f"{issue.kind}: {issue.title} — {issue.detail}" for issue in report.issues]
        self.health_list.set_text("\n".join(lines))

    def _path_row(self, entry: PathField, field_key: str) -> Gtk.Box:
        stacked = self.compact
        row = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL if stacked else Gtk.Orientation.HORIZONTAL,
            spacing=8,
        )
        entry.set_hexpand(True)
        browse = Gtk.Button(label=PATH_FIELDS[field_key]["browse_label"])
        browse.add_css_class("secondary")
        browse.add_css_class("browse")
        browse.set_tooltip_text(PATH_FIELDS[field_key]["title"])
        browse.set_size_request(int(124 * read_text_scale()), -1)
        browse.set_hexpand(stacked)
        browse.set_halign(Gtk.Align.FILL if stacked else Gtk.Align.CENTER)
        self._wrap_button_label(browse)
        browse.connect("clicked", lambda *_: choose_path(self.window, field_key, entry.set_text))
        row.append(entry)
        row.append(browse)
        return row

    def _page_cards(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Payment Cards")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        help_l = Gtk.Label(label="Cards stay masked until you reveal or copy them. Clipboard copies clear automatically.")
        self._wrap_label(help_l)
        self.cards_list = Gtk.ListBox()
        self.cards_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.cards_list.connect("row-selected", self._on_card_select)
        scroll = Gtk.ScrolledWindow()
        scroll.set_min_content_height(140)
        scroll.set_child(self.cards_list)
        self._shrink_scroll(scroll)
        self.card_detail = Gtk.Label(label="Select a card")
        self.card_detail.set_halign(Gtk.Align.START)
        self._wrap_label(self.card_detail)
        self.card_reveal = False
        reveal_btn = Gtk.Button(label="Reveal")
        reveal_btn.add_css_class("secondary")
        reveal_btn.connect("clicked", lambda *_: self._toggle_card_reveal())
        copy_num = Gtk.Button(label="Copy number")
        copy_num.add_css_class("secondary")
        copy_num.connect("clicked", lambda *_: self._copy_card_field("number"))
        copy_cvv = Gtk.Button(label="Copy CVV")
        copy_cvv.add_css_class("secondary")
        copy_cvv.connect("clicked", lambda *_: self._copy_card_field("cvv"))
        add_btn = Gtk.Button(label="Add card")
        add_btn.add_css_class("primary")
        add_btn.connect("clicked", lambda *_: self._add_demo_or_blank_card())
        box.append(title)
        box.append(help_l)
        box.append(scroll)
        box.append(self.card_detail)
        box.append(self._button_grid([reveal_btn, copy_num, copy_cvv, add_btn], columns=1 if read_text_scale() >= 1.75 else 2))
        self.selected_card: Entry | None = None
        return box

    def _refresh_cards(self) -> None:
        if not hasattr(self, "cards_list"):
            return
        child = self.cards_list.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self.cards_list.remove(child)
            child = nxt
        cards = [entry for entry in self.vault.entries() if entry.entry_type == "card"]
        for entry in cards:
            card = card_from_entry(entry)
            row = Gtk.ListBoxRow()
            label = Gtk.Label(label=f"{card['nickname']}  {card['masked']}")
            label.set_halign(Gtk.Align.START)
            row.set_child(label)
            row.add_css_class("entry-row")
            row.entry_uuid = entry.uuid  # type: ignore[attr-defined]
            self.cards_list.append(row)
        if cards:
            first = self.cards_list.get_row_at_index(0)
            if first is not None:
                self.cards_list.select_row(first)
        else:
            self.card_detail.set_text("No payment cards yet. Import a card export or add a card.")

    def _on_card_select(self, _list, row) -> None:
        if row is None:
            return
        self.selected_card = self.vault.get(row.entry_uuid)
        self.card_reveal = False
        self._render_card_detail()

    def _render_card_detail(self) -> None:
        if not self.selected_card:
            return
        card = card_from_entry(self.selected_card)
        number = card["number"] if self.card_reveal else card["masked"]
        cvv = card["cvv"] if self.card_reveal else ("•••" if card["cvv"] else "")
        self.card_detail.set_text(
            f"{card['nickname']}\n{card['cardholder']}\n{number}\n"
            f"Expires {card['exp_month']}/{card['exp_year']}\nCVV {cvv}\n"
            f"{card['brand']}\n{card['billing_address']}\n{card['notes']}"
        )

    def _toggle_card_reveal(self) -> None:
        self.card_reveal = not self.card_reveal
        self._render_card_detail()

    def _copy_card_field(self, field: str) -> None:
        if not self.selected_card:
            return
        card = card_from_entry(self.selected_card)
        copy_text(card.get(field) or "", clear_after=int(self.settings.get("clipboard_seconds", 15)))

    def _add_demo_or_blank_card(self) -> None:
        card = entry_from_card(nickname="New card", cardholder="", number="")
        self.vault.add_entry(card, folder=CARD_GROUP)
        self._refresh_cards()
        self._refresh_list()

    def _page_import(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Import")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        help_l = Gtk.Label(
            label=(
                "Import logins from Chrome and other Chromium browsers, Firefox and Firefox forks, "
                "Bitwarden, 1Password, or KeePass. Import payment cards from Google, Apple, Bitwarden, "
                "1Password, or a generic card CSV/JSON file."
            )
        )
        help_l.set_wrap(True)
        help_l.set_halign(Gtk.Align.START)
        self.import_kind = Gtk.DropDown.new_from_strings(["Logins and cards", "Logins only", "Cards only"])
        self.import_path = PathField("Path to export file")
        self.import_source_password = Gtk.PasswordEntry()
        self.import_source_password.set_property("placeholder-text", "KeePass source password (if needed)")
        self.import_source_password.set_show_peek_icon(True)
        self.import_status = Gtk.Label(label="")
        self.import_status.set_wrap(True)
        self.import_status.set_halign(Gtk.Align.START)
        btn = Gtk.Button(label="Import file")
        btn.add_css_class("secondary")
        btn.connect("clicked", lambda *_: self._do_import())
        direct_btn = Gtk.Button(label="Import Directly from Chrome/Firefox")
        direct_btn.add_css_class("primary")
        direct_btn.add_css_class("direct-import")
        direct_btn.connect("clicked", lambda *_: self._open_direct_import())
        self._keep_full_label(direct_btn)
        direct_btn.set_hexpand(True)
        manual_btn = Gtk.Button(label="Choose a profile folder manually")
        manual_btn.add_css_class("secondary")
        manual_btn.connect("clicked", lambda *_: self._choose_profile_folder_manually())
        self._keep_full_label(manual_btn)
        csv_label = Gtk.Label(
            label="CSV and file import is a fallback if a browser profile cannot be read. Use Browse… to choose that file."
        )
        csv_label.add_css_class("muted")
        self._wrap_label(csv_label)
        box.append(title)
        box.append(direct_btn)
        box.append(manual_btn)
        box.append(help_l)
        box.append(csv_label)
        box.append(self.import_kind)
        box.append(self._path_row(self.import_path, "import_file"))
        box.append(self.import_source_password)
        box.append(btn)
        box.append(self.import_status)
        scroll = Gtk.ScrolledWindow()
        scroll.set_child(box)
        scroll.set_vexpand(True)
        self._shrink_scroll(scroll)
        return scroll

    def _selected_import_mode(self) -> str:
        index = self.import_kind.get_selected()
        return {0: "both", 1: "logins", 2: "cards"}.get(index, "both")

    def _apply_import_result(self, result) -> None:
        mode = self._selected_import_mode()
        entries = []
        if mode in {"both", "logins"}:
            entries.extend(result.logins)
        if mode in {"both", "cards"}:
            entries.extend(result.cards)
        count = merge_imported(self.vault.database, entries)
        self.vault.save()
        summary = (
            f"Imported {len(result.logins) if mode != 'cards' else 0} logins and "
            f"{len(result.cards) if mode != 'logins' else 0} payment cards."
        )
        if result.guidance:
            summary += " " + result.guidance
        if count == 0 and result.guidance:
            summary = result.guidance
        self.import_status.set_text(summary)
        self._refresh_list()
        self._refresh_cards()

    def _do_import(self) -> None:
        path = self.import_path.get_text().strip()
        source_password = self.import_source_password.get_text() or None
        try:
            result = import_path(path, password=source_password)
            self._apply_import_result(result)
        except Exception as exc:
            self.import_status.set_text(f"Import failed: {exc}")

    def _browser_home(self) -> Path:
        override = os.environ.get("CYBERDECK_PASSWORDS_HOME")
        return Path(override) if override else Path.home()

    def _choose_profile_folder_manually(self) -> None:
        def on_chosen(path: str) -> None:
            if path:
                self._open_direct_import(extra_profiles=[profile_from_folder(path)])

        choose_path(self.window, "browser_profile", on_chosen)

    def _open_direct_import(self, extra_profiles=None) -> None:
        profiles = list(list_import_profiles(home=self._browser_home()))
        seen = {str(Path(profile.profile_path).resolve()) for profile in profiles}
        for extra in extra_profiles or []:
            key = str(Path(extra.profile_path).resolve()) if Path(extra.profile_path).exists() else extra.profile_path
            if key not in seen:
                profiles.append(extra)
                seen.add(key)
        rows = picker_profile_rows(profiles)
        dialog = Gtk.Window(title="Import Directly from Chrome/Firefox", transient_for=self.window, modal=True)
        dialog.add_css_class("cdpw")
        parent_width = self.window.get_width() if self.window is not None else 640
        parent_height = self.window.get_height() if self.window is not None else 720
        scale = read_text_scale()
        dialog_height = 520 if scale < 1.75 else 860
        dialog.set_default_size(max(280, min(640, parent_width - 16)), min(dialog_height, max(360, parent_height - 24)))
        dialog.set_size_request(280, 320)
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.add_css_class("content")
        heading = Gtk.Label(label="Import Directly from Chrome/Firefox")
        heading.add_css_class("title")
        self._wrap_label(heading)
        help_l = Gtk.Label(
            label="Select the browser profiles to import. Cyberdeck decrypts saved logins directly. CSV export is only a fallback."
        )
        self._wrap_label(help_l)
        root.append(heading)
        root.append(help_l)
        checks: list[tuple[Gtk.CheckButton, object]] = []
        profile_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        if not rows:
            empty = Gtk.Label(label="No Chrome, Chromium, Brave, Edge, Firefox, or fork profiles were found.")
            self._wrap_label(empty)
            profile_box.append(empty)
        for profile, selected in rows:
            count_label = "entry" if profile.entry_count == 1 else "entries"
            check = Gtk.CheckButton()
            check.set_hexpand(True)
            check.set_halign(Gtk.Align.FILL)
            check_label = Gtk.Label(
                label=(
                    f"{profile.name} · {profile.profile_name or 'Default'} · "
                    f"{profile.packaging} · {profile.entry_count} {count_label}"
                )
            )
            self._wrap_label(check_label)
            check_label.set_hexpand(True)
            check_label.set_wrap(True)
            check_label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            check_label.set_max_width_chars(18)
            check.set_child(check_label)
            check.set_active(selected)
            checks.append((check, profile))
            profile_box.append(check)
        profile_box.set_hexpand(True)
        profile_scroll = Gtk.ScrolledWindow()
        profile_scroll.set_child(profile_box)
        profile_scroll.set_vexpand(True)
        profile_scroll.set_hexpand(True)
        profile_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        profile_scroll.set_propagate_natural_width(False)
        profile_scroll.set_propagate_natural_height(True)
        profile_scroll.set_min_content_width(80)
        # Keep every profile row reachable. A 72px floor hid Firefox and Brave at 200% text.
        row_floor = 56 if read_text_scale() < 1.75 else 108
        visible_rows = max(1, min(4, len(rows) or 1))
        profile_scroll.set_min_content_height(row_floor * visible_rows)
        profile_scroll.set_propagate_natural_height(True)
        profile_scroll.set_max_content_height(row_floor * max(visible_rows, 4))
        root.append(profile_scroll)
        password = Gtk.PasswordEntry()
        password.set_property("placeholder-text", "Firefox password")
        password.set_show_peek_icon(True)
        password.set_hexpand(True)
        password.set_halign(Gtk.Align.FILL)
        try:
            password.set_property("width-chars", 8)
        except Exception:
            pass
        status = Gtk.Label(label="")
        self._wrap_label(status)
        import_btn = Gtk.Button(label="Import selected profiles")
        import_btn.add_css_class("primary")
        self._keep_full_label(import_btn)
        close_btn = Gtk.Button(label="Close")
        close_btn.add_css_class("secondary")
        root.append(password)
        root.append(status)
        root.append(self._button_grid([import_btn, close_btn], columns=1 if read_text_scale() >= 1.75 else 2))
        root.set_hexpand(True)
        dialog_scroll = Gtk.ScrolledWindow()
        dialog_scroll.set_child(root)
        dialog_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        dialog_scroll.set_propagate_natural_width(False)
        dialog_scroll.set_propagate_natural_height(True)
        dialog_scroll.set_min_content_width(240)
        dialog_scroll.set_min_content_height(280)
        dialog.set_child(dialog_scroll)

        def do_import(*_args) -> None:
            selected = [profile for check, profile in checks if check.get_active()]
            if not selected:
                status.set_text("Select at least one browser profile.")
                return
            try:
                summary = import_selected_profiles(
                    self.vault,
                    selected,
                    primary_password=password.get_text() or None,
                )
            except Exception as exc:
                status.set_text(f"Direct import failed: {exc}")
                return
            if summary.needs_primary_password:
                status.set_text("This Firefox profile uses a Primary Password. Enter it and import again.")
                password.grab_focus()
                self._refresh_list()
                self._refresh_cards()
                return
            status.set_text(summary.message)
            self.import_status.set_text(summary.message)
            self._refresh_list()
            self._refresh_cards()

        import_btn.connect("clicked", do_import)
        close_btn.connect("clicked", lambda *_: dialog.close())
        dialog.set_default_widget(import_btn)
        key = Gtk.EventControllerKey()

        def on_key(_controller, keyval, _keycode, _state):
            if keyval == Gdk.KEY_Escape:
                dialog.close()
                return True
            return False

        key.connect("key-pressed", on_key)
        dialog.add_controller(key)
        dialog.present()
        if checks:
            checks[0][0].grab_focus()
        self._direct_import_dialog = dialog
        if self.demo and rows:
            status.set_text(
                f"Found {len(rows)} browser profile{'s' if len(rows) != 1 else ''} ready for direct import."
            )

    def _page_sync(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Local-network sync")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        help_l = Gtk.Label(
            label="Pair a Cyberdeck OS Phone Edition device on this LAN with a QR code or 6-digit PIN. Sync stays on the local network. No cloud account."
        )
        help_l.set_wrap(True)
        help_l.set_halign(Gtk.Align.START)
        self.sync_status = Gtk.Label(label="Sync server is idle.")
        self.sync_status.set_wrap(True)
        self.sync_status.set_halign(Gtk.Align.START)
        start = Gtk.Button(label="Start pairing")
        start.add_css_class("primary")
        start.connect("clicked", lambda *_: self._start_sync())
        box.append(title)
        box.append(help_l)
        box.append(start)
        box.append(self.sync_status)
        return box

    def _start_sync(self) -> None:
        try:
            from cyberdeck_passwords.sync.discovery import Advertiser
            from cyberdeck_passwords.sync.transport import SyncServer

            password = self.vault._password.decode("utf-8") if self.vault._password else ""

            def apply(db):
                self.vault._db = db
                self.vault.save()

            server = SyncServer(
                get_database=lambda: self.vault.database,
                apply_database=apply,
                vault_password=lambda: password,
            )
            offer = server.start()
            Advertiser("Cyberdeck", offer.port).start()
            self._sync_server = server
            self.sync_status.set_text(
                f"PIN {offer.pin}\n{offer.to_uri()}\nFingerprint {offer.fingerprint}"
            )
        except Exception as exc:
            self.sync_status.set_text(f"Sync could not start: {exc}")

    def _page_settings(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Settings")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        theme_label = Gtk.Label(label="Appearance")
        theme_label.set_halign(Gtk.Align.START)
        self.theme_drop = Gtk.DropDown.new_from_strings(["system", "light", "dark"])
        current = self.force_theme or self.settings.get("theme", "system")
        self.theme_drop.set_selected(["system", "light", "dark"].index(current) if current in {"system", "light", "dark"} else 0)
        self.vault_path_entry = PathField()
        self.vault_path_entry.set_text(str(self.settings.get("vault_path") or self.vault.path))
        self.keyfile_path_entry = PathField("Optional keyfile")
        self.keyfile_path_entry.set_text(str(self.settings.get("keyfile_path") or ""))
        self.export_path_entry = PathField("Backup / export path")
        self.export_path_entry.set_text(str(self.settings.get("export_path") or ""))
        self.sync_folder_entry = PathField("LAN sync folder")
        self.sync_folder_entry.set_text(str(self.settings.get("sync_folder") or ""))
        self.native_host_entry = PathField()
        self.native_host_entry.set_text(str(self.settings.get("native_host") or "/usr/bin/cyberdeck-passwords-native-host"))
        browser_title = Gtk.Label(label="Browser Integration")
        browser_title.add_css_class("title")
        browser_title.set_halign(Gtk.Align.START)
        self._wrap_label(browser_title)
        self.replace_switch = Gtk.Switch()
        self.replace_switch.set_active(bool(self.settings.get("replace_browser_passwords")))
        self.replace_switch.set_halign(Gtk.Align.END)
        self.replace_switch.set_valign(Gtk.Align.CENTER)
        self.replace_switch.set_vexpand(False)
        self.replace_switch.set_hexpand(False)
        replace_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        replace_label = Gtk.Label(label="Replace default browser password manager (when installed)")
        replace_label.set_wrap(True)
        replace_label.set_halign(Gtk.Align.START)
        replace_label.set_hexpand(True)
        replace_row.append(replace_label)
        replace_row.append(self.replace_switch)
        detected = detect_installed_browsers()
        if detected:
            status_text = "Detected browsers: " + ", ".join(
                f"{item.name} ({item.packaging})" for item in detected
            )
        else:
            status_text = "No Chromium or Firefox browsers detected yet. Native and Flatpak installs appear here when present."
        self.browser_status = Gtk.Label(label=status_text)
        self.browser_status.set_wrap(True)
        self.browser_status.set_halign(Gtk.Align.START)
        policy = policy_status()
        self.policy_status = Gtk.Label(label=policy["indicator"])
        self.policy_status.set_wrap(True)
        self.policy_status.set_halign(Gtk.Align.START)
        self.policy_command = Gtk.Label(label=policy["helper_command"])
        self.policy_command.set_halign(Gtk.Align.START)
        self.policy_command.set_selectable(True)
        self.policy_command.set_wrap(True)
        self.policy_command.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        self.policy_command.set_xalign(0)
        self.policy_command.add_css_class("policy-command")
        copy_cmd = Gtk.Button(label="Copy policy helper command")
        copy_cmd.add_css_class("secondary")
        copy_cmd.connect("clicked", lambda *_: copy_text(self.policy_command.get_text()))
        self._keep_full_label(copy_cmd)
        save = Gtk.Button(label="Save settings")
        save.add_css_class("primary")
        save.connect("clicked", lambda *_: self._save_settings())
        box.append(title)
        box.append(theme_label)
        box.append(self.theme_drop)
        box.append(Gtk.Label(label="Vault path", xalign=0))
        box.append(self._path_row(self.vault_path_entry, "vault_path"))
        box.append(Gtk.Label(label="Keyfile path", xalign=0))
        box.append(self._path_row(self.keyfile_path_entry, "keyfile_path"))
        box.append(Gtk.Label(label="Export / backup path", xalign=0))
        box.append(self._path_row(self.export_path_entry, "export_path"))
        box.append(Gtk.Label(label="LAN sync folder", xalign=0))
        box.append(self._path_row(self.sync_folder_entry, "sync_folder"))
        box.append(Gtk.Label(label="Native messaging host", xalign=0))
        box.append(self._path_row(self.native_host_entry, "native_host"))
        box.append(browser_title)
        box.append(replace_row)
        box.append(self.browser_status)
        box.append(self.policy_status)
        box.append(self.policy_command)
        box.append(copy_cmd)
        box.append(save)
        scroll = Gtk.ScrolledWindow()
        scroll.set_child(box)
        scroll.set_vexpand(True)
        self._shrink_scroll(scroll)
        self.settings_scroll = scroll
        return scroll

    def _save_settings(self) -> None:
        choices = ["system", "light", "dark"]
        self.settings["theme"] = choices[self.theme_drop.get_selected()]
        self.settings["vault_path"] = self.vault_path_entry.get_text().strip()
        self.settings["keyfile_path"] = self.keyfile_path_entry.get_text().strip()
        self.settings["export_path"] = self.export_path_entry.get_text().strip()
        self.settings["sync_folder"] = self.sync_folder_entry.get_text().strip()
        self.settings["native_host"] = self.native_host_entry.get_text().strip()
        enabled = bool(self.replace_switch.get_active())
        self.settings["replace_browser_passwords"] = enabled
        save_settings(self.settings)
        status = apply_browser_integration(
            enabled,
            host_path=self.settings.get("native_host") or "/usr/bin/cyberdeck-passwords-native-host",
        )
        if enabled:
            write_user_policies()
        else:
            from cyberdeck_passwords.browser_integration import clear_user_policies

            clear_user_policies()
        self.browser_status.set_text(status.message)
        self.force_theme = None
        self._apply_theme()
        self._refresh_theme_button()

    def _page_about(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="About")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        self._wrap_label(title)
        body = Gtk.Label(
            label=(
                f"{APP_NAME} {VERSION} stores logins, TOTP codes, passkeys, Wi-Fi secrets, and SSH keys "
                "in a local KDBX 4 vault. It replaces KWallet and browser password managers on Cyberdeck OS. "
                "There is no cloud account and no telemetry.\n\n"
                "I'm a disabled Navy vet who builds free, offline-first tools.\n\n"
                "This app is free. Read why here: Why It's Free!"
            )
        )
        body.set_wrap(True)
        body.set_halign(Gtk.Align.START)
        link = Gtk.LinkButton.new_with_label(WHY_FREE, "Why It's Free!")
        box.append(title)
        box.append(body)
        box.append(link)
        return box

    def _cycle_theme(self) -> None:
        current = self._theme_name()
        nxt = "light" if current == "dark" else "dark"
        self.force_theme = nxt
        self.settings["theme"] = nxt
        save_settings(self.settings)
        self._apply_theme()

    def _lock(self) -> None:
        self.vault.lock()
        self._show_unlock()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    demo = "--demo" in argv
    compact = "--compact" in argv
    theme = None
    if "--light" in argv:
        theme = "light"
    if "--dark" in argv:
        theme = "dark"
    page = None
    for arg in argv:
        if arg.startswith("--page="):
            page = arg.split("=", 1)[1]
    app = PasswordApp(demo=demo, theme=theme, compact=compact, page=page)
    return app.run([])
