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
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

from cyberdeck_passwords.paths import default_vault_path, settings_path
from cyberdeck_passwords.vault.clipboard import copy_text
from cyberdeck_passwords.vault.generator import GeneratorOptions, generate_password, strength_label
from cyberdeck_passwords.vault.importers import detect_and_import, merge_imported
from cyberdeck_passwords.vault.kdbx import Database, Entry, _new_uuid, iter_entries
from cyberdeck_passwords.vault.store import Vault, VaultError
from cyberdeck_passwords.vault.totp import totp_from_entry_secret
from cyberdeck_passwords.version import APP_NAME, VERSION

WHY_FREE = "https://www.veteranprepper.org/p/why-its-free.html"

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
    def __init__(self, demo: bool = False, theme: str | None = None, compact: bool = False) -> None:
        super().__init__(application_id="org.cyberdeck.PasswordManager", flags=Gio.ApplicationFlags.FLAGS_NONE)
        self.demo = demo
        self.force_theme = theme
        self.compact = compact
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
        self.window.set_default_size(480 if self.compact else 1100, 900 if self.compact else 800)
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
        samples = [
            Entry(uuid=_new_uuid(), title="Mail", username="alex", password="CorrectHorseBattery!", url="https://mail.example", otp="JBSWY3DPEHPK3PXP", entry_type="login"),
            Entry(uuid=_new_uuid(), title="Bank", username="alex.navy", password="weak", url="https://bank.example", entry_type="login"),
            Entry(uuid=_new_uuid(), title="Home Wi-Fi", username="", password="cedar-lantern-frost", entry_type="wifi"),
            Entry(uuid=_new_uuid(), title="Git SSH", username="git", password="", notes="ed25519 key stored as attachment", entry_type="ssh"),
            Entry(uuid=_new_uuid(), title="Recovery notes", notes="Offline recovery codes live in this note.", entry_type="note"),
        ]
        folders = {"login": "Logins", "wifi": "Wi-Fi", "ssh": "SSH", "note": "Notes"}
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
        self.provider.load_from_data(css.encode("utf-8"))
        display = Gdk.Display.get_default()
        if display is not None:
            Gtk.StyleContext.add_provider_for_display(display, self.provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        gtk_settings = Gtk.Settings.get_default()
        if gtk_settings is not None:
            gtk_settings.set_property("gtk-application-prefer-dark-theme", self._theme_name() == "dark")

    def _clear(self) -> Gtk.Box:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        root.add_css_class("cdpw-root")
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
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        unlock_btn = Gtk.Button(label="Unlock")
        unlock_btn.add_css_class("primary")
        unlock_btn.connect("clicked", lambda *_: self._unlock())
        create_btn = Gtk.Button(label="Create vault")
        create_btn.add_css_class("secondary")
        create_btn.connect("clicked", lambda *_: self._create())
        actions.append(unlock_btn)
        actions.append(create_btn)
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
        self.search = Gtk.SearchEntry()
        self.search.set_placeholder_text("Search logins, tags, folders")
        self.search.set_hexpand(True)
        self.search.connect("search-changed", lambda *_: self._refresh_list())
        lock_btn = Gtk.Button(label="Lock")
        lock_btn.add_css_class("secondary")
        lock_btn.connect("clicked", lambda *_: self._lock())
        theme_btn = Gtk.Button(label="Theme")
        theme_btn.add_css_class("secondary")
        theme_btn.connect("clicked", lambda *_: self._cycle_theme())
        if self.compact:
            toolbar.append(brand)
            tools = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            tools.append(self.search)
            tools.append(theme_btn)
            tools.append(lock_btn)
            toolbar.append(tools)
        else:
            toolbar.append(brand)
            toolbar.append(self.search)
            toolbar.append(theme_btn)
            toolbar.append(lock_btn)
        root.append(toolbar)

        body = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL if not self.compact else Gtk.Orientation.VERTICAL)
        body.set_vexpand(True)
        self.nav_buttons = {}
        nav_items = (
            ("vault", "Vault"),
            ("generator", "Generator"),
            ("health", "Health"),
            ("import", "Import"),
            ("sync", "Sync"),
            ("settings", "Settings"),
            ("about", "About"),
        )
        if self.compact:
            sidebar = Gtk.FlowBox()
            sidebar.set_selection_mode(Gtk.SelectionMode.NONE)
            sidebar.set_max_children_per_line(4)
            sidebar.set_min_children_per_line(2)
            sidebar.add_css_class("sidebar")
            for key, label in nav_items:
                btn = Gtk.Button(label=label)
                btn.add_css_class("nav-btn")
                btn.connect("clicked", lambda _b, k=key: self._show_page(k))
                sidebar.append(btn)
                self.nav_buttons[key] = btn
        else:
            sidebar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            sidebar.add_css_class("sidebar")
            for key, label in nav_items:
                btn = Gtk.Button(label=label)
                btn.add_css_class("nav-btn")
                btn.connect("clicked", lambda _b, k=key: self._show_page(k))
                sidebar.append(btn)
                self.nav_buttons[key] = btn
        body.append(sidebar)
        self.stack = Gtk.Stack()
        self.stack.set_hexpand(True)
        self.stack.set_vexpand(True)
        self.stack.add_named(self._page_vault(), "vault")
        self.stack.add_named(self._page_generator(), "generator")
        self.stack.add_named(self._page_health(), "health")
        self.stack.add_named(self._page_import(), "import")
        self.stack.add_named(self._page_sync(), "sync")
        self.stack.add_named(self._page_settings(), "settings")
        self.stack.add_named(self._page_about(), "about")
        body.append(self.stack)
        root.append(body)

        footer = Gtk.Box()
        footer.set_margin_end(12)
        footer.set_margin_bottom(8)
        footer.set_margin_top(4)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        footer.append(spacer)
        footer.append(self._why_button())
        root.append(footer)
        self._show_page("vault")
        self._refresh_list()
        first = self.listbox.get_row_at_index(0)
        if first is not None:
            self.listbox.select_row(first)

    def _show_page(self, name: str) -> None:
        self.stack.set_visible_child_name(name)
        for key, btn in self.nav_buttons.items():
            if key == name:
                btn.add_css_class("active")
            else:
                btn.remove_css_class("active")
        if name == "health":
            self._refresh_health()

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
        left.append(scroll)
        self.empty_label = Gtk.Label(label="No entries match this search.")
        self.empty_label.add_css_class("banner-empty")
        left.append(self.empty_label)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        right.add_css_class("content")
        self.detail_title = Gtk.Label(label="Select an entry")
        self.detail_title.add_css_class("title")
        self.detail_title.set_halign(Gtk.Align.START)
        self.field_title = self._labeled_entry("Title")
        self.field_user = self._labeled_entry("Username")
        self.field_pass = self._labeled_entry("Password", password=True)
        self.field_url = self._labeled_entry("URL")
        self.field_otp = self._labeled_entry("TOTP secret")
        self.field_notes = Gtk.TextView()
        self.field_notes.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        notes_scroll = Gtk.ScrolledWindow()
        notes_scroll.set_min_content_height(56)
        notes_scroll.set_child(self.field_notes)
        self.totp_label = Gtk.Label(label="")
        self.totp_label.add_css_class("subtitle")
        self.totp_label.set_halign(Gtk.Align.START)
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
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
        for btn in (save_btn, copy_btn, totp_btn, del_btn):
            actions.append(btn)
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
        right_scroll = Gtk.ScrolledWindow()
        right_scroll.set_child(right)
        right_scroll.set_hexpand(True)
        right_scroll.set_vexpand(True)
        paned.set_start_child(left)
        paned.set_end_child(right_scroll)
        paned.set_resize_start_child(True)
        paned.set_position(280 if self.compact else 360)
        return paned

    def _labeled_entry(self, label: str, password: bool = False):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        lab = Gtk.Label(label=label)
        lab.set_halign(Gtk.Align.START)
        widget = Gtk.PasswordEntry() if password else Gtk.Entry()
        if password:
            widget.set_show_peek_icon(True)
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
        self.empty_label.set_visible(len(entries) == 0)
        for entry in entries:
            row = Gtk.ListBoxRow()
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.add_css_class("entry-row")
            title = Gtk.Label(label=entry.title or "(untitled)")
            title.set_halign(Gtk.Align.START)
            meta = Gtk.Label(label=f"{entry.username}  {entry.url}".strip())
            meta.add_css_class("muted")
            meta.set_halign(Gtk.Align.START)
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
        self.gen_output = Gtk.Entry()
        self.gen_output.set_editable(False)
        self.gen_strength = Gtk.Label(label="")
        self.gen_strength.set_halign(Gtk.Align.START)
        gen_btn = Gtk.Button(label="Generate password")
        gen_btn.add_css_class("primary")
        gen_btn.connect("clicked", lambda *_: self._generate(False))
        phrase_btn = Gtk.Button(label="Generate passphrase")
        phrase_btn.add_css_class("secondary")
        phrase_btn.connect("clicked", lambda *_: self._generate(True))
        copy_btn = Gtk.Button(label="Copy")
        copy_btn.add_css_class("secondary")
        copy_btn.connect("clicked", lambda *_: copy_text(self.gen_output.get_text()))
        box.append(title)
        box.append(self.gen_output)
        box.append(self.gen_strength)
        row = Gtk.Box(spacing=8)
        row.append(gen_btn)
        row.append(phrase_btn)
        row.append(copy_btn)
        box.append(row)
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

    def _page_import(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Import")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
        help_l = Gtk.Label(
            label="Import Chrome/Brave/Chromium CSV, Bitwarden JSON or CSV, 1Password CSV, or a KeePass KDBX file."
        )
        help_l.set_wrap(True)
        help_l.set_halign(Gtk.Align.START)
        self.import_path = Gtk.Entry()
        self.import_path.set_placeholder_text("Path to export file")
        self.import_status = Gtk.Label(label="")
        self.import_status.set_halign(Gtk.Align.START)
        btn = Gtk.Button(label="Import file")
        btn.add_css_class("primary")
        btn.connect("clicked", lambda *_: self._do_import())
        box.append(title)
        box.append(help_l)
        box.append(self.import_path)
        box.append(btn)
        box.append(self.import_status)
        return box

    def _do_import(self) -> None:
        path = self.import_path.get_text().strip()
        try:
            imported = detect_and_import(path)
            if isinstance(imported, Database):
                count = 0
                for entry in iter_entries(imported.root):
                    self.vault.add_entry(entry, folder=entry.group_path or "Imported")
                    count += 1
            else:
                count = merge_imported(self.vault.database, imported)
                self.vault.save()
            self.import_status.set_text(f"Imported {count} entries.")
            self._refresh_list()
        except Exception as exc:
            self.import_status.set_text(f"Import failed: {exc}")

    def _page_sync(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="Local-network sync")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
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
        theme_label = Gtk.Label(label="Theme")
        theme_label.set_halign(Gtk.Align.START)
        self.theme_drop = Gtk.DropDown.new_from_strings(["system", "light", "dark"])
        current = self.settings.get("theme", "system")
        self.theme_drop.set_selected(["system", "light", "dark"].index(current) if current in {"system", "light", "dark"} else 0)
        save = Gtk.Button(label="Save settings")
        save.add_css_class("primary")
        save.connect("clicked", lambda *_: self._save_settings())
        box.append(title)
        box.append(theme_label)
        box.append(self.theme_drop)
        box.append(save)
        return box

    def _save_settings(self) -> None:
        choices = ["system", "light", "dark"]
        self.settings["theme"] = choices[self.theme_drop.get_selected()]
        save_settings(self.settings)
        self.force_theme = None
        self._apply_theme()

    def _page_about(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("content")
        title = Gtk.Label(label="About")
        title.add_css_class("title")
        title.set_halign(Gtk.Align.START)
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
        self.force_theme = "light" if current == "dark" else "dark"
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
    app = PasswordApp(demo=demo, theme=theme, compact=compact)
    return app.run([])
