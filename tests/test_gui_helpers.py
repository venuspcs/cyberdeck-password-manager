from __future__ import annotations

from pathlib import Path

from cyberdeck_passwords.gui.file_dialog import PATH_FIELDS, filters_for
from cyberdeck_passwords.gui.theme import theme_toggle_label


ROOT = Path(__file__).resolve().parents[1]


def test_every_path_field_has_browse_metadata():
    required = {
        "import_file",
        "vault_path",
        "keyfile_path",
        "export_path",
        "sync_folder",
        "browser_profile",
        "native_host",
    }
    assert required.issubset(PATH_FIELDS)
    for key, meta in PATH_FIELDS.items():
        assert meta["browse_label"] == "Browse…"
        assert meta["mode"] in {"open-file", "save-file", "select-folder"}
        assert meta["filters"]


def test_file_filters_cover_import_and_vault_types():
    import_filters = {item[0] for item in filters_for("import_file")}
    assert ".csv" in import_filters
    assert ".json" in import_filters
    assert ".kdbx" in import_filters
    vault_filters = {item[0] for item in filters_for("vault_path")}
    assert ".kdbx" in vault_filters


def test_text_scale_reads_environment(monkeypatch):
    from cyberdeck_passwords.gui.app import read_text_scale

    monkeypatch.setenv("CYBERDECK_TEXT_SCALE", "2")
    assert read_text_scale() == 2.0


def test_path_fields_wrap_long_paths():
    app = (ROOT / "cyberdeck_passwords" / "gui" / "app.py").read_text(encoding="utf-8")
    css = (ROOT / "cyberdeck_passwords" / "gui" / "theme.css").read_text(encoding="utf-8")
    assert "class PathField" in app
    assert "WrapMode.CHAR" in app
    assert "PathField(" in app
    assert ".path-field" in css
    assert "def _fit_height" in app
    assert "create_pango_layout" in app
    assert "set_size_request(-1, height)" in app
    assert "def _wrap_width" in app
    assert "root.get_width()" in app


def test_keyboard_focus_outline_covers_menu_and_search():
    css = (ROOT / "cyberdeck_passwords" / "gui" / "theme.css").read_text(encoding="utf-8")
    assert "menubutton button:focus" in css
    assert "searchentry:focus" in css
    assert "button:focus-visible" in css


def test_layout_is_compact_below_breakpoint():
    from cyberdeck_passwords.gui.app import compact_nav_uses_picker, layout_is_compact

    assert layout_is_compact(320) is True
    assert layout_is_compact(375) is True
    assert layout_is_compact(768) is True
    assert layout_is_compact(1280) is False
    assert layout_is_compact(1440) is False
    assert layout_is_compact(1280, forced=True) is True
    assert compact_nav_uses_picker(1.0) is False
    assert compact_nav_uses_picker(2.0) is True


def test_gui_source_uses_file_dialog_and_theme_destination_labels():
    app = (ROOT / "cyberdeck_passwords" / "gui" / "app.py").read_text(encoding="utf-8")
    dialog = (ROOT / "cyberdeck_passwords" / "gui" / "file_dialog.py").read_text(encoding="utf-8")
    assert "Gtk.FileDialog" in dialog
    assert "Browse…" in app
    assert "theme_toggle_label" in app
    assert 'label="Theme"' not in app
    assert 'label="Appearance"' in app
    assert "KeePass source password" in app
    assert "Payment Cards" in app
    assert "Replace default browser password manager" in app
    assert "Why it's free" in app
    assert theme_toggle_label("light") == "Dark Mode"


def test_firefox_extension_manifest_and_privacy_permission():
    manifest = (ROOT / "extension-firefox" / "manifest.json").read_text(encoding="utf-8")
    assert "browser_specific_settings" in manifest
    assert "gecko" in manifest
    assert "privacy" in manifest
    chromium = (ROOT / "extension" / "manifest.json").read_text(encoding="utf-8")
    assert "privacy" in chromium
    background = (ROOT / "extension" / "background.js").read_text(encoding="utf-8")
    assert "passwordSavingEnabled" in background
    assert "autofillCreditCardEnabled" in background
