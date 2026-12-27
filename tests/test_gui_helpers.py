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
