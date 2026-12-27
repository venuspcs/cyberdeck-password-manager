"""GTK4 FileDialog helpers and the catalog of path fields that need Browse…."""

from __future__ import annotations

from typing import Callable

PATH_FIELDS = {
    "import_file": {
        "mode": "open-file",
        "browse_label": "Browse…",
        "title": "Choose an export file",
        "filters": [(".csv", "CSV files"), (".json", "JSON files"), (".kdbx", "KeePass vaults"), (".1pif", "1Password Interchange")],
    },
    "vault_path": {
        "mode": "open-file",
        "browse_label": "Browse…",
        "title": "Choose a vault file",
        "filters": [(".kdbx", "KeePass vaults")],
    },
    "keyfile_path": {
        "mode": "open-file",
        "browse_label": "Browse…",
        "title": "Choose a keyfile",
        "filters": [(".key", "Keyfiles"), (".keyx", "KeePass keyfiles"), ("*", "All files")],
    },
    "export_path": {
        "mode": "save-file",
        "browse_label": "Browse…",
        "title": "Choose a backup path",
        "filters": [(".kdbx", "KeePass vaults")],
    },
    "sync_folder": {
        "mode": "select-folder",
        "browse_label": "Browse…",
        "title": "Choose a sync folder",
        "filters": [("*", "Folders")],
    },
    "browser_profile": {
        "mode": "select-folder",
        "browse_label": "Browse…",
        "title": "Choose a browser profile folder",
        "filters": [("*", "Folders")],
    },
    "native_host": {
        "mode": "open-file",
        "browse_label": "Browse…",
        "title": "Choose the native messaging host",
        "filters": [("*", "All files")],
    },
}


def filters_for(field_key: str) -> list[tuple[str, str]]:
    return list(PATH_FIELDS[field_key]["filters"])


def choose_path(parent, field_key: str, on_chosen: Callable[[str], None]) -> None:
    """Open a portal-native GTK4 FileDialog for the given path field."""
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gio, GLib, Gtk

    meta = PATH_FIELDS[field_key]
    dialog = Gtk.FileDialog()
    dialog.set_title(meta["title"])
    store = Gio.ListStore.new(Gtk.FileFilter)
    for pattern, name in meta["filters"]:
        filt = Gtk.FileFilter()
        filt.set_name(name)
        if pattern == "*":
            filt.add_pattern("*")
        else:
            filt.add_pattern(f"*{pattern}")
            filt.add_suffix(pattern.lstrip("."))
        store.append(filt)
    dialog.set_filters(store)

    def _finish(source, result, _data=None):
        try:
            if meta["mode"] == "select-folder":
                folder = source.select_folder_finish(result)
                if folder is not None:
                    on_chosen(folder.get_path() or "")
            elif meta["mode"] == "save-file":
                file = source.save_finish(result)
                if file is not None:
                    on_chosen(file.get_path() or "")
            else:
                file = source.open_finish(result)
                if file is not None:
                    on_chosen(file.get_path() or "")
        except GLib.Error:
            return

    if meta["mode"] == "select-folder":
        dialog.select_folder(parent, None, _finish)
    elif meta["mode"] == "save-file":
        dialog.save(parent, None, _finish)
    else:
        dialog.open(parent, None, _finish)
