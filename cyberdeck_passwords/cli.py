"""Command-line interface."""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from cyberdeck_passwords.daemon.ipc import IpcClient
from cyberdeck_passwords.daemon.main import Daemon
from cyberdeck_passwords.native_host.flatpak_bridge import main as flatpak_main
from cyberdeck_passwords.native_host.host import main as native_main
from cyberdeck_passwords.paths import default_vault_path
from cyberdeck_passwords.vault.generator import GeneratorOptions, generate_password
from cyberdeck_passwords.vault.importers import detect_and_import, merge_imported
from cyberdeck_passwords.vault.kdbx import Database, Entry
from cyberdeck_passwords.vault.store import Vault
from cyberdeck_passwords.version import APP_NAME, VERSION


def _client() -> IpcClient:
    client = IpcClient(client_name="cli")
    client.connect()
    return client


def cmd_gui(args) -> int:
    from cyberdeck_passwords.gui.app import main as gui_main

    extra = []
    if getattr(args, "demo", False):
        extra.append("--demo")
    if getattr(args, "light", False):
        extra.append("--light")
    if getattr(args, "dark", False):
        extra.append("--dark")
    if getattr(args, "compact", False):
        extra.append("--compact")
    if getattr(args, "page", None):
        extra.append(f"--page={args.page}")
    return gui_main(extra)


def cmd_daemon(_args) -> int:
    from cyberdeck_passwords.daemon.main import main as daemon_main

    return daemon_main()


def cmd_status(_args) -> int:
    try:
        reply = _client().request({"op": "status"})
    except Exception as exc:
        print(f"Daemon is not reachable: {exc}")
        return 1
    print(json.dumps(reply, indent=2))
    return 0


def cmd_unlock(args) -> int:
    password = args.password or getpass.getpass("Master password: ")
    reply = _client().request({"op": "unlock", "password": password})
    print("Unlocked" if reply.get("ok") else reply.get("error"))
    return 0 if reply.get("ok") else 1


def cmd_lock(_args) -> int:
    reply = _client().request({"op": "lock"})
    print("Locked" if reply.get("ok") else reply.get("error"))
    return 0 if reply.get("ok") else 1


def cmd_generate(args) -> int:
    print(
        generate_password(
            GeneratorOptions(length=args.length, passphrase=args.passphrase, words=args.words)
        )
    )
    return 0


def cmd_import(args) -> int:
    vault = Vault(args.vault or default_vault_path())
    password = args.password or getpass.getpass("Master password: ")
    if not vault.path.exists():
        vault.create(password)
    else:
        vault.unlock(password)
    imported = detect_and_import(args.path, password=args.source_password)
    if isinstance(imported, Database):
        count = 0
        from cyberdeck_passwords.vault.kdbx import iter_entries

        for entry in iter_entries(imported.root):
            vault.add_entry(entry, folder=entry.group_path or "Imported")
            count += 1
    else:
        count = merge_imported(vault.database, imported)
        vault.save()
    print(f"Imported {count} entries")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cyberdeck-passwords", description=APP_NAME)
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION}")
    sub = parser.add_subparsers(dest="command")

    gui = sub.add_parser("gui", help="Open the desktop app")
    gui.add_argument("--demo", action="store_true")
    gui.add_argument("--light", action="store_true")
    gui.add_argument("--dark", action="store_true")
    gui.add_argument("--compact", action="store_true")
    gui.add_argument("--page")
    sub.add_parser("daemon", help="Run the background daemon")
    sub.add_parser("status", help="Show daemon status")
    unlock = sub.add_parser("unlock", help="Unlock the vault")
    unlock.add_argument("--password")
    sub.add_parser("lock", help="Lock the vault")
    gen = sub.add_parser("generate", help="Generate a password")
    gen.add_argument("--length", type=int, default=20)
    gen.add_argument("--passphrase", action="store_true")
    gen.add_argument("--words", type=int, default=6)
    imp = sub.add_parser("import", help="Import logins")
    imp.add_argument("path")
    imp.add_argument("--vault")
    imp.add_argument("--password")
    imp.add_argument("--source-password")
    sub.add_parser("native-host", help="Run the browser native messaging host")
    sub.add_parser("flatpak-bridge", help="Run the Flatpak native messaging bridge")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "native-host":
        sys.argv = [sys.argv[0]] + argv[1:]
        return native_main()
    if argv and argv[0] == "flatpak-bridge":
        sys.argv = [sys.argv[0]] + argv[1:]
        return flatpak_main()
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "gui"
    dispatch = {
        "gui": cmd_gui,
        "daemon": cmd_daemon,
        "status": cmd_status,
        "unlock": cmd_unlock,
        "lock": cmd_lock,
        "generate": cmd_generate,
        "import": cmd_import,
    }
    if command not in dispatch:
        parser.print_help()
        return 1
    return dispatch[command](args)
