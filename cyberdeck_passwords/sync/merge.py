"""Entry-level KDBX merge with conflict copies."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone

from cyberdeck_passwords.vault.kdbx import Database, Entry, _new_uuid, iter_entries


def _stamp(entry: Entry) -> datetime:
    value = entry.modified or entry.created or datetime.fromtimestamp(0, tz=timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def _index(db: Database) -> dict[str, Entry]:
    return {entry.uuid: entry for entry in iter_entries(db.root)}


def merge_databases(local: Database, remote: Database) -> tuple[Database, list[str]]:
    """Merge remote into local. Returns (merged, conflict_titles)."""
    merged = deepcopy(local)
    conflicts: list[str] = []
    local_map = _index(merged)
    remote_map = _index(remote)
    for uuid, remote_entry in remote_map.items():
        current = local_map.get(uuid)
        if current is None:
            clone = deepcopy(remote_entry)
            merged.root.entries.append(clone)
            local_map[uuid] = clone
            continue
        if _same(current, remote_entry):
            continue
        local_time = _stamp(current)
        remote_time = _stamp(remote_entry)
        if remote_time > local_time:
            _replace_fields(current, remote_entry)
        elif remote_time < local_time:
            continue
        else:
            conflict = deepcopy(remote_entry)
            conflict.uuid = _new_uuid()
            conflict.title = f"{remote_entry.title} (conflict)"
            merged.root.entries.append(conflict)
            conflicts.append(conflict.title)
    return merged, conflicts


def _same(a: Entry, b: Entry) -> bool:
    return (
        a.title == b.title
        and a.username == b.username
        and a.password == b.password
        and a.url == b.url
        and a.notes == b.notes
        and a.otp == b.otp
        and a.tags == b.tags
        and a.custom == b.custom
    )


def _replace_fields(target: Entry, source: Entry) -> None:
    target.title = source.title
    target.username = source.username
    target.password = source.password
    target.url = source.url
    target.notes = source.notes
    target.otp = source.otp
    target.tags = list(source.tags)
    target.custom = dict(source.custom)
    target.custom_protected = dict(source.custom_protected)
    target.entry_type = source.entry_type
    target.modified = source.modified
    target.group_path = source.group_path
