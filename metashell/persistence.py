"""Persistence helpers backed by the shared MetaShell repository."""

from __future__ import annotations

import json
from typing import Any

from metashell.repository import get_repository


def _write_json(path: str, data: Any) -> None:
    """Write *data* as JSON to *path* for export-style use cases."""
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
    except Exception:
        pass


def load_history() -> list[dict]:
    return get_repository().load_history()


def save_history(data: list[dict]) -> None:
    get_repository().save_history(data)


def append_history(cmd: str, status: str = "success") -> None:
    get_repository().append_history(cmd, status=status)


def load_workspace() -> dict:
    return get_repository().load_workspace()


def save_workspace(data: dict) -> None:
    get_repository().save_workspace(data)


def load_notes_store() -> dict:
    return get_repository().load_notes_store()


def save_notes_store(data: dict) -> None:
    get_repository().save_notes_store(data)


def load_notes() -> dict[str, str]:
    store = load_notes_store()
    return {note["title"]: note["content"] for note in store.get("notes", [])}


def save_notes(data: dict[str, str]) -> None:
    store = load_notes_store()
    existing = {note["title"]: note for note in store.get("notes", [])}
    import uuid as _uuid
    import datetime as _datetime

    now = _datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    new_notes = []
    for title, content in data.items():
        if title in existing:
            entry = existing[title]
            entry["content"] = content
            entry["modified"] = now
            new_notes.append(entry)
        else:
            new_notes.append(
                {
                    "id": _uuid.uuid4().hex[:12],
                    "title": title,
                    "content": content,
                    "folder": "General",
                    "pinned": False,
                    "tags": [],
                    "created": now,
                    "modified": now,
                }
            )
    store["notes"] = new_notes
    save_notes_store(store)


def load_scans() -> list[dict]:
    return get_repository().load_scans()


def save_scans(data: list[dict]) -> None:
    get_repository().save_scans(data)


def load_credentials() -> list[dict]:
    return get_repository().load_credentials()


def save_credentials(data: list[dict]) -> None:
    get_repository().save_credentials(data)


def load_vulns() -> list[dict]:
    return get_repository().load_vulns()


def save_vulns(data: list[dict]) -> None:
    get_repository().save_vulns(data)


def load_vuln_history() -> list[dict]:
    return get_repository().load_vuln_history()


def save_vuln_history(data: list[dict]) -> None:
    get_repository().save_vuln_history(data)


def load_exploits() -> list[dict]:
    return get_repository().load_exploits()


def save_exploits(data: list[dict]) -> None:
    get_repository().save_exploits(data)


def snapshot_repository(datasets: list[str] | None = None) -> dict[str, Any]:
    return get_repository().snapshot(datasets)


def export_repository_snapshot(path: str, datasets: list[str] | None = None) -> str:
    return get_repository().export_snapshot(path, datasets=datasets)


def backup_repository_snapshot(directory: str, prefix: str = "metashell-backup") -> str:
    return get_repository().backup_snapshot(directory, prefix=prefix)


def import_repository_snapshot(source: str | dict[str, Any], datasets: list[str] | None = None) -> list[str]:
    return get_repository().import_snapshot(source, datasets=datasets)
