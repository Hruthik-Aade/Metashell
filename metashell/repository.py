"""Repository-backed persistence with JSON and SQLite storage backends."""

from __future__ import annotations

import datetime
import json
import os
import sqlite3
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from metashell.config import (
    CREDENTIALS_FILE,
    EXPLOITS_FILE,
    HISTORY_FILE,
    MAX_EXPLOIT_ENTRIES,
    MAX_HISTORY_ENTRIES,
    MAX_SCAN_ENTRIES,
    MAX_VULN_ENTRIES,
    MAX_VULN_HISTORY_ENTRIES,
    NOTES_FILE,
    SCAN_HISTORY_FILE,
    SQLITE_STORAGE_FILE,
    SETTINGS_FILE,
    VULNS_FILE,
    VULN_HISTORY_FILE,
    WORKSPACE_FILE,
    load_settings,
)


def _now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass(frozen=True, slots=True)
class DatasetSpec:
    """Describes a persisted MetaShell dataset."""

    name: str
    default_factory: Callable[[], Any]
    max_entries: int | None = None
    migrator: Callable[[Any], Any] | None = None

    def default(self) -> Any:
        return self.default_factory()

    def normalize(self, value: Any) -> Any:
        if value is None:
            value = self.default()
        if self.migrator is not None:
            return self.migrator(value)
        return value

    def trim(self, value: Any) -> Any:
        normalized = self.normalize(value)
        if self.max_entries is not None and isinstance(normalized, list):
            return normalized[-self.max_entries:]
        return normalized


_DEFAULT_WORKSPACE: dict[str, Any] = {
    "name": "default",
    "client": "",
    "tester": "",
    "scope": "",
    "targets": [],
}

_DEFAULT_FOLDERS = ["General", "Recon", "Exploitation", "Post-Exploit", "Loot", "Reports"]
_DEFAULT_NOTES_STORE: dict[str, Any] = {
    "folders": list(_DEFAULT_FOLDERS),
    "notes": [],
    "trash": [],
}

DEFAULT_JSON_PATHS = {
    "history": HISTORY_FILE,
    "workspace": WORKSPACE_FILE,
    "notes_store": NOTES_FILE,
    "scans": SCAN_HISTORY_FILE,
    "credentials": CREDENTIALS_FILE,
    "vulns": VULNS_FILE,
    "vuln_history": VULN_HISTORY_FILE,
    "exploits": EXPLOITS_FILE,
}


def _migrate_notes_store(raw: Any) -> dict[str, Any]:
    """Convert legacy flat notes into the current notes store shape."""
    if isinstance(raw, dict) and "notes" in raw and isinstance(raw["notes"], list):
        migrated = dict(raw)
        if "folders" not in migrated:
            migrated["folders"] = list(_DEFAULT_FOLDERS)
        if "trash" not in migrated:
            migrated["trash"] = []
        return migrated

    now = _now()
    store: dict[str, Any] = {
        "folders": list(_DEFAULT_FOLDERS),
        "notes": [],
        "trash": [],
    }
    if isinstance(raw, dict):
        for title, content in raw.items():
            store["notes"].append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "title": str(title),
                    "content": str(content) if content else "",
                    "folder": "General",
                    "pinned": False,
                    "tags": [],
                    "created": now,
                    "modified": now,
                }
            )
    if not store["notes"]:
        store["notes"].append(
            {
                "id": uuid.uuid4().hex[:12],
                "title": "General",
                "content": "",
                "folder": "General",
                "pinned": False,
                "tags": [],
                "created": now,
                "modified": now,
            }
        )
    return store


DATASET_SPECS: dict[str, DatasetSpec] = {
    "history": DatasetSpec("history", list, max_entries=MAX_HISTORY_ENTRIES),
    "workspace": DatasetSpec("workspace", lambda: dict(_DEFAULT_WORKSPACE)),
    "notes_store": DatasetSpec("notes_store", lambda: dict(_DEFAULT_NOTES_STORE), migrator=_migrate_notes_store),
    "scans": DatasetSpec("scans", list, max_entries=MAX_SCAN_ENTRIES),
    "credentials": DatasetSpec("credentials", list),
    "vulns": DatasetSpec("vulns", list, max_entries=MAX_VULN_ENTRIES),
    "vuln_history": DatasetSpec("vuln_history", list, max_entries=MAX_VULN_HISTORY_ENTRIES),
    "exploits": DatasetSpec("exploits", list, max_entries=MAX_EXPLOIT_ENTRIES),
}


class JsonStorageBackend:
    """Legacy JSON-file storage backend."""

    def __init__(self, dataset_paths: dict[str, str] | None = None) -> None:
        self.dataset_paths = {**DEFAULT_JSON_PATHS, **(dataset_paths or {})}

    def _path_for(self, dataset: str) -> str:
        return os.path.expanduser(self.dataset_paths[dataset])

    def read(self, spec: DatasetSpec) -> Any:
        path = self._path_for(spec.name)
        try:
            if os.path.exists(path):
                with open(path, encoding="utf-8") as handle:
                    return spec.normalize(json.load(handle))
        except Exception:
            pass
        return spec.default()

    def write(self, spec: DatasetSpec, value: Any) -> None:
        path = self._path_for(spec.name)
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(spec.trim(value), handle, indent=2)
        except Exception:
            pass


class SqliteStorageBackend:
    """SQLite document-store backend for MetaShell datasets."""

    def __init__(self, path: str = SQLITE_STORAGE_FILE) -> None:
        self.path = os.path.expanduser(path)
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _ensure_schema(self) -> None:
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS metashell_store (
                    dataset TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.commit()
        except Exception:
            pass
        finally:
            if connection is not None:
                connection.close()

    def read(self, spec: DatasetSpec) -> Any:
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            row = connection.execute(
                "SELECT payload FROM metashell_store WHERE dataset = ?",
                (spec.name,),
            ).fetchone()
            if row is None:
                return spec.default()
            return spec.normalize(json.loads(str(row["payload"])))
        except Exception:
            return spec.default()
        finally:
            if connection is not None:
                connection.close()

    def write(self, spec: DatasetSpec, value: Any) -> None:
        payload = json.dumps(spec.trim(value), indent=2)
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            connection.execute(
                """
                INSERT INTO metashell_store(dataset, payload, updated_at)
                VALUES(?, ?, ?)
                ON CONFLICT(dataset)
                DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at
                """,
                (spec.name, payload, _now()),
            )
            connection.commit()
        except Exception:
            pass
        finally:
            if connection is not None:
                connection.close()

    def has_dataset(self, dataset: str) -> bool:
        connection: sqlite3.Connection | None = None
        try:
            connection = self._connect()
            row = connection.execute(
                "SELECT 1 FROM metashell_store WHERE dataset = ?",
                (dataset,),
            ).fetchone()
            return row is not None
        except Exception:
            return False
        finally:
            if connection is not None:
                connection.close()

    def migrate_from_json_backend(self, json_backend: JsonStorageBackend) -> None:
        for spec in DATASET_SPECS.values():
            if self.has_dataset(spec.name):
                continue
            self.write(spec, json_backend.read(spec))


class MetaShellRepository:
    """Repository facade hiding the active storage backend."""

    def __init__(
        self,
        *,
        backend_name: str = "json",
        sqlite_path: str = SQLITE_STORAGE_FILE,
        dataset_paths: dict[str, str] | None = None,
    ) -> None:
        self.backend_name = str(backend_name or "json").strip().lower() or "json"
        self.json_backend = JsonStorageBackend(dataset_paths)
        self.sqlite_backend = SqliteStorageBackend(sqlite_path)

    @property
    def backend(self) -> JsonStorageBackend | SqliteStorageBackend:
        if self.backend_name == "sqlite":
            self.sqlite_backend.migrate_from_json_backend(self.json_backend)
            return self.sqlite_backend
        return self.json_backend

    def load_dataset(self, dataset: str) -> Any:
        spec = DATASET_SPECS[dataset]
        return self.backend.read(spec)

    def save_dataset(self, dataset: str, value: Any) -> None:
        spec = DATASET_SPECS[dataset]
        self.backend.write(spec, value)

    def _resolve_datasets(self, datasets: list[str] | None = None) -> list[str]:
        if not datasets:
            return list(DATASET_SPECS)
        resolved: list[str] = []
        seen: set[str] = set()
        for dataset in datasets:
            name = str(dataset or "").strip()
            if name and name in DATASET_SPECS and name not in seen:
                resolved.append(name)
                seen.add(name)
        return resolved

    def snapshot(self, datasets: list[str] | None = None) -> dict[str, Any]:
        """Return a normalized snapshot for the requested datasets."""
        return {dataset: self.load_dataset(dataset) for dataset in self._resolve_datasets(datasets)}

    def export_snapshot(
        self,
        path: str,
        *,
        datasets: list[str] | None = None,
        include_meta: bool = True,
    ) -> str:
        """Export the requested datasets to a JSON snapshot file."""
        export_path = os.path.expanduser(path)
        names = self._resolve_datasets(datasets)
        payload: dict[str, Any] | dict[str, dict[str, Any]]
        snapshot = self.snapshot(names)
        if include_meta:
            payload = {
                "meta": {
                    "exported_at": _now(),
                    "backend": self.backend_name,
                    "datasets": names,
                },
                "datasets": snapshot,
            }
        else:
            payload = snapshot
        os.makedirs(os.path.dirname(export_path) or ".", exist_ok=True)
        with open(export_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        return export_path

    def backup_snapshot(self, directory: str, *, prefix: str = "metashell-backup") -> str:
        """Write a timestamped backup snapshot into *directory*."""
        timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        filename = f"{prefix}-{timestamp}.json"
        backup_dir = os.path.expanduser(directory)
        os.makedirs(backup_dir, exist_ok=True)
        return self.export_snapshot(os.path.join(backup_dir, filename))

    def import_snapshot(
        self,
        source: str | dict[str, Any],
        *,
        datasets: list[str] | None = None,
    ) -> list[str]:
        """Import datasets from a raw or metadata-wrapped snapshot."""
        if isinstance(source, str):
            with open(os.path.expanduser(source), encoding="utf-8") as handle:
                raw = json.load(handle)
        else:
            raw = source

        payload = raw.get("datasets", raw) if isinstance(raw, dict) else {}
        if not isinstance(payload, dict):
            return []

        requested = datasets or [name for name in payload if name in DATASET_SPECS]
        imported: list[str] = []
        for dataset in self._resolve_datasets(list(requested)):
            if dataset not in payload:
                continue
            self.save_dataset(dataset, payload[dataset])
            imported.append(dataset)
        return imported

    def load_history(self) -> list[dict]:
        return self.load_dataset("history")

    def save_history(self, data: list[dict]) -> None:
        self.save_dataset("history", data)

    def append_history(self, cmd: str, status: str = "success") -> None:
        entries = self.load_history()
        entries.append({"time": _now(), "command": cmd, "status": status})
        self.save_history(entries)

    def load_workspace(self) -> dict[str, Any]:
        return self.load_dataset("workspace")

    def save_workspace(self, data: dict[str, Any]) -> None:
        self.save_dataset("workspace", data)

    def load_notes_store(self) -> dict[str, Any]:
        return self.load_dataset("notes_store")

    def save_notes_store(self, data: dict[str, Any]) -> None:
        self.save_dataset("notes_store", data)

    def load_scans(self) -> list[dict]:
        return self.load_dataset("scans")

    def save_scans(self, data: list[dict]) -> None:
        self.save_dataset("scans", data)

    def load_credentials(self) -> list[dict]:
        return self.load_dataset("credentials")

    def save_credentials(self, data: list[dict]) -> None:
        self.save_dataset("credentials", data)

    def load_vulns(self) -> list[dict]:
        return self.load_dataset("vulns")

    def save_vulns(self, data: list[dict]) -> None:
        self.save_dataset("vulns", data)

    def load_vuln_history(self) -> list[dict]:
        return self.load_dataset("vuln_history")

    def save_vuln_history(self, data: list[dict]) -> None:
        self.save_dataset("vuln_history", data)

    def load_exploits(self) -> list[dict]:
        return self.load_dataset("exploits")

    def save_exploits(self, data: list[dict]) -> None:
        self.save_dataset("exploits", data)


_REPOSITORY_CACHE: MetaShellRepository | None = None
_REPOSITORY_CACHE_KEY: tuple[str, str] | None = None


def get_repository(settings: dict[str, Any] | None = None) -> MetaShellRepository:
    """Return the cached repository for the active storage settings."""
    global _REPOSITORY_CACHE, _REPOSITORY_CACHE_KEY

    source = load_settings() if settings is None else settings
    backend_name = str(source.get("storage_backend", "json")).strip().lower() or "json"
    sqlite_path = os.path.expanduser(
        str(source.get("storage_path") or SQLITE_STORAGE_FILE).strip() or SQLITE_STORAGE_FILE
    )
    cache_key = (backend_name, sqlite_path)
    if _REPOSITORY_CACHE is None or _REPOSITORY_CACHE_KEY != cache_key:
        _REPOSITORY_CACHE = MetaShellRepository(
            backend_name=backend_name,
            sqlite_path=sqlite_path,
        )
        _REPOSITORY_CACHE_KEY = cache_key
    return _REPOSITORY_CACHE


def reset_repository_cache() -> None:
    """Clear the cached repository instance."""
    global _REPOSITORY_CACHE, _REPOSITORY_CACHE_KEY
    _REPOSITORY_CACHE = None
    _REPOSITORY_CACHE_KEY = None
