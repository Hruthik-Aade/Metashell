from __future__ import annotations

import json
import os
import tempfile
import unittest

from metashell.config import MAX_HISTORY_ENTRIES
from metashell.repository import DEFAULT_JSON_PATHS, MetaShellRepository


class RepositoryTests(unittest.TestCase):
    def _dataset_paths(self, root: str) -> dict[str, str]:
        return {name: os.path.join(root, f"{name}.json") for name in DEFAULT_JSON_PATHS}

    def test_json_backend_trims_history_to_configured_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = MetaShellRepository(backend_name="json", dataset_paths=self._dataset_paths(tmp))
            entries = [{"index": index} for index in range(MAX_HISTORY_ENTRIES + 3)]
            repo.save_history(entries)

            loaded = repo.load_history()

            self.assertEqual(len(loaded), MAX_HISTORY_ENTRIES)
            self.assertEqual(loaded[0]["index"], 3)

    def test_notes_store_migrates_legacy_flat_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._dataset_paths(tmp)
            with open(paths["notes_store"], "w", encoding="utf-8") as handle:
                json.dump({"Legacy Note": "legacy body"}, handle)

            repo = MetaShellRepository(backend_name="json", dataset_paths=paths)
            store = repo.load_notes_store()

            self.assertIn("folders", store)
            self.assertIn("notes", store)
            self.assertEqual(store["notes"][0]["title"], "Legacy Note")
            self.assertEqual(store["notes"][0]["content"], "legacy body")

    def test_sqlite_backend_migrates_data_from_json_backend(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._dataset_paths(tmp)
            db_path = os.path.join(tmp, "metashell.db")

            json_repo = MetaShellRepository(backend_name="json", dataset_paths=paths, sqlite_path=db_path)
            json_repo.save_workspace({"name": "default", "targets": [{"ip": "10.10.10.5"}]})
            json_repo.save_vuln_history([{"target": "10.10.10.5", "count": 2}])

            sqlite_repo = MetaShellRepository(backend_name="sqlite", dataset_paths=paths, sqlite_path=db_path)
            workspace = sqlite_repo.load_workspace()
            vuln_history = sqlite_repo.load_vuln_history()

            self.assertEqual(workspace["targets"][0]["ip"], "10.10.10.5")
            self.assertEqual(vuln_history[0]["count"], 2)

    def test_export_and_import_snapshot_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source_paths = self._dataset_paths(tmp)
            export_path = os.path.join(tmp, "snapshot.json")
            imported_root = os.path.join(tmp, "imported")
            os.makedirs(imported_root, exist_ok=True)
            imported_paths = self._dataset_paths(imported_root)

            source_repo = MetaShellRepository(
                backend_name="json",
                dataset_paths=source_paths,
                sqlite_path=os.path.join(tmp, "source.db"),
            )
            source_repo.save_workspace({"name": "default", "targets": [{"ip": "10.10.10.8", "status": "Alive"}]})
            source_repo.save_vulns([{"host": "10.10.10.8", "name": "SMB Signing Disabled"}])

            written_path = source_repo.export_snapshot(export_path, datasets=["workspace", "vulns"])
            with open(written_path, encoding="utf-8") as handle:
                payload = json.load(handle)

            self.assertEqual(payload["meta"]["datasets"], ["workspace", "vulns"])

            imported_repo = MetaShellRepository(
                backend_name="json",
                dataset_paths=imported_paths,
                sqlite_path=os.path.join(tmp, "imported.db"),
            )
            imported = imported_repo.import_snapshot(written_path)

            self.assertEqual(imported, ["workspace", "vulns"])
            self.assertEqual(imported_repo.load_workspace()["targets"][0]["ip"], "10.10.10.8")
            self.assertEqual(imported_repo.load_vulns()[0]["name"], "SMB Signing Disabled")

    def test_backup_snapshot_creates_timestamped_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = MetaShellRepository(
                backend_name="json",
                dataset_paths=self._dataset_paths(tmp),
                sqlite_path=os.path.join(tmp, "metashell.db"),
            )
            repo.save_history([{"command": "help"}])

            backup_path = repo.backup_snapshot(tmp, prefix="qa-backup")

            self.assertTrue(os.path.exists(backup_path))
            self.assertIn("qa-backup-", os.path.basename(backup_path))
            with open(backup_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual(payload["datasets"]["history"][0]["command"], "help")


if __name__ == "__main__":
    unittest.main()
