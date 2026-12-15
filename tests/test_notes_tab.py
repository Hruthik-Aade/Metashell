from __future__ import annotations

import unittest
from unittest.mock import patch

from metashell.tabs.notes import NotesTab


class NotesTabTests(unittest.TestCase):
    def test_get_filtered_notes_honors_tag_search_and_pinned_order(self) -> None:
        store = {
            "folders": ["General", "Recon"],
            "notes": [
                {
                    "id": "1",
                    "title": "Alpha Note",
                    "content": "one",
                    "folder": "Recon",
                    "pinned": False,
                    "tags": ["alpha"],
                    "created": "2026-04-14 10:00:00",
                    "modified": "2026-04-14 10:00:00",
                },
                {
                    "id": "2",
                    "title": "Bravo Note",
                    "content": "two",
                    "folder": "Recon",
                    "pinned": True,
                    "tags": ["alpha", "priority"],
                    "created": "2026-04-14 11:00:00",
                    "modified": "2026-04-14 11:00:00",
                },
                {
                    "id": "3",
                    "title": "Charlie Note",
                    "content": "three",
                    "folder": "General",
                    "pinned": False,
                    "tags": ["other"],
                    "created": "2026-04-14 12:00:00",
                    "modified": "2026-04-14 12:00:00",
                },
            ],
            "trash": [],
        }
        tab = NotesTab(msf=object())
        tab._current_folder = "All Notes"
        tab._sort_mode = "modified"
        tab._search_query = "tag:alpha"

        filtered = tab._get_filtered_notes(store)

        self.assertEqual([note["id"] for note in filtered], ["2", "1"])

    @patch("metashell.tabs.notes.save_notes_store")
    @patch("metashell.tabs.notes.load_notes_store")
    def test_programmatic_create_creates_recon_note_once_and_reuses_existing(
        self,
        mock_load_notes_store,
        mock_save_notes_store,
    ) -> None:
        store = {
            "folders": ["General", "Recon"],
            "notes": [],
            "trash": [],
        }
        mock_load_notes_store.return_value = store

        tab = NotesTab(msf=object())
        tab._save_current = lambda: None  # type: ignore[method-assign]
        refreshed: list[str] = []
        loaded: list[str] = []
        tab._refresh_note_list = lambda _store=None: refreshed.append("list")  # type: ignore[method-assign]
        tab._refresh_folders = lambda _store: refreshed.append("folders")  # type: ignore[method-assign]
        tab._load_note_into_editor = lambda note: loaded.append(note["title"])  # type: ignore[method-assign]

        tab.programmatic_create("AI Recon Summary", "content body")
        tab.programmatic_create("AI Recon Summary", "updated body should not duplicate")

        self.assertEqual(len(store["notes"]), 1)
        self.assertEqual(store["notes"][0]["title"], "AI Recon Summary")
        self.assertEqual(store["notes"][0]["content"], "content body")
        self.assertEqual(store["notes"][0]["folder"], "Recon")
        self.assertEqual(mock_save_notes_store.call_count, 1)
        self.assertEqual(loaded, ["AI Recon Summary", "AI Recon Summary"])
        self.assertEqual(refreshed, ["list", "folders"])


if __name__ == "__main__":
    unittest.main()
