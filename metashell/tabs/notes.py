"""Notes editor tab — Obsidian/Bear-style 3-panel layout.

Panels:
  Left   (18%)  — Folders + starred/trash shortcuts
  Middle (27%)  — Note list: search, sort, previews, pin indicators, timestamps
  Right  (55%)  — Editor: toolbar (templates, rename, duplicate, pin, tag),
                   Markdown TextArea, live stats bar (words / chars / lines)

Rich data model per note:
  id, title, content, folder, pinned, tags[], created, modified

Additional features:
  • Pentest templates (Recon, Vuln Finding, Credential Log, Methodology, Target)
  • Search across all notes (title + content)
  • Sort by title / date modified / date created
  • Pin notes to top of list
  • Soft-delete to trash with restore
  • Duplicate / Rename in-place
  • Export single note or all notes as Markdown
  • Auto-save on note switch
  • Live word / char / line count
"""

from __future__ import annotations

import datetime
import os
import uuid as _uuid

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, Markdown, Static, TextArea

from metashell.msf_client import MsfClient
from metashell.persistence import load_notes_store, save_notes_store
from metashell.ui import SectionHeader, StatusBanner


# ── pentest templates ─────────────────────────────────────────────────────

_TEMPLATES: dict[str, tuple[str, str]] = {
    "tmpl_recon": ("Recon — {target}", (
        "# Recon: {target}\n\n"
        "## Host Discovery\n- \n\n"
        "## Port Scan\n| Port | State | Service | Banner |\n|------|-------|---------|--------|\n| | | | |\n\n"
        "## OS Fingerprint\n- \n\n"
        "## DNS / Subdomain Enum\n- \n\n"
        "## Web Enumeration\n- Technologies: \n- Interesting Paths: \n\n"
        "## Notes\n- \n"
    )),
    "tmpl_vuln": ("Vuln Finding — {id}", (
        "# Vulnerability Finding\n\n"
        "| Field | Value |\n|-------|-------|\n"
        "| **Title** | |\n"
        "| **Severity** | Critical / High / Medium / Low / Info |\n"
        "| **CVSS** | |\n"
        "| **CVE** | |\n"
        "| **Affected Host** | |\n"
        "| **Affected Port** | |\n\n"
        "## Description\n\n\n"
        "## Steps to Reproduce\n1. \n2. \n3. \n\n"
        "## Evidence / Screenshots\n\n\n"
        "## Impact\n\n\n"
        "## Remediation\n\n\n"
        "## References\n- \n"
    )),
    "tmpl_creds": ("Credentials", (
        "# Credential Log\n\n"
        "| # | Host | Service | Username | Password / Hash | Source | Cracked? |\n"
        "|---|------|---------|----------|-----------------|--------|----------|\n"
        "| 1 | | | | | | |\n\n"
        "## Cracking Notes\n- Tool: \n- Wordlist: \n- Rules: \n\n"
        "## Reuse Map\n- \n"
    )),
    "tmpl_method": ("Methodology Checklist", (
        "# Pentest Methodology Checklist\n\n"
        "## 1. Reconnaissance\n"
        "- [ ] Passive OSINT\n"
        "- [ ] DNS enumeration\n"
        "- [ ] Port scanning (TCP + UDP)\n"
        "- [ ] Service / version detection\n"
        "- [ ] Web directory brute-force\n\n"
        "## 2. Vulnerability Analysis\n"
        "- [ ] Automated vuln scan (Nessus / OpenVAS)\n"
        "- [ ] Manual service-specific checks\n"
        "- [ ] Web app testing (OWASP Top 10)\n"
        "- [ ] Default / weak credentials\n\n"
        "## 3. Exploitation\n"
        "- [ ] Public exploits (searchsploit / MSF)\n"
        "- [ ] Custom exploit development\n"
        "- [ ] Client-side attacks\n\n"
        "## 4. Post-Exploitation\n"
        "- [ ] Privilege escalation\n"
        "- [ ] Credential harvesting\n"
        "- [ ] Lateral movement\n"
        "- [ ] Data exfiltration\n"
        "- [ ] Persistence\n\n"
        "## 5. Reporting\n"
        "- [ ] Executive summary\n"
        "- [ ] Technical findings\n"
        "- [ ] Remediation plan\n"
        "- [ ] Evidence / appendix\n"
    )),
    "tmpl_target": ("Target Profile — {ip}", (
        "# Target: {ip}\n\n"
        "## Overview\n"
        "- **IP:** {ip}\n"
        "- **Hostname:** \n"
        "- **OS:** \n"
        "- **Role:** \n\n"
        "## Open Ports & Services\n"
        "| Port | Service | Version |\n|------|---------|--------|\n| | | |\n\n"
        "## Vulnerabilities\n- \n\n"
        "## Exploitation Path\n- \n\n"
        "## Loot & Credentials\n- \n\n"
        "## Post-Exploitation\n- \n"
    )),
}

_SORT_MODES = ["modified", "created", "title"]
_SORT_LABELS = {"modified": "Date Modified", "created": "Date Created", "title": "Title A-Z"}


class NotesTab(Horizontal):
    DEFAULT_CSS = """
    NotesTab { height: 1fr; width: 1fr; }
    NotesTab #nf_panel { width: 18%; height: 1fr; border-right: solid #1e1e1e; }
    NotesTab #nl_panel { width: 27%; height: 1fr; border-right: solid #1e1e1e; }
    NotesTab #ne_panel { width: 55%; height: 1fr; }
    NotesTab #nf_list { height: 1fr; }
    NotesTab #nl_list { height: 1fr; }
    NotesTab #narea { height: 1fr; }
    NotesTab #n_preview { height: 1fr; display: none; background: #111111; border: solid #1e1e1e; padding: 1 2; }
    NotesTab .note-stats { height: auto; padding: 1 2; background: #0d0d0d; border-top: solid #1a1a1a; color: #555555; }
    NotesTab .note-tags  { height: auto; padding: 1 2 0 2; background: #0d0d0d; color: #888888; }
    """

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._current_id: str = ""
        self._current_folder: str = "All Notes"
        self._sort_mode: str = "modified"
        self._search_query: str = ""
        self._auto_save_timer = None
        self._preview_mode: bool = False

    # ── layout ────────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        # Left — folders
        with Vertical(id="nf_panel"):
            yield SectionHeader(
                "Folders",
                subtitle="Organize notes by folder, starred state, and trash.",
            )
            yield DataTable(id="nf_list", cursor_type="row", show_header=False)
            yield Horizontal(
                Input(placeholder="New folder...", id="nf_new_input"),
                Button("+", id="nf_add", variant="success"),
                classes="tbar",
            )
        # Middle — note list
        with Vertical(id="nl_panel"):
            yield SectionHeader(
                "Notes",
                Button("+ New", id="nl_new", variant="success"),
                subtitle="Search, sort, and jump between engagement notes quickly.",
                title_id="nl_title",
            )
            yield Horizontal(
                Input(placeholder="Search notes...", id="nl_search"),
                Button("Sort", id="nl_sort", variant="default"),
                classes="tbar",
            )
            yield DataTable(id="nl_list", cursor_type="row", show_header=False)
            yield StatusBanner("", id="nl_stat")
        # Right — editor
        with Vertical(id="ne_panel"):
            yield SectionHeader(
                "Editor",
                Button("Save", id="ne_save", variant="success"),
                Button("Preview", id="ne_preview", variant="primary"),
                Button("Rename", id="ne_rename", variant="default"),
                Button("Pin", id="ne_pin", variant="warning"),
                Button("Dup", id="ne_dup", variant="primary"),
                Button("Move", id="ne_move", variant="default"),
                subtitle="Capture recon, findings, credentials, and methodology in one workspace.",
                title_id="ne_title",
            )
            yield Horizontal(
                Button("Recon", id="tmpl_recon", variant="default"),
                Button("Vuln", id="tmpl_vuln", variant="default"),
                Button("Creds", id="tmpl_creds", variant="default"),
                Button("Method", id="tmpl_method", variant="default"),
                Button("Target", id="tmpl_target", variant="default"),
                Button("Export .md", id="ne_export", variant="warning"),
                Button("Export All", id="ne_export_all", variant="warning"),
                Button("Delete", id="ne_delete", variant="error"),
                classes="tbar",
            )
            yield Static("", id="ne_tags", classes="note-tags")
            yield TextArea("", id="narea", language="markdown")
            yield Markdown("", id="n_preview")
            yield Static("  0 words  |  0 chars  |  0 lines", id="ne_stats", classes="note-stats")
            yield StatusBanner("", id="ne_stat")

    # ── mount ─────────────────────────────────────────────────────────────

    def on_mount(self) -> None:
        self.query_one("#nf_list", DataTable).add_column("")
        self.query_one("#nl_list", DataTable).add_column("")

        store = load_notes_store()
        self._refresh_folders(store)
        self._current_folder = "All Notes"
        self._refresh_note_list(store)

        # Select first note
        notes = store.get("notes", [])
        if notes:
            self._current_id = notes[0]["id"]
            self._load_note_into_editor(notes[0])
        self.query_one("#nl_stat", StatusBanner).set_status(
            "Notes loaded",
            "info",
        )
        self.query_one("#ne_stat", StatusBanner).set_status(
            "Auto-save enabled",
            "info",
        )

        # Auto-save every 30 seconds
        self._auto_save_timer = self.set_interval(30, self._auto_save)

    # ── folder panel ──────────────────────────────────────────────────────

    def _refresh_folders(self, store: dict) -> None:
        tbl = self.query_one("#nf_list", DataTable)
        tbl.clear()
        notes = store.get("notes", [])
        trash = store.get("trash", [])
        folders = store.get("folders", [])

        # All Notes
        tbl.add_row(Text(f" 📋  All Notes  ({len(notes)})", style="bold white"), key="F::All Notes")
        # Starred
        pinned = sum(1 for n in notes if n.get("pinned"))
        tbl.add_row(Text(f" ⭐  Starred  ({pinned})", style="yellow"), key="F::Starred")
        # Each folder
        for folder in folders:
            count = sum(1 for n in notes if n.get("folder") == folder)
            tbl.add_row(Text(f" 📁  {folder}  ({count})", style="#aaaaaa"), key=f"F::{folder}")
        # Trash
        tbl.add_row(Text(f" 🗑  Trash  ({len(trash)})", style="dim"), key="F::Trash")

    def _get_filtered_notes(self, store: dict) -> list[dict]:
        """Return notes filtered by current folder + search query, sorted."""
        folder = self._current_folder
        if folder == "Trash":
            notes = list(store.get("trash", []))
        elif folder == "All Notes":
            notes = list(store.get("notes", []))
        elif folder == "Starred":
            notes = [n for n in store.get("notes", []) if n.get("pinned")]
        else:
            notes = [n for n in store.get("notes", []) if n.get("folder") == folder]

        # Search filter
        q = self._search_query.lower()
        if q:
            if q.startswith("tag:"):
                tag_q = q[4:].strip()
                notes = [
                    n for n in notes
                    if any(tag_q in t.lower() for t in n.get("tags", []))
                ]
            else:
                notes = [
                    n for n in notes
                    if q in n.get("title", "").lower() or q in n.get("content", "").lower()
                ]

        # Sort — pinned always first, then by sort mode
        def sort_key(n: dict):
            pinned = 0 if n.get("pinned") else 1
            if self._sort_mode == "title":
                return (pinned, n.get("title", "").lower())
            elif self._sort_mode == "created":
                return (pinned, n.get("created", ""))
            else:  # modified
                return (pinned, n.get("modified", ""))

        reverse = self._sort_mode != "title"
        notes.sort(key=sort_key, reverse=reverse)
        # But pinned should still be at top after reverse
        if reverse:
            pinned_notes = [n for n in notes if n.get("pinned")]
            other_notes = [n for n in notes if not n.get("pinned")]
            notes = pinned_notes + other_notes

        return notes

    # ── note list panel ───────────────────────────────────────────────────

    def _refresh_note_list(self, store: dict | None = None) -> None:
        if store is None:
            store = load_notes_store()
        tbl = self.query_one("#nl_list", DataTable)
        tbl.clear()
        notes = self._get_filtered_notes(store)
        is_trash = self._current_folder == "Trash"

        for note in notes:
            nid = note["id"]
            title = note.get("title", "Untitled")
            preview = note.get("content", "")[:60].replace("\n", " ").strip()
            modified = note.get("modified", "")
            pin_icon = "📌 " if note.get("pinned") else ""
            tags = note.get("tags", [])
            tag_str = f"  [{', '.join(tags)}]" if tags else ""

            if is_trash:
                display = Text(f" 🗑 {title}\n   {preview[:40]}…", style="dim")
            else:
                line1 = f" {pin_icon}{title}{tag_str}"
                line2 = f"   [dim]{preview[:40]}{'…' if len(preview) > 40 else ''}[/dim]"
                line3 = f"   [dim]{modified}[/dim]"
                display = Text.from_markup(f"{line1}\n{line2}\n{line3}")

            tbl.add_row(display, key=f"N::{nid}")

        label = self._current_folder
        sort_label = _SORT_LABELS.get(self._sort_mode, "")
        self.query_one("#nl_title", Label).update(f"  {label}")
        count = len(notes)
        self.query_one("#nl_stat", Static).update(
            f"  [dim]{count} note(s)  |  Sort: {sort_label}[/dim]"
        )

        # Update parent tab title with note count
        try:
            store_for_count = store if store else load_notes_store()
            total = len(store_for_count.get("notes", []))
            from textual.widgets import TabbedContent
            tc = self.app.query_one("#tabs", TabbedContent)
            tab = tc.get_tab("tab_notes")
            tab.label = f"\U0001f4dd Notes ({total})"
        except Exception:
            pass

    # ── editor ────────────────────────────────────────────────────────────

    def _load_note_into_editor(self, note: dict) -> None:
        self._current_id = note["id"]
        title = note.get("title", "Untitled")
        pinned = note.get("pinned", False)
        tags = note.get("tags", [])
        content = note.get("content", "")
        created = note.get("created", "?")
        modified = note.get("modified", "?")
        folder = note.get("folder", "?")

        pin_label = "Unpin" if pinned else "Pin"
        self.query_one("#ne_pin", Button).label = pin_label
        self.query_one("#ne_title", Label).update(
            f"  {'📌 ' if pinned else ''}📝 {title}"
        )
        tag_str = "  ".join(f"[cyan]#{t}[/cyan]" for t in tags) if tags else "[dim]no tags[/dim]"
        self.query_one("#ne_tags", Static).update(
            f"  {tag_str}  [dim]|  📁 {folder}  |  Created {created}  |  Modified {modified}[/dim]"
        )
        self.query_one("#narea", TextArea).text = content
        self._update_stats(content)
        self.query_one("#ne_stat", Static).update(f"  [dim]Loaded '{title}'[/dim]")

    def _update_stats(self, text: str) -> None:
        lines = text.count("\n") + (1 if text else 0)
        words = len(text.split()) if text.strip() else 0
        chars = len(text)
        self.query_one("#ne_stats", Static).update(
            f"  {words} words  |  {chars} chars  |  {lines} lines"
        )

    def on_text_area_changed(self, ev: TextArea.Changed) -> None:
        """Live word count update as user types."""
        if ev.text_area.id == "narea":
            self._update_stats(ev.text_area.text)

    # ── save ──────────────────────────────────────────────────────────────

    def _save_current(self) -> None:
        if not self._current_id:
            return
        store = load_notes_store()
        for note in store.get("notes", []):
            if note["id"] == self._current_id:
                note["content"] = self.query_one("#narea", TextArea).text
                note["modified"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                break
        save_notes_store(store)
        self.query_one("#ne_stat", Static).update(
            f"  [green]Saved[/green] [dim]{datetime.datetime.now().strftime('%H:%M:%S')}[/dim]"
        )

    def _auto_save(self) -> None:
        if self._current_id:
            self._save_current()

    # ── preview toggle ────────────────────────────────────────────────────

    def _toggle_preview(self) -> None:
        self._preview_mode = not self._preview_mode
        area = self.query_one("#narea", TextArea)
        preview = self.query_one("#n_preview", Markdown)
        btn = self.query_one("#ne_preview", Button)

        if self._preview_mode:
            preview.update(area.text)
            area.display = False
            preview.display = True
            btn.label = "Edit"
        else:
            area.display = True
            preview.display = False
            btn.label = "Preview"

    # ── events ────────────────────────────────────────────────────────────

    def on_data_table_row_selected(self, ev: DataTable.RowSelected) -> None:
        key = str(ev.row_key.value)

        # Folder selection
        if ev.control.id == "nf_list" and key.startswith("F::"):
            self._save_current()
            folder = key[3:]
            self._current_folder = folder
            store = load_notes_store()
            self._refresh_note_list(store)
            self._refresh_folders(store)
            return

        # Note selection
        if ev.control.id == "nl_list" and key.startswith("N::"):
            self._save_current()
            nid = key[3:]
            store = load_notes_store()
            # Search in notes and trash
            for note in store.get("notes", []) + store.get("trash", []):
                if note["id"] == nid:
                    self._load_note_into_editor(note)
                    return

    def on_input_submitted(self, ev: Input.Submitted) -> None:
        if ev.input.id == "nl_search":
            val = ev.input.value.strip()
            # #tag syntax adds a tag to current note
            if val.startswith("#") and self._current_id:
                tag = val[1:].strip()
                if tag:
                    self._add_tag(tag)
                    ev.input.value = ""
                    return
            self._search_query = val
            self._refresh_note_list()
        elif ev.input.id == "nf_new_input":
            self._add_folder()

    def _add_tag(self, tag: str) -> None:
        """Add a tag to the current note."""
        store = load_notes_store()
        for note in store.get("notes", []):
            if note["id"] == self._current_id:
                tags = note.setdefault("tags", [])
                if tag not in tags:
                    tags.append(tag)
                    save_notes_store(store)
                    self._load_note_into_editor(note)
                    self._refresh_note_list(store)
                    self.query_one("#ne_stat", Static).update(
                        f"  [green]Tag '#{tag}' added[/green]"
                    )
                else:
                    # Remove tag if already present (toggle)
                    tags.remove(tag)
                    save_notes_store(store)
                    self._load_note_into_editor(note)
                    self._refresh_note_list(store)
                    self.query_one("#ne_stat", Static).update(
                        f"  [yellow]Tag '#{tag}' removed[/yellow]"
                    )
                return

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id or ""

        # Templates
        if bid in _TEMPLATES:
            self._insert_template(bid)
            return

        actions = {
            "ne_save": self._save_current,
            "ne_preview": self._toggle_preview,
            "ne_rename": self._rename_note,
            "ne_pin": self._toggle_pin,
            "ne_dup": self._duplicate_note,
            "ne_move": self._move_to_next_folder,
            "ne_export": self._export_single,
            "ne_export_all": self._export_all,
            "ne_delete": self._delete_note,
            "nl_new": self._create_note,
            "nl_sort": self._cycle_sort,
            "nf_add": self._add_folder,
        }
        handler = actions.get(bid)
        if handler:
            handler()

    # ── note CRUD ─────────────────────────────────────────────────────────

    def _create_note(self) -> None:
        self._save_current()
        store = load_notes_store()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        folder = self._current_folder
        if folder in ("All Notes", "Starred", "Trash"):
            folder = "General"

        note = {
            "id": _uuid.uuid4().hex[:12],
            "title": f"New Note ({now})",
            "content": "",
            "folder": folder,
            "pinned": False,
            "tags": [],
            "created": now,
            "modified": now,
        }
        store["notes"].insert(0, note)
        save_notes_store(store)
        self._refresh_note_list(store)
        self._refresh_folders(store)
        self._load_note_into_editor(note)
        self.query_one("#narea", TextArea).focus()

    def _rename_note(self) -> None:
        if not self._current_id:
            return
        # Use the search input for rename input
        new_name = self.query_one("#nl_search", Input).value.strip()
        if not new_name:
            self.query_one("#ne_stat", Static).update(
                "  [yellow]Type the new name in the search box, then press Rename[/yellow]"
            )
            return
        store = load_notes_store()
        for note in store.get("notes", []):
            if note["id"] == self._current_id:
                note["title"] = new_name
                note["modified"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                save_notes_store(store)
                self.query_one("#nl_search", Input).value = ""
                self._refresh_note_list(store)
                self._load_note_into_editor(note)
                self.query_one("#ne_stat", Static).update(
                    f"  [green]Renamed to '{new_name}'[/green]"
                )
                return

    def _toggle_pin(self) -> None:
        if not self._current_id:
            return
        store = load_notes_store()
        for note in store.get("notes", []):
            if note["id"] == self._current_id:
                note["pinned"] = not note.get("pinned", False)
                save_notes_store(store)
                self._refresh_note_list(store)
                self._refresh_folders(store)
                self._load_note_into_editor(note)
                return

    def _duplicate_note(self) -> None:
        if not self._current_id:
            return
        self._save_current()
        store = load_notes_store()
        for note in store.get("notes", []):
            if note["id"] == self._current_id:
                now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                dup = {
                    "id": _uuid.uuid4().hex[:12],
                    "title": f"{note['title']} (copy)",
                    "content": note["content"],
                    "folder": note["folder"],
                    "pinned": False,
                    "tags": list(note.get("tags", [])),
                    "created": now,
                    "modified": now,
                }
                store["notes"].insert(0, dup)
                save_notes_store(store)
                self._refresh_note_list(store)
                self._refresh_folders(store)
                self._load_note_into_editor(dup)
                self.query_one("#ne_stat", Static).update("  [green]Note duplicated[/green]")
                return

    def _move_to_next_folder(self) -> None:
        """Cycle the current note through available folders."""
        if not self._current_id:
            return
        store = load_notes_store()
        folders = store.get("folders", ["General"])
        for note in store.get("notes", []):
            if note["id"] == self._current_id:
                current = note.get("folder", "General")
                try:
                    idx = folders.index(current)
                    note["folder"] = folders[(idx + 1) % len(folders)]
                except ValueError:
                    note["folder"] = folders[0]
                note["modified"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                save_notes_store(store)
                self._refresh_note_list(store)
                self._refresh_folders(store)
                self._load_note_into_editor(note)
                self.query_one("#ne_stat", Static).update(
                    f"  [green]Moved to '{note['folder']}'[/green]"
                )
                return

    def _delete_note(self) -> None:
        if not self._current_id:
            return
        store = load_notes_store()

        # If we're viewing trash, permanently delete
        if self._current_folder == "Trash":
            store["trash"] = [n for n in store.get("trash", []) if n["id"] != self._current_id]
            save_notes_store(store)
            self._current_id = ""
            self._refresh_note_list(store)
            self._refresh_folders(store)
            self.query_one("#narea", TextArea).text = ""
            self.query_one("#ne_stat", Static).update("  [red]Permanently deleted[/red]")
            return

        # Soft delete — move to trash
        notes = store.get("notes", [])
        target = None
        for i, note in enumerate(notes):
            if note["id"] == self._current_id:
                target = notes.pop(i)
                break
        if target:
            store.setdefault("trash", []).append(target)
            store["notes"] = notes
            save_notes_store(store)
            self._refresh_note_list(store)
            self._refresh_folders(store)
            # Load next note
            remaining = self._get_filtered_notes(store)
            if remaining:
                self._load_note_into_editor(remaining[0])
            else:
                self._current_id = ""
                self.query_one("#narea", TextArea).text = ""
                self.query_one("#ne_title", Label).update("  Editor")
            self.query_one("#ne_stat", Static).update(
                "  [yellow]Moved to Trash (go to Trash to restore or permanently delete)[/yellow]"
            )

    # ── folder management ─────────────────────────────────────────────────

    def _add_folder(self) -> None:
        name = self.query_one("#nf_new_input", Input).value.strip()
        if not name:
            return
        store = load_notes_store()
        folders = store.setdefault("folders", [])
        if name not in folders:
            folders.append(name)
            save_notes_store(store)
            self._refresh_folders(store)
        self.query_one("#nf_new_input", Input).value = ""

    # ── sort ──────────────────────────────────────────────────────────────

    def _cycle_sort(self) -> None:
        idx = _SORT_MODES.index(self._sort_mode) if self._sort_mode in _SORT_MODES else 0
        self._sort_mode = _SORT_MODES[(idx + 1) % len(_SORT_MODES)]
        self._refresh_note_list()

    # ── templates ─────────────────────────────────────────────────────────

    def _insert_template(self, template_id: str) -> None:
        self._save_current()
        store = load_notes_store()
        tmpl_title, tmpl_content = _TEMPLATES[template_id]
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        folder = self._current_folder
        if folder in ("All Notes", "Starred", "Trash"):
            folder = "General"

        note = {
            "id": _uuid.uuid4().hex[:12],
            "title": tmpl_title.format(target="?", id=_uuid.uuid4().hex[:6], ip="?"),
            "content": tmpl_content.format(target="?", id="?", ip="?"),
            "folder": folder,
            "pinned": False,
            "tags": [],
            "created": now,
            "modified": now,
        }
        store["notes"].insert(0, note)
        save_notes_store(store)
        self._refresh_note_list(store)
        self._refresh_folders(store)
        self._load_note_into_editor(note)
        self.query_one("#narea", TextArea).focus()
        self.query_one("#ne_stat", Static).update(
            f"  [green]Created from template: {template_id.replace('tmpl_', '')}[/green]"
        )

    # ── export ────────────────────────────────────────────────────────────

    def _export_single(self) -> None:
        if not self._current_id:
            return
        self._save_current()
        store = load_notes_store()
        for note in store.get("notes", []) + store.get("trash", []):
            if note["id"] == self._current_id:
                safe_name = "".join(
                    c for c in note["title"] if c.isalnum() or c in " ._-"
                ).rstrip() or "note"
                path = os.path.expanduser(f"~/metashell_{safe_name}.md")
                try:
                    with open(path, "w") as fh:
                        fh.write(note["content"])
                    self.query_one("#ne_stat", Static).update(
                        f"  [green]Exported → {path}[/green]"
                    )
                    self.app.notify(f"Note exported to {path}", title="Notes")
                except Exception as exc:
                    self.query_one("#ne_stat", Static).update(
                        f"  [red]Export failed: {exc}[/red]"
                    )
                return

    def _export_all(self) -> None:
        self._save_current()
        store = load_notes_store()
        notes = store.get("notes", [])
        if not notes:
            self.query_one("#ne_stat", Static).update("  [dim]No notes to export.[/dim]")
            return
        lines = [
            "# MetaShell — All Notes Export",
            f"Exported: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"Total notes: {len(notes)}",
            "",
            "---",
            "",
        ]
        for note in notes:
            lines.append(f"## {note.get('title', 'Untitled')}")
            lines.append(f"*Folder: {note.get('folder', '?')} | "
                         f"Modified: {note.get('modified', '?')} | "
                         f"Tags: {', '.join(note.get('tags', [])) or 'none'}*")
            lines.append("")
            lines.append(note.get("content", ""))
            lines.append("")
            lines.append("---")
            lines.append("")

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.expanduser(f"~/metashell_all_notes_{ts}.md")
        try:
            with open(path, "w") as fh:
                fh.write("\n".join(lines))
            self.query_one("#ne_stat", Static).update(
                f"  [green]Exported {len(notes)} notes → {path}[/green]"
            )
            self.app.notify(f"Exported {len(notes)} notes to {path}", title="Notes")
        except Exception as exc:
            self.query_one("#ne_stat", Static).update(f"  [red]Export failed: {exc}[/red]")

    # ── public API (used by app.py) ───────────────────────────────────────

    def programmatic_create(self, name: str, content: str) -> None:
        """Create a note from code (e.g. target template from workspace)."""
        self._save_current()
        store = load_notes_store()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Check if note with this title already exists
        for note in store.get("notes", []):
            if note["title"] == name:
                self._load_note_into_editor(note)
                return

        note = {
            "id": _uuid.uuid4().hex[:12],
            "title": name,
            "content": content,
            "folder": "Recon",
            "pinned": False,
            "tags": [],
            "created": now,
            "modified": now,
        }
        store["notes"].insert(0, note)
        save_notes_store(store)
        self._refresh_note_list(store)
        self._refresh_folders(store)
        self._load_note_into_editor(note)
