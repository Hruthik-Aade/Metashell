"""Command history tab."""

from __future__ import annotations

import datetime
import os

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, Static

from metashell.msf_client import MsfClient
from metashell.persistence import _write_json, load_history, save_history
from metashell.ui import SectionHeader, StatusBanner


class HistoryTab(Vertical):
    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf

    def compose(self) -> ComposeResult:
        yield SectionHeader(
            "History",
            Button("Replay", id="hrep", variant="success"),
            Button("Refresh", id="href", variant="primary"),
            Button("Export", id="hexp", variant="default"),
            Button("Clear", id="hclr", variant="error"),
            subtitle="Review command chronology, replay useful sequences, and export operator history.",
        )
        yield Horizontal(Input(placeholder="filter...", id="hfilter"), classes="tbar")
        yield DataTable(id="htbl", cursor_type="row")
        yield StatusBanner("", id="hstat")

    def on_mount(self) -> None:
        tbl = self.query_one("#htbl", DataTable)
        tbl.add_columns("Time", "Command", "Status")
        self._load_entries()

    def _load_entries(self) -> None:
        tbl = self.query_one("#htbl", DataTable)
        search = self.query_one("#hfilter", Input).value.strip().lower()
        tbl.clear()
        entries = load_history()
        count = 0
        for entry in reversed(entries):
            if search and search not in entry["command"].lower():
                continue
            status_icon = "✔" if entry["status"] == "success" else "✗"
            status_colour = "green" if entry["status"] == "success" else "red"
            tbl.add_row(entry["time"], entry["command"], Text(status_icon, style=status_colour))
            count += 1
        self.query_one("#hstat", Static).update(f"  [dim]{count} entries[/dim]")

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id or ""
        if bid == "href":
            self._load_entries()
        elif bid == "hclr":
            self.app.confirm(
                "Clear command history?",
                "This removes the persisted command history from MetaShell.",
                lambda: (save_history([]), self._load_entries()),
                confirm_label="Clear History",
            )
        elif bid == "hexp":
            path = os.path.expanduser(
                f"~/metashell_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            )
            _write_json(path, load_history())
            self.query_one("#hstat", Static).update(f"  [green]Exported -> {path}[/green]")
            self.app.notify(f"History exported to {path}", title="History")
        elif bid == "hrep":
            try:
                tbl = self.query_one("#htbl", DataTable)
                row = tbl.get_row_at(tbl.cursor_row)
                self.app.send_to_console(str(row[1]))
            except Exception:
                self.query_one("#hstat", Static).update("  [red]Select a command row first.[/red]")

    def on_input_submitted(self, ev: Input.Submitted) -> None:
        if ev.input.id == "hfilter":
            self._load_entries()
