"""Credential Manager tab — store, search, and export discovered credentials."""

from __future__ import annotations

import csv
import io
import time

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, RichLog, Select, Static

from metashell.msf_client import MsfClient
from metashell.persistence import load_credentials, save_credentials

class CredentialsTab(Horizontal):
    DEFAULT_CSS = (
        "CredentialsTab { height: 1fr; width: 1fr; } "
        "CredentialsTab #cred_list_panel { width: 60%; height: 1fr; border-right: solid #1e1e1e; } "
        "CredentialsTab #cred_form_panel { width: 40%; height: 1fr; } "
        "CredentialsTab #credtbl { height: 1fr; } "
        "CredentialsTab #cred_detail { height: 1fr; background: #050505; border: solid #1a1a1a; padding: 0 1; } "
        "CredentialsTab .cred-row { height: auto; padding: 0 1 1 1; } "
        "CredentialsTab .cred-field { width: 1fr; } "
        "CredentialsTab #cred_filter { width: 1fr; margin: 0 1; } "
    )

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._creds: list[dict] = []
        self._selected_idx: int | None = None

    def compose(self) -> ComposeResult:
        with Vertical(id="cred_list_panel"):
            yield Horizontal(
                Label("  Credentials", classes="ptitle"),
                Button("+ Add", id="cred_add", variant="success"),
                Button("Import MSF", id="cred_import", variant="primary"),
                Button("Export CSV", id="cred_export"),
                Button("Delete", id="cred_del", variant="error"),
                classes="phead",
            )
            yield Horizontal(
                Label(" Filter:", classes="flbl"),
                Input(placeholder="Search credentials...", id="cred_filter"),
                classes="cred-row",
            )
            yield DataTable(id="credtbl", cursor_type="row")
            yield Static("", id="cred_status", classes="dbox")
        with Vertical(id="cred_form_panel"):
            yield Horizontal(
                Label("  Add / Edit Credential", classes="ptitle"),
                classes="phead",
            )
            yield RichLog(id="cred_detail", highlight=True, markup=True, wrap=True)
            yield Horizontal(
                Label(" Host:", classes="flbl"),
                Input(placeholder="e.g. 192.168.1.10", id="cred_host", classes="cred-field"),
                classes="cred-row",
            )
            yield Horizontal(
                Label(" Port:", classes="flbl"),
                Input(placeholder="e.g. 22", id="cred_port", classes="cred-field"),
                classes="cred-row",
            )
            yield Horizontal(
                Label(" Service:", classes="flbl"),
                Input(placeholder="e.g. ssh, smb, http", id="cred_service", classes="cred-field"),
                classes="cred-row",
            )
            yield Horizontal(
                Label(" Username:", classes="flbl"),
                Input(placeholder="Username", id="cred_user", classes="cred-field"),
                classes="cred-row",
            )
            yield Horizontal(
                Label(" Secret:", classes="flbl"),
                Input(placeholder="Password or hash", id="cred_secret", classes="cred-field", password=True),
                classes="cred-row",
            )
            yield Horizontal(
                Label(" Type:", classes="flbl"),
                Select(
                    [("Password", "password"), ("Hash", "hash"), ("Token", "token"), ("Key", "key")],
                    value="password",
                    id="cred_type",
                ),
                classes="cred-row",
            )
            yield Horizontal(
                Label(" Notes:", classes="flbl"),
                Input(placeholder="Optional notes", id="cred_notes", classes="cred-field"),
                classes="cred-row",
            )
            yield Horizontal(
                Button("Save", id="cred_save", variant="success"),
                Button("Clear", id="cred_clear"),
                classes="cred-row",
            )

    def on_mount(self) -> None:
        tbl = self.query_one("#credtbl", DataTable)
        tbl.add_columns("Host", "Port", "Service", "User", "Type")
        self._load_creds()

    # ── data ──────────────────────────────────────────────────────────────

    def _load_creds(self) -> None:
        self._creds = load_credentials()
        self._refresh_table()

    def _refresh_table(self, filter_text: str = "") -> None:
        tbl = self.query_one("#credtbl", DataTable)
        tbl.clear()
        ft = filter_text.lower()
        shown = 0
        for i, c in enumerate(self._creds):
            row_text = f"{c.get('host', '')} {c.get('service', '')} {c.get('user', '')} {c.get('notes', '')}"
            if ft and ft not in row_text.lower():
                continue
            tbl.add_row(
                c.get("host", ""),
                c.get("port", ""),
                c.get("service", ""),
                c.get("user", ""),
                c.get("type", "password"),
                key=f"CR::{i}",
            )
            shown += 1
        self.query_one("#cred_status", Static).update(
            f"  [dim]{shown}/{len(self._creds)} credential(s)[/dim]"
        )

    def _save_creds(self) -> None:
        save_credentials(self._creds)
        self._refresh_table()

    # ── form ──────────────────────────────────────────────────────────────

    def _clear_form(self) -> None:
        self._selected_idx = None
        for fid in ("cred_host", "cred_port", "cred_service", "cred_user", "cred_secret", "cred_notes"):
            self.query_one(f"#{fid}", Input).value = ""
        self.query_one("#cred_type", Select).value = "password"

    def _populate_form(self, cred: dict) -> None:
        self.query_one("#cred_host", Input).value = cred.get("host", "")
        self.query_one("#cred_port", Input).value = cred.get("port", "")
        self.query_one("#cred_service", Input).value = cred.get("service", "")
        self.query_one("#cred_user", Input).value = cred.get("user", "")
        self.query_one("#cred_secret", Input).value = cred.get("secret", "")
        self.query_one("#cred_notes", Input).value = cred.get("notes", "")
        self.query_one("#cred_type", Select).value = cred.get("type", "password")

    def _form_to_dict(self) -> dict:
        return {
            "host": self.query_one("#cred_host", Input).value.strip(),
            "port": self.query_one("#cred_port", Input).value.strip(),
            "service": self.query_one("#cred_service", Input).value.strip(),
            "user": self.query_one("#cred_user", Input).value.strip(),
            "secret": self.query_one("#cred_secret", Input).value.strip(),
            "type": self.query_one("#cred_type", Select).value,
            "notes": self.query_one("#cred_notes", Input).value.strip(),
            "added": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

    # ── detail view ───────────────────────────────────────────────────────

    def _render_detail(self, cred: dict) -> None:
        log = self.query_one("#cred_detail", RichLog)
        log.clear()
        log.write(
            f"\n [bold magenta]Credential Detail[/bold magenta]\n"
            f" [dim]{'─' * 40}[/dim]\n"
            f" [cyan]Host    :[/cyan]  {cred.get('host', '-')}\n"
            f" [cyan]Port    :[/cyan]  {cred.get('port', '-')}\n"
            f" [cyan]Service :[/cyan]  {cred.get('service', '-')}\n"
            f" [cyan]User    :[/cyan]  {cred.get('user', '-')}\n"
            f" [cyan]Type    :[/cyan]  {cred.get('type', 'password')}\n"
            f" [cyan]Secret  :[/cyan]  {'••••••••' if cred.get('secret') else '-'}\n"
            f" [cyan]Notes   :[/cyan]  {cred.get('notes', '-')}\n"
            f" [cyan]Added   :[/cyan]  {cred.get('added', '-')}\n"
        )

    # ── import from MSF ──────────────────────────────────────────────────

    @work(thread=True)
    def _import_msf_creds(self) -> None:
        if not self.msf.connected:
            self.app.call_from_thread(
                lambda: self.query_one("#cred_status", Static).update(
                    "  [red]Not connected to Metasploit[/red]"
                )
            )
            return

        self.app.call_from_thread(
            lambda: self.query_one("#cred_status", Static).update(
                "  [dim]Importing credentials from MSF...[/dim]"
            )
        )

        try:
            raw = self.msf.client.call("db.creds", {})
            creds_list = raw.get("creds", []) if isinstance(raw, dict) else []
        except Exception:
            creds_list = []

        added = 0
        existing_keys = {
            (c.get("host", ""), c.get("user", ""), c.get("secret", ""))
            for c in self._creds
        }

        for c in creds_list:
            host = c.get("host", "")
            user = c.get("user", "")
            secret = c.get("pass", "")
            key = (host, user, secret)
            if key in existing_keys:
                continue
            self._creds.append({
                "host": host,
                "port": str(c.get("port", "")),
                "service": c.get("sname", ""),
                "user": user,
                "secret": secret,
                "type": c.get("ptype", "password"),
                "notes": "Imported from MSF",
                "added": time.strftime("%Y-%m-%d %H:%M:%S"),
            })
            existing_keys.add(key)
            added += 1

        self.app.call_from_thread(self._save_creds)
        self.app.call_from_thread(
            lambda: self.query_one("#cred_status", Static).update(
                f"  [green]{added} credential(s) imported[/green]"
            )
        )

    # ── export ────────────────────────────────────────────────────────────

    def _export_csv(self) -> None:
        if not self._creds:
            self.query_one("#cred_status", Static).update("  [yellow]No credentials to export[/yellow]")
            return
        path = "metashell_creds.csv"
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["host", "port", "service", "user", "secret", "type", "notes", "added"])
        writer.writeheader()
        for c in self._creds:
            writer.writerow(c)
        with open(path, "w", encoding="utf-8") as f:
            f.write(buf.getvalue())
        self.query_one("#cred_status", Static).update(f"  [green]Exported {len(self._creds)} creds to {path}[/green]")

    # ── events ────────────────────────────────────────────────────────────

    def on_input_changed(self, ev: Input.Changed) -> None:
        if ev.input.id == "cred_filter":
            self._refresh_table(ev.value)

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        key = str(ev.row_key.value)
        if key.startswith("CR::"):
            idx = int(key[4:])
            if 0 <= idx < len(self._creds):
                self._selected_idx = idx
                cred = self._creds[idx]
                self._render_detail(cred)
                self._populate_form(cred)

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "cred_add":
            self._clear_form()
            self.query_one("#cred_host", Input).focus()
        elif bid == "cred_save":
            data = self._form_to_dict()
            if not data["host"] and not data["user"]:
                self.query_one("#cred_status", Static).update(
                    "  [yellow]Host or Username required[/yellow]"
                )
                return
            if self._selected_idx is not None and 0 <= self._selected_idx < len(self._creds):
                self._creds[self._selected_idx] = data
            else:
                self._creds.append(data)
            self._save_creds()
            self._clear_form()
            self.query_one("#cred_status", Static).update("  [green]Credential saved[/green]")
        elif bid == "cred_clear":
            self._clear_form()
        elif bid == "cred_del":
            if self._selected_idx is not None and 0 <= self._selected_idx < len(self._creds):
                self._creds.pop(self._selected_idx)
                self._selected_idx = None
                self._save_creds()
                self._clear_form()
                self.query_one("#cred_status", Static).update("  [dim]Credential deleted[/dim]")
        elif bid == "cred_import":
            self._import_msf_creds()
        elif bid == "cred_export":
            self._export_csv()
