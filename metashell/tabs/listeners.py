"""Listener / Handler Manager tab — quick-launch exploit/multi/handler."""

from __future__ import annotations

import threading
import time

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, RichLog, Select, Static

from metashell.msf_client import MsfClient
# Common handler payload presets
_HANDLER_PRESETS = [
    ("Win Meterpreter x86 TCP", "windows/meterpreter/reverse_tcp"),
    ("Win Meterpreter x64 TCP", "windows/x64/meterpreter/reverse_tcp"),
    ("Linux Meterpreter x86 TCP", "linux/x86/meterpreter/reverse_tcp"),
    ("Linux Meterpreter x64 TCP", "linux/x64/meterpreter/reverse_tcp"),
    ("PHP Meterpreter TCP", "php/meterpreter/reverse_tcp"),
    ("Python Meterpreter TCP", "python/meterpreter/reverse_tcp"),
    ("Java Meterpreter TCP", "java/meterpreter/reverse_tcp"),
    ("Generic Shell TCP", "generic/shell_reverse_tcp"),
    ("Win Meterpreter HTTPS", "windows/meterpreter/reverse_https"),
    ("Win x64 Meterpreter HTTPS", "windows/x64/meterpreter/reverse_https"),
]


class ListenersTab(Horizontal):
    DEFAULT_CSS = (
        "ListenersTab { height: 1fr; width: 1fr; } "
        "ListenersTab #lsn_form_panel { width: 45%; height: 1fr; border-right: solid #1e1e1e; } "
        "ListenersTab #lsn_active_panel { width: 55%; height: 1fr; } "
        "ListenersTab #lsn_log { height: 1fr; background: #050505; border: solid #1a1a1a; padding: 0 1; } "
        "ListenersTab #lsn_jobs_tbl { height: 1fr; } "
        "ListenersTab .lsn-row { height: auto; padding: 0 1 1 1; } "
        "ListenersTab .lsn-field { width: 1fr; } "
    )

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._selected_job: str | None = None
        self._poll_timer = None

    def compose(self) -> ComposeResult:
        with Vertical(id="lsn_form_panel"):
            yield Horizontal(
                Label("  Quick Handler Setup", classes="ptitle"),
                classes="phead",
            )
            yield Horizontal(
                Label(" Preset: ", classes="flbl"),
                Select(_HANDLER_PRESETS, value="windows/meterpreter/reverse_tcp", id="lsn_preset"),
                classes="lsn-row",
            )
            yield Horizontal(
                Label(" Payload:", classes="flbl"),
                Input(
                    placeholder="payload (auto-filled from preset)",
                    id="lsn_payload",
                    classes="lsn-field",
                    value="windows/meterpreter/reverse_tcp",
                ),
                classes="lsn-row",
            )
            yield Horizontal(
                Label(" LHOST:  ", classes="flbl"),
                Input(placeholder="e.g. 0.0.0.0", id="lsn_lhost", classes="lsn-field", value="0.0.0.0"),
                classes="lsn-row",
            )
            yield Horizontal(
                Label(" LPORT:  ", classes="flbl"),
                Input(placeholder="e.g. 4444", id="lsn_lport", classes="lsn-field", value="4444"),
                classes="lsn-row",
            )
            yield Horizontal(
                Label(" Extra:  ", classes="flbl"),
                Input(
                    placeholder="extra options (e.g. ExitOnSession=false)",
                    id="lsn_extra",
                    classes="lsn-field",
                ),
                classes="lsn-row",
            )
            yield Horizontal(
                Button("Launch Handler", id="lsn_launch", variant="success"),
                Button("Send to Console", id="lsn_to_console", variant="primary"),
                classes="lsn-row",
            )
            yield Static("", id="lsn_status", classes="dbox")
            yield RichLog(id="lsn_log", highlight=True, markup=True, wrap=True)

        with Vertical(id="lsn_active_panel"):
            yield Horizontal(
                Label("  Active Jobs / Listeners", classes="ptitle"),
                Button("Refresh", id="lsn_refresh", variant="primary"),
                Button("Kill Job", id="lsn_kill", variant="error"),
                classes="phead",
            )
            yield DataTable(id="lsn_jobs_tbl", cursor_type="row")

    def on_mount(self) -> None:
        tbl = self.query_one("#lsn_jobs_tbl", DataTable)
        tbl.add_columns("Job ID", "Name", "Payload / Info")
        self.query_one("#lsn_log", RichLog).clear()
        # Auto-detect LHOST
        self._detect_lhost()

    @work(thread=True)
    def _detect_lhost(self) -> None:
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            self.app.call_from_thread(
                lambda: setattr(self.query_one("#lsn_lhost", Input), "value", ip)
                if self.query_one("#lsn_lhost", Input).value == "0.0.0.0"
                else None
            )
        except Exception:
            pass

    # ── preset selection ──────────────────────────────────────────────────

    def on_select_changed(self, ev: Select.Changed) -> None:
        if ev.select.id == "lsn_preset":
            self.query_one("#lsn_payload", Input).value = str(ev.value)

    # ── build handler command set ─────────────────────────────────────────

    def _build_handler_commands(self) -> list[str]:
        payload = self.query_one("#lsn_payload", Input).value.strip()
        lhost = self.query_one("#lsn_lhost", Input).value.strip()
        lport = self.query_one("#lsn_lport", Input).value.strip()
        extra = self.query_one("#lsn_extra", Input).value.strip()

        cmds = [
            "use exploit/multi/handler",
            f"set PAYLOAD {payload}",
            f"set LHOST {lhost}",
            f"set LPORT {lport}",
        ]
        if extra:
            for opt in extra.split():
                if "=" in opt:
                    cmds.append(f"set {opt.replace('=', ' ', 1)}")
        cmds.append("exploit -j -z")
        return cmds

    # ── launch ────────────────────────────────────────────────────────────

    @work(thread=True)
    def _launch_handler(self) -> None:
        if not self.msf.connected:
            self.app.call_from_thread(
                lambda: self.query_one("#lsn_status", Static).update(
                    "  [red]Not connected to Metasploit[/red]"
                )
            )
            return

        from metashell.validation import validate_lhost, validate_port

        lhost = self.query_one("#lsn_lhost", Input).value.strip()
        lport = self.query_one("#lsn_lport", Input).value.strip()

        lhost_err = validate_lhost(lhost) if lhost else "LHOST required"
        if lhost_err:
            self.app.call_from_thread(
                lambda e=lhost_err: self.query_one("#lsn_status", Static).update(
                    f"  [red]{e}[/red]"
                )
            )
            return

        port_err = validate_port(lport)
        if port_err:
            self.app.call_from_thread(
                lambda e=port_err: self.query_one("#lsn_status", Static).update(
                    f"  [red]{e}[/red]"
                )
            )
            return

        cmds = self._build_handler_commands()
        log_fn = lambda t: self.app.call_from_thread(self._log_write, t)

        self.app.call_from_thread(
            lambda: self.query_one("#lsn_status", Static).update(
                "  [dim]Launching handler...[/dim]"
            )
        )

        log_fn(f"\n [bold cyan]Launching handler...[/bold cyan]")
        for cmd in cmds:
            log_fn(f" [dim]>[/dim] {cmd}")

        try:
            for cmd in cmds:
                self.msf.console.write(cmd)
                time.sleep(0.3)

            # Wait a moment and read output
            time.sleep(2)
            output = self.msf.console.read()
            data = output.get("data", "") if isinstance(output, dict) else str(output)
            if data.strip():
                log_fn(f"\n{data}")

            self.app.call_from_thread(
                lambda: self.query_one("#lsn_status", Static).update(
                    "  [green]Handler launched[/green]"
                )
            )
            log_fn(" [green]✓ Handler started as background job[/green]\n")
        except Exception as exc:
            log_fn(f" [red]✗ Error: {exc}[/red]\n")
            self.app.call_from_thread(
                lambda: self.query_one("#lsn_status", Static).update(
                    f"  [red]Error: {exc}[/red]"
                )
            )

        # Refresh jobs table
        self.app.call_from_thread(self._refresh_jobs)

    def _log_write(self, text: str) -> None:
        self.query_one("#lsn_log", RichLog).write(text)

    # ── send to console (alternative) ─────────────────────────────────────

    def _send_to_console(self) -> None:
        cmds = self._build_handler_commands()
        self.app.send_to_console("\n".join(cmds))

    # ── jobs management ───────────────────────────────────────────────────

    @work(thread=True)
    def _refresh_jobs(self) -> None:
        if not self.msf.connected:
            return
        try:
            jobs = self.msf.client.jobs.list
            rows = []
            for jid, name in jobs.items():
                rows.append((str(jid), str(name), ""))
            self.app.call_from_thread(self._update_jobs_table, rows)
        except Exception:
            self.app.call_from_thread(self._update_jobs_table, [])

    def _update_jobs_table(self, rows: list[tuple]) -> None:
        tbl = self.query_one("#lsn_jobs_tbl", DataTable)
        tbl.clear()
        for r in rows:
            tbl.add_row(r[0], r[1], r[2], key=f"JB::{r[0]}")

    @work(thread=True)
    def _kill_job(self, jid: str) -> None:
        if not self.msf.connected:
            return
        try:
            self.msf.client.jobs.stop(int(jid))
            self.app.call_from_thread(
                self._log_write, f" [yellow]Job {jid} stopped[/yellow]\n"
            )
        except Exception as exc:
            self.app.call_from_thread(
                self._log_write, f" [red]Failed to stop job {jid}: {exc}[/red]\n"
            )
        self.app.call_from_thread(self._refresh_jobs)

    # ── events ────────────────────────────────────────────────────────────

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        key = str(ev.row_key.value)
        if key.startswith("JB::"):
            self._selected_job = key[4:]

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "lsn_launch":
            self._launch_handler()
        elif bid == "lsn_to_console":
            self._send_to_console()
        elif bid == "lsn_refresh":
            self._refresh_jobs()
        elif bid == "lsn_kill" and self._selected_job:
            self._kill_job(self._selected_job)
