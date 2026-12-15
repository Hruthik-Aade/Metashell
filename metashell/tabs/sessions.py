"""Sessions management tab with live shell interaction."""

from __future__ import annotations

import threading

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, RichLog

from metashell.msf_client import MsfClient
from metashell.ui import SectionHeader, StatusBanner


class SessionsTab(Horizontal):
    DEFAULT_CSS = (
        "SessionsTab { height: 1fr; width: 1fr; } "
        "SessionsTab #sess_panel { width: 45%; height: 1fr; border-right: solid #1e1e1e; } "
        "SessionsTab #sdetail_panel { width: 55%; height: 1fr; } "
        "SessionsTab #stbl { height: 1fr; } "
        "SessionsTab #sdetlog { height: 1fr; } "
        "SessionsTab #sess_shell_log { height: 1fr; background: #050505; border: solid #1a1a1a; padding: 0 1; } "
        "SessionsTab #sess_shell_input { margin-top: 0; } "
        "SessionsTab .sess-shell-bar { height: auto; padding: 0 1; background: #111111; } "
    )

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._selected: str | None = None
        self._interacting: str | None = None
        self._shell_history: dict[str, list[str]] = {}
        self._hist_idx: int = -1
        self._poll_timer = None
        self._poll_lock = threading.Lock()

    def compose(self) -> ComposeResult:
        with Vertical(id="sess_panel"):
            yield SectionHeader(
                "Active Sessions",
                Button("Refresh", id="sref", variant="primary"),
                subtitle="Refresh live shells and meterpreters, then pivot into interaction mode.",
            )
            yield DataTable(id="stbl", cursor_type="row")
            yield StatusBanner("", id="sdet_stat")
        with Vertical(id="sdetail_panel"):
            yield SectionHeader(
                "Session Detail",
                Button("Interact", id="sint", variant="success"),
                Button("Upgrade", id="supg", variant="warning"),
                Button("Kill", id="skill", variant="error"),
                Button("Back", id="sess_back"),
                subtitle="Review host context, switch into an interactive shell, or retire a dead session.",
            )
            # Detail view (shown by default)
            yield RichLog(id="sdetlog", highlight=True, markup=True, wrap=True)
            # Shell interaction view (hidden by default)
            yield RichLog(id="sess_shell_log", highlight=True, markup=True, wrap=True)
            yield Horizontal(
                Label(" session >", classes="flbl"),
                Input(placeholder="Enter command...", id="sess_shell_input"),
                classes="sess-shell-bar",
            )

    def on_mount(self) -> None:
        tbl = self.query_one("#stbl", DataTable)
        tbl.add_columns("ID", "Type", "Tunnel", "User")
        self.query_one("#sdetlog", RichLog).clear()
        self.query_one("#sdet_stat", StatusBanner).set_status(
            "Awaiting session data",
            "info",
        )
        # Hide shell UI initially
        self.query_one("#sess_shell_log", RichLog).display = False
        self.query_one(".sess-shell-bar").display = False
        self.query_one("#sess_back", Button).display = False

    # ── session list ──────────────────────────────────────────────────────

    @work(thread=True)
    def load_sessions_async(self) -> None:
        self.app.call_from_thread(
            lambda: self.query_one("#sdet_stat", StatusBanner).set_status(
                "Fetching active sessions...",
                "info",
            )
        )
        sessions = self.msf.get_sessions()
        self.app.call_from_thread(self._update_table, sessions)

    def _update_table(self, sessions: list[tuple]) -> None:
        tbl = self.query_one("#stbl", DataTable)
        tbl.clear()
        for s in sessions:
            tbl.add_row(s[0], s[1], s[2], s[3], key=f"S::{s[0]}")
        banner = self.query_one("#sdet_stat", StatusBanner)
        if sessions:
            banner.set_status(f"{len(sessions)} session(s) live", "success")
        else:
            banner.set_status("No active sessions", "warning")

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        key = str(ev.row_key.value)
        if key.startswith("S::"):
            self._selected = key[3:]
            if not self._interacting:
                self._render_details(self._selected)

    def _render_details(self, sid: str) -> None:
        log = self.query_one("#sdetlog", RichLog)
        log.clear()
        sessions = self.msf.get_sessions()
        s_data = next((s for s in sessions if s[0] == sid), None)
        if not s_data:
            log.write("[red]Session data unavailable or died.[/red]")
            return

        sid_str, stype, tunnel, user, plat, status, *rest = s_data
        info = rest[0] if rest else ""
        colour = "green" if status == "Active" else "red"

        log.write(
            f"\n [bold magenta]Session {sid_str}[/bold magenta]  -  [{colour}]{status}[/]\n"
            f" [dim]{'─' * 50}[/dim]\n"
        )
        log.write(
            f" [cyan]Type     :[/cyan]  {stype}\n"
            f" [cyan]Platform :[/cyan]  {plat}\n"
            f" [cyan]User     :[/cyan]  {user}\n"
            f" [cyan]Tunnel   :[/cyan]  {tunnel}\n"
        )
        if info:
            log.write(f" [cyan]Info     :[/cyan]  {info}\n")
        log.write(f" [dim]{'─' * 50}[/dim]\n")
        log.write("\n [bold white]Actions[/bold white]\n")
        log.write("   [green]Interact[/green]\n")
        if "shell" in stype.lower():
            log.write("   [yellow]Upgrade[/yellow]\n")
        log.write("   [red]Kill[/red]\n")

        # Quick commands for meterpreter
        if "meterpreter" in stype.lower():
            log.write(
                f"\n [bold white]Meterpreter Quick Actions:[/bold white]\n"
                f"   [cyan]sysinfo[/cyan]   — System info\n"
                f"   [cyan]getuid[/cyan]    — Current user\n"
                f"   [cyan]ps[/cyan]        — Process list\n"
                f"   [cyan]hashdump[/cyan]  — Dump password hashes\n"
                f"   [cyan]download[/cyan]  — Download files\n"
                f"   [cyan]upload[/cyan]    — Upload files\n"
                f"   [cyan]shell[/cyan]     — Drop to OS shell\n"
                f"   [cyan]portfwd[/cyan]   — Port forwarding\n"
            )

    # ── shell interaction ─────────────────────────────────────────────────

    def _enter_shell(self, sid: str) -> None:
        """Switch to interactive shell view for the given session."""
        self._interacting = sid
        self._hist_idx = -1

        # Toggle visibility
        self.query_one("#sdetlog", RichLog).display = False
        self.query_one("#sess_shell_log", RichLog).display = True
        self.query_one(".sess-shell-bar").display = True
        self.query_one("#sess_back", Button).display = True

        shell_log = self.query_one("#sess_shell_log", RichLog)
        shell_log.clear()
        shell_log.write(
            f"\n [bold magenta]═══ Session {sid} — Interactive Shell ═══[/bold magenta]\n"
            f" [dim]{'─' * 55}[/dim]\n"
        )
        self.query_one("#sess_shell_input", Input).focus()

        # Start polling for output
        self._start_polling()

    def _exit_shell(self) -> None:
        """Return to detail view from shell."""
        self._stop_polling()
        self._interacting = None

        self.query_one("#sess_shell_log", RichLog).display = False
        self.query_one(".sess-shell-bar").display = False
        self.query_one("#sess_back", Button).display = False
        self.query_one("#sdetlog", RichLog).display = True

        if self._selected:
            self._render_details(self._selected)

    def _start_polling(self) -> None:
        """Begin polling session output every 0.5s."""
        self._stop_polling()
        self._poll_timer = self.set_interval(0.5, self._poll_output)

    def _stop_polling(self) -> None:
        if self._poll_timer is not None:
            self._poll_timer.stop()
            self._poll_timer = None

    def _poll_output(self) -> None:
        """Poll session for new output (called from timer, dispatches worker)."""
        if self._interacting:
            self._poll_worker()

    @work(thread=True)
    def _poll_worker(self) -> None:
        sid = self._interacting
        if not sid or not self.msf.connected:
            return
        with self._poll_lock:
            try:
                output = self.msf.read_session(sid)
                if output and output.strip():
                    self.app.call_from_thread(self._append_shell_output, output)
            except Exception:
                pass

    def _append_shell_output(self, text: str) -> None:
        log = self.query_one("#sess_shell_log", RichLog)
        for line in text.splitlines():
            log.write(f" [white]{line}[/white]")

    def _send_shell_command(self, cmd: str) -> None:
        """Send a command to the active session."""
        sid = self._interacting
        if not sid:
            return

        # Track history per session
        hist = self._shell_history.setdefault(sid, [])
        if cmd and (not hist or hist[-1] != cmd):
            hist.append(cmd)
        self._hist_idx = -1

        shell_log = self.query_one("#sess_shell_log", RichLog)
        shell_log.write(f"\n [bold green]❯[/bold green] [bold white]{cmd}[/bold white]")

        self._send_worker(sid, cmd)

    @work(thread=True)
    def _send_worker(self, sid: str, cmd: str) -> None:
        if not self.msf.connected:
            self.app.call_from_thread(
                self._append_shell_output, "[red]Not connected to MSF.[/red]"
            )
            return
        try:
            self.msf.write_session(sid, cmd)
        except Exception as exc:
            self.app.call_from_thread(
                self._append_shell_output, f"[red]Error: {exc}[/red]"
            )

    # ── input handling ────────────────────────────────────────────────────

    def on_input_submitted(self, ev: Input.Submitted) -> None:
        if ev.input.id == "sess_shell_input" and self._interacting:
            cmd = ev.value.strip()
            ev.input.value = ""
            if cmd:
                self._send_shell_command(cmd)

    def on_key(self, event) -> None:
        """Handle Up/Down arrow for shell command history."""
        if not self._interacting:
            return
        try:
            inp = self.query_one("#sess_shell_input", Input)
            if not inp.has_focus:
                return
        except Exception:
            return

        sid = self._interacting
        hist = self._shell_history.get(sid, [])
        if not hist:
            return

        if event.key == "up":
            if self._hist_idx == -1:
                self._hist_idx = len(hist) - 1
            elif self._hist_idx > 0:
                self._hist_idx -= 1
            inp.value = hist[self._hist_idx]
            event.prevent_default()
        elif event.key == "down":
            if self._hist_idx >= 0:
                self._hist_idx += 1
                if self._hist_idx >= len(hist):
                    self._hist_idx = -1
                    inp.value = ""
                else:
                    inp.value = hist[self._hist_idx]
            event.prevent_default()

    # ── button dispatch ───────────────────────────────────────────────────

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "sref":
            self.load_sessions_async()
        elif bid == "sint" and self._selected:
            self._enter_shell(self._selected)
        elif bid == "supg" and self._selected:
            self.app.send_to_console(f"sessions -u {self._selected}")
        elif bid == "skill" and self._selected:
            sid = self._selected
            self.app.confirm(
                "Kill session?",
                f"Session {sid} will be terminated immediately. This cannot be undone.",
                lambda: self._kill_async(sid),
                confirm_label="Kill Session",
            )
        elif bid == "sess_back":
            self._exit_shell()

    @work(thread=True)
    def _kill_async(self, sid: str) -> None:
        self.msf.kill_session(sid)
        if self._interacting == sid:
            self.app.call_from_thread(self._exit_shell)
        self.app.call_from_thread(self.load_sessions_async)
        self.app.notify(f"Session {sid} terminated.", title="MetaShell")
