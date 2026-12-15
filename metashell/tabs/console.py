"""MSF Console tab with cinematic boot sequence."""

from __future__ import annotations

import platform
import random
import re
import shutil
import threading
import time

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Input, Label, RichLog

from metashell.config import BANNER, CONFIG, binary_exists, resolve_binary
from metashell.msf_client import MsfClient
from metashell.ui import StatusBanner

# ── boot sequence data ────────────────────────────────────────────────────────

# The final resolved banner (plain text rows, no markup)
_BANNER_ROWS = [
    "  ███╗   ███╗███████╗████████╗ █████╗ ███████╗██╗  ██╗███████╗██╗     ██╗     ",
    "  ████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██╔════╝██║  ██║██╔════╝██║     ██║     ",
    "  ██╔████╔██║█████╗     ██║   ███████║███████╗███████║█████╗  ██║     ██║     ",
    "  ██║╚██╔╝██║██╔══╝     ██║   ██╔══██║╚════██║██╔══██║██╔══╝  ██║     ██║     ",
    "  ██║ ╚═╝ ██║███████╗   ██║   ██║  ██║███████║██║  ██║███████╗███████╗███████╗",
    "  ╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝",
]

# Glitch characters — NO [ ] { } to avoid breaking Rich markup
_GLITCH_CHARS = "█▓▒░╬╠╣╦╩■□▪▫●○◆◇★☆@#$%&*!?^~±§¶µ×÷ΩΣΔΠλφψ"

# Colour stages: glyphs fade from dim → brightening → final red
_GLITCH_COLOURS = ["dim white", "dim red", "red", "bright_red", "bold red"]

_GLITCH_DURATION = 30  # ticks for full decode (~3.6s at 120ms)

_BOOT_STEPS = [
    ("INIT", "Initialising MetaShell kernel..."),
    ("CONF", f"Loading config — {CONFIG['host']}:{CONFIG['port']} (SSL {'on' if CONFIG['ssl'] else 'off'})"),
    ("ENVR", f"Runtime: Python {platform.python_version()} / {platform.system()} {platform.machine()}"),
    ("NMAP", "Detecting nmap..."),
    ("MSFD", "Locating msfrpcd binary..."),
    ("CONN", "Establishing RPC connection..."),
]

_SPINNER = "⣾⣽⣻⢿⡿⣟⣯⣷"

# ── output colorization patterns ──────────────────────────────────────────────
_ERROR_RE = re.compile(r"^.*(\[-\]|Error|error|failed|Failed|FAILED|Failure).*", re.MULTILINE)
_WARN_RE = re.compile(r"^.*(\[!\]|Warning|warning|WARN).*", re.MULTILINE)
_SUCCESS_RE = re.compile(
    r"^.*(\[\+\]|session \d+ opened|Command completed|Success).*",
    re.MULTILINE | re.IGNORECASE,
)


def _colorize_output(text: str) -> str:
    """Apply Rich markup to known MSF output patterns (line-level)."""
    lines = text.split("\n")
    out: list[str] = []
    for line in lines:
        if _ERROR_RE.match(line):
            out.append(f"[bold red]{line}[/bold red]")
        elif _WARN_RE.match(line):
            out.append(f"[yellow]{line}[/yellow]")
        elif _SUCCESS_RE.match(line):
            out.append(f"[green]{line}[/green]")
        else:
            out.append(line)
    return "\n".join(out)


def _glitch_banner(tick: int) -> str:
    """Return the banner with a glitch-decode effect based on tick count.

    Each non-space character has a random chance of being 'locked in' to
    its real value. The probability increases each tick so that by
    tick == _GLITCH_DURATION all characters are resolved.
    """
    if tick >= _GLITCH_DURATION:
        return "[bold red]" + "\n".join(_BANNER_ROWS) + "\n[/bold red]"

    resolve_prob = tick / _GLITCH_DURATION
    colour_idx = min(int(resolve_prob * len(_GLITCH_COLOURS)), len(_GLITCH_COLOURS) - 1)
    colour = _GLITCH_COLOURS[colour_idx]

    rng = random.Random(42 + tick)
    out_rows: list[str] = []

    for row in _BANNER_ROWS:
        chars: list[str] = []
        for ch in row:
            if ch == " " or ch == "\n":
                chars.append(ch)
            elif rng.random() < resolve_prob:
                chars.append(ch)
            else:
                chars.append(rng.choice(_GLITCH_CHARS))
        out_rows.append("".join(chars))

    return f"[{colour}]" + "\n".join(out_rows) + f"\n[/{colour}]"


class ConsoleTab(Vertical):
    DEFAULT_CSS = """
    ConsoleTab {
        height: 1fr;
        width: 1fr;
    }

    ConsoleTab #console_shell_bar {
        height: auto;
        padding: 1 0 0 0;
    }

    ConsoleTab #console_topbar {
        height: auto;
        align: right middle;
        padding: 0 0 1 0;
    }

    ConsoleTab #console_topbar StatusBanner {
        width: 1fr;
        margin-right: 1;
    }

    ConsoleTab #console_shell_bar Input {
        width: 1fr;
    }
    """

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self.hist: list[str] = []
        self.hidx: int = -1
        self._command_lock = threading.Lock()
        self._session_lock = threading.Lock()
        self._active_session: str | None = None
        # boot state
        self._boot_phase = 0
        self._boot_lines: list[str] = []
        self._spin_idx = 0
        self._progress: tuple[int, int, str] = (0, 1, "")
        self._boot_done = False

    @property
    def active_session(self) -> str | None:
        with self._session_lock:
            return self._active_session

    @active_session.setter
    def active_session(self, value: str | None) -> None:
        with self._session_lock:
            self._active_session = value
        try:
            self._refresh_banner()
        except Exception:
            pass

    def compose(self) -> ComposeResult:
        yield Horizontal(
            StatusBanner("", id="console_banner"),
            Button("Dashboard", id="console_home", variant="default"),
            Button("Clear Log", id="console_clear", variant="primary"),
            id="console_topbar",
        )
        yield RichLog(id="clog", highlight=True, markup=True, wrap=True)
        yield Horizontal(
            Label(" console >", classes="flbl"),
            Input(placeholder="enter command...", id="cinput"),
            id="console_shell_bar",
        )

    def on_mount(self) -> None:
        self.refresh_runtime_config()
        self.poll_msf_console()
        self._refresh_banner()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "console_home":
            self.app.action_tab_dashboard()
        elif event.button.id == "console_clear":
            self.query_one("#clog", RichLog).clear()

    def _refresh_banner(self) -> None:
        banner = self.query_one("#console_banner", StatusBanner)
        if self.active_session:
            banner.set_status(
                f"[bold white]Session {self.active_session}[/bold white]  ·  [bold]background[/bold] to exit",
                "warning",
            )
        elif self.msf.connected:
            banner.set_status(
                f"[bold white]MSF RPC live[/bold white]  ·  {CONFIG['host']}:{CONFIG['port']}",
                "success",
            )
        else:
            banner.set_status(
                "Offline / local mode",
                "error",
            )

    def refresh_runtime_config(self) -> None:
        self._nmap_path = resolve_binary(
            "nmap_path",
            "nmap",
            ("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap"),
        )
        self._nmap_available = binary_exists(self._nmap_path)
        self._msfrpcd_path = resolve_binary(
            "msfrpcd_path",
            "msfrpcd",
            (
                "/opt/homebrew/bin/msfrpcd",
                "/usr/local/bin/msfrpcd",
                "/opt/metasploit-framework/bin/msfrpcd",
                "/usr/bin/msfrpcd",
            ),
        )
        self._msfrpcd_available = binary_exists(self._msfrpcd_path)

    def update_boot_progress(self, attempt: int, total: int, msg: str) -> None:
        """Called from app.py when MsfClient reports connection progress."""
        self._progress = (attempt, total, msg)

    # ── transition to live console ────────────────────────────────────────

    def _transition_to_console(self) -> None:
        """Shared logic to switch from boot screen to live console."""
        self._boot_done = True
        self.query_one("#clog").display = True
        self.query_one("#cinput").display = True
        try:
            tabs = self.app.query_one("#tabs")
            if getattr(tabs, "active", "") == "tab_console":
                self.query_one("#cinput").focus()
        except Exception:
            pass

    def show_ready(self) -> None:
        self._transition_to_console()
        clog = self.query_one("#clog", RichLog)

        clog.write(
            "[bold red]"
            "  ███╗   ███╗███████╗████████╗ █████╗ ███████╗██╗  ██╗███████╗██╗     ██╗     \n"
            "  ████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██╔════╝██║  ██║██╔════╝██║     ██║     \n"
            "  ██╔████╔██║█████╗     ██║   ███████║███████╗███████║█████╗  ██║     ██║     \n"
            "  ██║╚██╔╝██║██╔══╝     ██║   ██╔══██║╚════██║██╔══██║██╔══╝  ██║     ██║     \n"
            "  ██║ ╚═╝ ██║███████╗   ██║   ██║  ██║███████║██║  ██║███████╗███████╗███████╗\n"
            "  ╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝\n"
            "[/bold red]"
            "  [dim]v2.7.0  ·  by hruthik_aade[/dim]\n"
        )

        host = CONFIG["host"]
        port = CONFIG["port"]
        nmap = self._nmap_path if self._nmap_available else "[yellow]not found[/yellow]"

        clog.write(
            f"  [dim]{'─' * 55}[/dim]\n"
            f"  [bold green]  ██ SYSTEM ONLINE[/bold green]\n"
            f"  [dim]{'─' * 55}[/dim]\n"
            f"\n"
            f"  [green]✓[/green] MSF RPC    [dim]→[/dim]  [bold]{host}:{port}[/bold]  [green]connected[/green]\n"
            f"  [green]✓[/green] Nmap       [dim]→[/dim]  {nmap}\n"
            f"  [green]✓[/green] Runtime    [dim]→[/dim]  Python {platform.python_version()} / {platform.system()} {platform.machine()}\n"
            f"  [green]✓[/green] SSL        [dim]→[/dim]  {'[green]enabled[/green]' if CONFIG['ssl'] else '[yellow]disabled[/yellow]'}\n"
            f"\n"
            f"  [dim]{'─' * 55}[/dim]\n"
        )
        self._refresh_banner()

    def show_fail(self) -> None:
        self._transition_to_console()
        clog = self.query_one("#clog", RichLog)

        clog.write(
            "[bold red]"
            "  ███╗   ███╗███████╗████████╗ █████╗ ███████╗██╗  ██╗███████╗██╗     ██╗     \n"
            "  ████╗ ████║██╔════╝╚══██╔══╝██╔══██╗██╔════╝██║  ██║██╔════╝██║     ██║     \n"
            "  ██╔████╔██║█████╗     ██║   ███████║███████╗███████║█████╗  ██║     ██║     \n"
            "  ██║╚██╔╝██║██╔══╝     ██║   ██╔══██║╚════██║██╔══██║██╔══╝  ██║     ██║     \n"
            "  ██║ ╚═╝ ██║███████╗   ██║   ██║  ██║███████║██║  ██║███████╗███████╗███████╗\n"
            "  ╚═╝     ╚═╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝\n"
            "[/bold red]"
            "  [dim]v2.7.0  ·  by hruthik_aade  ·  advanced pentest console[/dim]\n"
        )

        host = CONFIG["host"]
        port = CONFIG["port"]
        msfrpcd = self._msfrpcd_path if self._msfrpcd_available else "[red]not found[/red]"

        clog.write(
            f"  [dim]{'─' * 55}[/dim]\n"
            f"  [bold red]  ██ CONNECTION FAILED[/bold red]\n"
            f"  [dim]{'─' * 55}[/dim]\n"
            f"\n"
            f"  [red]✗[/red] MSF RPC    [dim]→[/dim]  [bold]{host}:{port}[/bold]  [red]unreachable[/red]\n"
            f"  [dim]  msfrpcd  →  {msfrpcd}[/dim]\n"
            f"\n"
            f"  [bold yellow]  Troubleshooting:[/bold yellow]\n"
            f"  [yellow]  1.[/yellow] Start daemon manually:  [bold]msfrpcd -P {CONFIG['password']} -a {host} -p {port} -f[/bold]\n"
            f"  [yellow]  2.[/yellow] Check firewall rules for port [bold]{port}[/bold]\n"
            f"  [yellow]  3.[/yellow] Set password via env:   [bold]export MSF_PASS=your_password[/bold]\n"
            f"  [yellow]  4.[/yellow] Verify Metasploit is installed:  [bold]msfconsole --version[/bold]\n"
            f"\n"
            f"  [dim]{'─' * 55}[/dim]\n"
            f"  [bold red]OFFLINE MODE[/bold red] — Scanner & local features still available.\n"
        )
        self._refresh_banner()

    @work(thread=True, exclusive=True)
    def poll_msf_console(self) -> None:
        while True:
            if self.msf.connected:
                try:
                    out = ""
                    session = self.active_session
                    if session:
                        try:
                            s = self.msf.client.sessions.session(str(session))
                            out = s.read()
                        except Exception:
                            pass
                    else:
                        data = self.msf.console.read()
                        out = data.get("data", "")
                    if out:
                        self.app.call_from_thread(self.write_to_log, out)
                except Exception:
                    pass
            time.sleep(1.0)

    def write_to_log(self, text: str) -> None:
        self.query_one("#clog", RichLog).write(_colorize_output(text))

    def inject_commands(self, commands: list[str]) -> None:
        """Run app-injected commands through the main MSF console in order."""
        filtered = [cmd.strip() for cmd in commands if cmd.strip()]
        if not filtered:
            return
        for cmd in filtered:
            self.write_to_log(
                f"\n[green][injected][/green] [bold white]{cmd}[/bold white]"
            )
        self._run_script(filtered, force_console=True)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "cinput":
            return
        cmd = event.value.strip()
        if not cmd:
            return

        self.query_one("#cinput", Input).value = ""
        self.hist.insert(0, cmd)
        self.hidx = -1

        if cmd == "background" and self.active_session:
            self.active_session = None
            self.write_to_log(
                "[bold yellow]► Backgrounding session. Returning to general console.[/bold yellow]\n"
            )
            return

        prefix = f"[Session {self.active_session}]" if self.active_session else "[local]"
        self.write_to_log(f"[bold green]{prefix}[/bold green] [bold white]{cmd}[/bold white]")
        self._run(cmd)

    @work(thread=True)
    def _run_script(self, commands: list[str], force_console: bool = False) -> None:
        with self._command_lock:
            for cmd in commands:
                self._execute_command(cmd, force_console=force_console)

    def _execute_command(self, cmd: str, *, force_console: bool = False) -> None:
        session = None if force_console else self.active_session
        if session:
            try:
                self.msf.client.sessions.session(session).write(cmd + "\n")
            except Exception as exc:
                self.app.call_from_thread(self.write_to_log, f"\n[red]Session Error: {exc}[/red]\n")
                from metashell.persistence import append_history
                append_history(cmd, status="failure")
        else:
            result = self.msf.send_command_async(cmd)
            if result:
                self.app.call_from_thread(self.write_to_log, result)

    @work(thread=True)
    def _run(self, cmd: str) -> None:
        with self._command_lock:
            self._execute_command(cmd)

    def on_key(self, event) -> None:
        inp = self.query_one("#cinput", Input)
        if event.key == "up":
            if self.hist and self.hidx < len(self.hist) - 1:
                self.hidx += 1
                inp.value = self.hist[self.hidx]
        elif event.key == "down":
            if self.hidx > 0:
                self.hidx -= 1
                inp.value = self.hist[self.hidx]
            elif self.hidx == 0:
                self.hidx = -1
                inp.value = ""
