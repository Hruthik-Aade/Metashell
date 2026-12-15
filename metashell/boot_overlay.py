"""Full-screen boot screen shown while MetaShell initializes."""

from __future__ import annotations

import platform

from textual.app import ComposeResult
from textual.screen import ModalScreen
from textual.widgets import Static

from metashell.config import CONFIG, binary_exists, resolve_binary
from metashell.tabs.console import _BOOT_STEPS, _SPINNER, _glitch_banner


class BootOverlay(ModalScreen[None]):
    DEFAULT_CSS = """
    BootOverlay {
        align: center middle;
        background: #030303 92%;
    }
    BootOverlay #boot_overlay_panel {
        width: auto;
        min-width: 92;
        max-width: 120;
        height: auto;
        padding: 1 3;
        background: #060606;
        border: heavy #1a0000;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._boot_phase = 0
        self._boot_lines: list[str] = []
        self._spin_idx = 0
        self._progress: tuple[int, int, str] = (0, 1, "")
        self._boot_done = False

    def compose(self) -> ComposeResult:
        yield Static(id="boot_overlay_panel")

    def on_mount(self) -> None:
        self._refresh_runtime_config()
        self._boot_lines = []
        self._boot_phase = 0
        self._spin_idx = 0
        self._boot_tick = 0
        self.boot_timer = self.set_interval(0.12, self._animate_boot)

    def _refresh_runtime_config(self) -> None:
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

    def _animate_boot(self) -> None:
        self._boot_tick += 1
        self._spin_idx += 1
        spin = _SPINNER[self._spin_idx % len(_SPINNER)]

        if self._boot_phase < len(_BOOT_STEPS) and self._boot_tick % 10 == 0:
            tag, msg = _BOOT_STEPS[self._boot_phase]
            result = self._resolve_boot_step(self._boot_phase)
            self._boot_lines.append(f"  [dim cyan]\\[{tag}][/dim cyan]  {msg}  {result}")
            self._boot_phase += 1

        banner = _glitch_banner(self._boot_tick)
        version_line = "  [dim]v2.7.0  ·  by hruthik_aade  ·  advanced pentest console[/dim]\n"

        lines = "\n".join(self._boot_lines)
        if self._boot_lines:
            lines += "\n"

        if self._boot_phase < len(_BOOT_STEPS):
            tag, msg = _BOOT_STEPS[self._boot_phase]
            active = f"  [bold yellow]{spin}[/bold yellow] [dim cyan]\\[{tag}][/dim cyan]  {msg}"
        else:
            attempt, total, msg = self._progress
            if total > 1:
                pct = int((attempt / total) * 100)
                filled = int(pct / 5)
                bar = f"[bold red]{'━' * filled}[/bold red][dim]{'╌' * (20 - filled)}[/dim]"
                active = (
                    f"  [bold yellow]{spin}[/bold yellow] [dim cyan]\\[CONN][/dim cyan]  "
                    f"{msg}  {bar}  [bold]{pct}%[/bold]"
                )
            else:
                active = (
                    f"  [bold yellow]{spin}[/bold yellow] [dim cyan]\\[CONN][/dim cyan]  "
                    "Connecting to MSF RPC..."
                )

        sep = "  [dim]────────────────────────────────────────────────────────────[/dim]"
        screen = f"{banner}{version_line}\n{sep}\n{lines}{active}\n{sep}\n"
        self.query_one("#boot_overlay_panel", Static).update(screen)

    def _resolve_boot_step(self, idx: int) -> str:
        if idx in (0, 1, 2):
            return "[green]✓[/green]"
        if idx == 3:
            if self._nmap_available:
                return f"[green]✓[/green] [dim]{self._nmap_path}[/dim]"
            return "[yellow]⚠ not found[/yellow]"
        if idx == 4:
            if self._msfrpcd_available:
                return f"[green]✓[/green] [dim]{self._msfrpcd_path}[/dim]"
            return "[yellow]⚠ not found[/yellow]"
        if idx == 5:
            return "[bold yellow]…[/bold yellow]"
        return ""

    def update_boot_progress(self, attempt: int, total: int, msg: str) -> None:
        self._progress = (attempt, total, msg)

    def finish(self, success: bool) -> None:
        if self._boot_done:
            return
        self._boot_done = True
        try:
            self.boot_timer.stop()
        except Exception:
            pass

        banner = _glitch_banner(999)
        version_line = "  [dim]v2.7.0  ·  by hruthik_aade  ·  advanced pentest console[/dim]\n"
        sep = "  [dim]────────────────────────────────────────────────────────────[/dim]"

        if success:
            state = (
                "  [bold green]██ SYSTEM ONLINE[/bold green]\n"
                f"  [green]✓[/green] MSF RPC    [dim]→[/dim]  "
                f"[bold]{CONFIG['host']}:{CONFIG['port']}[/bold]  [green]connected[/green]\n"
                f"  [green]✓[/green] Runtime    [dim]→[/dim]  "
                f"Python {platform.python_version()} / {platform.system()} {platform.machine()}\n"
                "  [dim]Launching dashboard...[/dim]\n"
            )
        else:
            state = (
                "  [bold red]██ OFFLINE MODE[/bold red]\n"
                f"  [red]✗[/red] MSF RPC    [dim]→[/dim]  "
                f"[bold]{CONFIG['host']}:{CONFIG['port']}[/bold]  [red]unreachable[/red]\n"
                "  [yellow]Scanner and local workflows are still available.[/yellow]\n"
                "  [dim]Opening dashboard...[/dim]\n"
            )

        self.query_one("#boot_overlay_panel", Static).update(f"{banner}{version_line}\n{sep}\n{state}{sep}\n")
        self.set_timer(0.55, self._hide_overlay)

    def _hide_overlay(self) -> None:
        self.dismiss()
