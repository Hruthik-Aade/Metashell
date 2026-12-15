"""Live status bar widget."""

from __future__ import annotations

import datetime
import socket
import time as _time

from textual.widgets import Static

from metashell.msf_client import MsfClient
from metashell.persistence import load_workspace


class StatusBar(Static):
    """Displays connection state, workspace, session count and clock."""

    SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    _SESSION_CACHE_TTL = 5.0  # seconds between RPC session queries

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__("", **kwargs)
        self.msf = msf
        self._spin_idx = 0
        self._cached_sessions: int = 0
        self._cached_jobs: int = 0
        self._cache_ts: float = 0.0

    def on_mount(self) -> None:
        self._refresh_bar()
        self.set_interval(2.0, self._refresh_bar)

    def refresh_now(self) -> None:
        self._cache_ts = 0.0
        self._refresh_bar()

    def _refresh_counts(self) -> None:
        """Update cached session/job counts if TTL expired."""
        now = _time.monotonic()
        if now - self._cache_ts < self._SESSION_CACHE_TTL:
            return
        self._cache_ts = now
        self._cached_sessions = len(self.msf.get_sessions())
        try:
            self._cached_jobs = len(self.msf.client.jobs.list) if self.msf.connected else 0
        except Exception:
            self._cached_jobs = 0

    def _refresh_bar(self) -> None:
        status = self.msf.status()

        if self.msf.starting:
            spin = self.SPINNER_FRAMES[self._spin_idx % len(self.SPINNER_FRAMES)]
            self._spin_idx += 1
            display = f"BOOTING {spin}"
            colour = "yellow"
        elif self.msf.reconnecting:
            spin = self.SPINNER_FRAMES[self._spin_idx % len(self.SPINNER_FRAMES)]
            self._spin_idx += 1
            display = f"RECONNECTING {spin}"
            colour = "yellow"
        else:
            display = status
            colour = "green" if status == "LIVE" else "red"

        self._refresh_counts()
        ws_name = load_workspace().get("name", "default")
        hostname = socket.gethostname()
        now = datetime.datetime.now().strftime("%H:%M:%S")

        jobs_part = f"  [dim]|[/dim]  [yellow]jobs:[/yellow]{self._cached_jobs}" if self._cached_jobs else ""

        self.update(
            f" [{colour}]● {display}[/{colour}]  [dim]|[/dim]  "
            f"[cyan]ws:[/cyan]{ws_name}  [dim]|[/dim]  "
            f"[magenta]sess:[/magenta]{self._cached_sessions}"
            f"{jobs_part}  [dim]|[/dim]  "
            f"[dim]{hostname}  {now}[/dim]"
        )
