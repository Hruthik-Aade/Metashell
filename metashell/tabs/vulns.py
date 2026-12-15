"""Vulnerability Scanner tab — multi-engine vuln scanner (MSF aux, Nmap scripts, Nuclei, custom)."""

from __future__ import annotations

from collections import Counter
import datetime
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import uuid
from urllib.parse import urlparse

import defusedxml.ElementTree as SafeET  # type: ignore[import-untyped]
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button, DataTable, Input, Label, RichLog, Select, Static, TabbedContent, TabPane,
)

from metashell.config import resolve_binary
from metashell.host_identity import find_matching_host, host_matches, normalize_host, split_target_endpoint
from metashell.msf_client import MsfClient
from metashell.persistence import (
    load_credentials,
    load_scans,
    load_vuln_history,
    load_vulns,
    load_workspace,
    save_vuln_history,
    save_vulns,
    save_workspace,
)
from metashell.ui import ActionStrip, SectionHeader, StatusBanner
from metashell.validation import validate_scan_target

# ── severity helpers ──────────────────────────────────────────────────────────

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_COLOURS = {
    "critical": "#ff0000",
    "high": "#ff6600",
    "medium": "#ffcc00",
    "low": "#00cc00",
    "info": "#0099ff",
}
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

# ── MSF auxiliary module presets ──────────────────────────────────────────────

_MSF_VULN_MODULES: dict[str, list[tuple[str, dict[str, str]]]] = {
    "quick_web": [
        ("auxiliary/scanner/http/http_version", {}),
        ("auxiliary/scanner/http/dir_scanner", {}),
        ("auxiliary/scanner/http/http_header", {}),
        ("auxiliary/scanner/http/robots_txt", {}),
    ],
    "smb_rdp": [
        ("auxiliary/scanner/smb/smb_ms17_010", {}),
        ("auxiliary/scanner/rdp/cve_2019_0708_bluekeep", {}),
        ("auxiliary/scanner/smb/smb_enumshares", {}),
    ],
    "full_audit": [
        ("auxiliary/scanner/smb/smb_ms17_010", {}),
        ("auxiliary/scanner/rdp/cve_2019_0708_bluekeep", {}),
        ("auxiliary/scanner/http/http_version", {}),
        ("auxiliary/scanner/http/dir_scanner", {}),
        ("auxiliary/scanner/ftp/anonymous", {}),
        ("auxiliary/scanner/ssh/ssh_version", {}),
        ("auxiliary/scanner/mysql/mysql_version", {}),
        ("auxiliary/scanner/telnet/telnet_version", {}),
    ],
}

# Nmap script categories per profile
_NMAP_VULN_SCRIPTS: dict[str, str] = {
    "quick_web": "http-vuln-*",
    "smb_rdp": "smb-vuln-*,rdp-vuln-*",
    "full_audit": "vuln",
}

# Nuclei args per profile
_NUCLEI_PROFILES: dict[str, list[str]] = {
    "quick_web": ["-severity", "critical,high,medium,low,info", "-tags", "cve"],
    "smb_rdp": ["-severity", "critical,high,medium,low,info", "-tags", "smb,rdp"],
    "full_audit": [],
}

_ENGINES = [
    ("MSF Auxiliary", "msf"),
    ("Nmap Scripts", "nmap"),
    ("Nuclei", "nuclei"),
    ("Custom Script", "custom"),
    ("All Engines", "all"),
]

_PROFILES = [
    ("Quick Web", "quick_web"),
    ("SMB / RDP", "smb_rdp"),
    ("Full Audit", "full_audit"),
]

_SEVERITIES = [
    ("All", "all"),
    ("Critical", "critical"),
    ("High", "high"),
    ("Medium", "medium"),
    ("Low", "low"),
]

_SCHEDULE_INTERVALS = [
    ("Off", 0),
    ("15 min", 900),
    ("30 min", 1800),
    ("1 hour", 3600),
    ("2 hours", 7200),
    ("4 hours", 14400),
]

_SEV_WEIGHT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_CONF_WEIGHT = {"confirmed": 3, "high": 3, "likely": 2, "medium": 2, "possible": 1, "low": 1}


# ── data models ───────────────────────────────────────────────────────────────

class _VulnJob:
    """Tracks a single vulnerability scan job."""
    __slots__ = (
        "id", "target", "engine", "profile", "process",
        "active", "progress", "start_time", "findings_count",
    )

    def __init__(self, job_id: str, target: str, engine: str, profile: str) -> None:
        self.id = job_id
        self.target = target
        self.engine = engine
        self.profile = profile
        self.process: subprocess.Popen | None = None
        self.active = True
        self.progress = 0
        self.start_time = datetime.datetime.now()
        self.findings_count = 0


def _make_finding(
    severity: str, host: str, port: str, name: str, engine: str,
    cve: str = "", confidence: str = "likely", description: str = "",
    remediation: str = "", references: list[str] | None = None,
    raw_output: str = "", matched_exploits: list[str] | None = None,
) -> dict:
    """Create a normalized vulnerability finding dict."""
    return {
        "id": uuid.uuid4().hex[:12],
        "severity": severity.lower() if severity.lower() in _SEV_ORDER else "info",
        "host": host,
        "port": port,
        "name": name,
        "cve": cve,
        "engine": engine,
        "confidence": confidence,
        "description": description,
        "remediation": remediation,
        "references": references or [],
        "raw_output": raw_output[:2000],
        "matched_exploits": matched_exploits or [],
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _sev_text(severity: str) -> Text:
    colour = _SEV_COLOURS.get(severity, "#aaaaaa")
    return Text(severity.upper(), style=f"bold {colour}")


def _find_nmap() -> str:
    return resolve_binary(
        "nmap_path",
        "nmap",
        ("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap"),
    )


def _parse_target(target: str) -> tuple[str, str, str]:
    """Extract (host, port, original) from a target that may be a URL.

    Returns the bare hostname/IP, port string (or ""), and the original
    target unchanged.  Nuclei wants the full URL while Nmap/MSF want just
    the host (and optionally the port).
    """
    return split_target_endpoint(target)


# ── tab class ─────────────────────────────────────────────────────────────────

class VulnScannerTab(Horizontal):
    DEFAULT_CSS = """
    VulnScannerTab {
        height: 1fr;
        width: 1fr;
    }

    VulnScannerTab #vs_left {
        width: 56%;
        min-width: 86;
        height: 1fr;
        border-right: solid #1b1b1b;
    }

    VulnScannerTab #vs_right {
        width: 44%;
        min-width: 64;
        height: 1fr;
    }

    VulnScannerTab SectionHeader .section-copy {
        width: auto;
        min-width: 9;
    }

    VulnScannerTab .vs-action {
        min-width: 8;
        margin-right: 1;
    }

    VulnScannerTab .vs-row {
        height: auto;
        align: left middle;
        padding: 0 1;
    }

    VulnScannerTab .vs-pair {
        width: 1fr;
        height: auto;
        align: left middle;
    }

    VulnScannerTab .vs-pair-left {
        margin-right: 1;
    }

    VulnScannerTab .vs-label {
        width: 9;
        color: #8a8a8a;
        content-align: left middle;
    }

    VulnScannerTab .vs-field {
        width: 1fr;
    }

    VulnScannerTab #vs_target,
    VulnScannerTab #vs_custom,
    VulnScannerTab #vs_filter,
    VulnScannerTab #vs_engine,
    VulnScannerTab #vs_profile,
    VulnScannerTab #vs_sev,
    VulnScannerTab #vs_schedule {
        width: 1fr;
    }

    VulnScannerTab .vs-summary {
        height: auto;
        margin: 0 1 1 1;
        padding: 1 2;
        background: #101010;
        border: solid #1c1c1c;
    }

    VulnScannerTab #vs_controls {
        height: auto;
        min-height: 9;
        max-height: 16;
        margin-bottom: 1;
        border-bottom: solid #141414;
    }

    VulnScannerTab .vs-filter {
        height: auto;
        align: left middle;
        padding: 0 1 1 1;
    }

    VulnScannerTab .vs-filter Input {
        width: 1fr;
    }

    VulnScannerTab #vs_tbl,
    VulnScannerTab #vs_hist_tbl {
        width: 1fr;
        height: 1fr;
        min-height: 10;
        margin: 0 1;
    }

    VulnScannerTab #vs_right_tabs {
        height: 1fr;
    }

    VulnScannerTab #vs_right_tabs > Tabs > Tab {
        padding: 0 1;
    }

    VulnScannerTab RichLog {
        height: 1fr;
        background: #050505;
        border: solid #1a1a1a;
        padding: 0 1;
    }

    VulnScannerTab StatusBanner {
        margin: 1 1 0 1;
    }

    VulnScannerTab #vs_stat,
    VulnScannerTab #vs_ai_stat {
        min-height: 1;
        padding: 0 1;
    }
    """

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._nmap_bin = _find_nmap()
        self._nuclei_bin = resolve_binary("nuclei_path", "nuclei")
        self._jobs: dict[str, _VulnJob] = {}
        self._jobs_lock = threading.Lock()
        self.current_findings: list[dict] = []
        self._filter_text = ""
        self._filter_sev = "all"
        self._schedule_seconds = 0
        self._schedule_handle = None
        self._suggest_timer = None
        self.view_mode = "results"
        self._highlighted_finding_id: str = ""
        self._last_ai_finding_id: str = ""
        self._last_ai_summary: str = ""
        self._last_ai_note_name: str = ""
        self._last_ai_note_content: str = ""
        self._last_ai_commands: list[str] = []
        self._last_ai_mode: str = "triage"

    def refresh_binaries(self) -> None:
        self._nmap_bin = _find_nmap()
        self._nuclei_bin = resolve_binary("nuclei_path", "nuclei")
        try:
            self.query_one("#vs_term_log", RichLog).write(
                f"\n [dim]Updated tools: nmap={self._nmap_bin} nuclei={self._nuclei_bin}[/dim]"
            )
        except Exception:
            pass

    # ── compose ───────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        with Vertical(id="vs_left"):
            yield SectionHeader(
                "Vulns",
                Button("Scan", id="vs_scan", variant="success", classes="vs-action"),
                Button("AI Triage", id="vs_ai_triage", variant="primary", classes="vs-action"),
                Button("AI Finding", id="vs_ai_finding", variant="default", classes="vs-action"),
                Button("Stop", id="vs_stop", variant="error", classes="vs-action"),
                Button("History", id="vs_history", variant="primary", classes="vs-action"),
                Button("Export", id="vs_export", variant="warning", classes="vs-action"),
                Button("Add All", id="vs_addall", classes="vs-action"),
                Button("Clear", id="vs_clear", classes="vs-action"),
            )
            with VerticalScroll(id="vs_controls"):
                yield Horizontal(
                    Label("Target", classes="vs-label"),
                    Input(
                        placeholder="URL, IP, CIDR, or hostname",
                        id="vs_target",
                        classes="vs-field",
                    ),
                    classes="vs-row",
                )
                yield Horizontal(
                    Label("Engine", classes="vs-label"),
                    Select(_ENGINES, value="all", id="vs_engine", classes="vs-field"),
                    classes="vs-row",
                )
                yield Horizontal(
                    Label("Profile", classes="vs-label"),
                    Select(_PROFILES, value="full_audit", id="vs_profile", classes="vs-field"),
                    classes="vs-row",
                )
                yield Horizontal(
                    Horizontal(
                        Label("Severity", classes="vs-label"),
                        Select(_SEVERITIES, value="all", id="vs_sev", classes="vs-field"),
                        classes="vs-pair vs-pair-left",
                    ),
                    Horizontal(
                        Label("Schedule", classes="vs-label"),
                        Select(_SCHEDULE_INTERVALS, value=0, id="vs_schedule", classes="vs-field"),
                        classes="vs-pair",
                    ),
                    classes="vs-row",
                )
                yield Horizontal(
                    Label("Custom", classes="vs-label"),
                    Input(
                        placeholder="custom script path or extra args (optional)",
                        id="vs_custom",
                        classes="vs-field",
                    ),
                    classes="vs-row",
                )
            # Summary bar
            yield Static(
                "  [dim]Findings: 0  |  Critical: 0  |  High: 0  |  Medium: 0  |  Low: 0[/dim]",
                id="vs_summary", classes="vs-summary",
            )
            # Filter
            yield Horizontal(
                Label("Filter", classes="vs-label"),
                Input(placeholder="Filter by host, CVE, vuln name...", id="vs_filter"),
                classes="vs-filter",
            )
            yield DataTable(id="vs_tbl", cursor_type="row")
            yield DataTable(id="vs_hist_tbl", cursor_type="row")
            yield StatusBanner("Ready", id="vs_stat")
        with Vertical(id="vs_right"):
            with TabbedContent(id="vs_right_tabs"):
                with TabPane("AI Triage", id="vp_ai"):
                    yield ActionStrip(
                        Button("Best Exploit → Console", id="vs_ai_console", variant="success"),
                        Button("Create Note", id="vs_ai_note", variant="primary"),
                        Button("Send Cmds", id="vs_ai_send", variant="warning"),
                    )
                    yield RichLog(id="vs_ai_log", highlight=True, markup=True, wrap=True)
                    yield StatusBanner("Awaiting triage", id="vs_ai_stat")
                with TabPane("Details", id="vp_details"):
                    yield RichLog(id="vs_detail_log", highlight=True, markup=True, wrap=True)
                with TabPane("Exploit", id="vp_exploit"):
                    yield RichLog(id="vs_exploit_log", highlight=True, markup=True, wrap=True)
                with TabPane("Terminal", id="vp_terminal"):
                    yield RichLog(id="vs_term_log", highlight=True, markup=True, wrap=True)
                with TabPane("Report", id="vp_report"):
                    yield RichLog(id="vs_report_log", highlight=True, markup=True, wrap=True)

    # ── mount ─────────────────────────────────────────────────────────────

    def on_mount(self) -> None:
        tbl = self.query_one("#vs_tbl", DataTable)
        tbl.add_column("Sev", width=8)
        tbl.add_column("Host", width=24)
        tbl.add_column("Port", width=10)
        tbl.add_column("Vulnerability", width=34)
        tbl.add_column("CVE", width=16)
        tbl.add_column("Engine", width=10)
        tbl.add_column("Confidence", width=12)
        hist_tbl = self.query_one("#vs_hist_tbl", DataTable)
        hist_tbl.add_column("Date", width=19)
        hist_tbl.add_column("Target", width=28)
        hist_tbl.add_column("Engine", width=12)
        hist_tbl.add_column("Profile", width=14)
        hist_tbl.add_column("Findings", width=10)
        hist_tbl.display = False

        self.query_one("#vs_detail_log", RichLog).clear()
        self.query_one("#vs_exploit_log", RichLog).clear()
        self.query_one("#vs_term_log", RichLog).clear()
        self.query_one("#vs_report_log", RichLog).clear()
        self.query_one("#vs_ai_log", RichLog).clear()
        self.query_one("#vs_ai_log", RichLog).write("[dim]Ready for exploitability triage.[/dim]")
        self.query_one("#vs_stat", StatusBanner).set_status(
            "Ready",
            "info",
        )
        self.query_one("#vs_ai_stat", StatusBanner).set_status(
            "Awaiting triage",
            "info",
        )
        self._set_ai_actions_enabled(False)
        # Restore persisted state
        ws = load_workspace()
        saved_filter = ws.get("_vuln_filter", "")
        if saved_filter:
            self._filter_text = saved_filter
            try:
                self.query_one("#vs_filter", Input).value = saved_filter
            except Exception:
                pass

    # ── helpers ───────────────────────────────────────────────────────────

    def _active_jobs(self) -> int:
        with self._jobs_lock:
            return sum(1 for j in self._jobs.values() if j.active)

    def _set_ai_actions_enabled(self, enabled: bool) -> None:
        for button_id in ("#vs_ai_console", "#vs_ai_note", "#vs_ai_send"):
            try:
                self.query_one(button_id, Button).disabled = not enabled
            except Exception:
                pass

    def _update_stat(self, text: str) -> None:
        self.query_one("#vs_stat", Static).update(text)

    def _set_ai_status(self, message: str, level: str = "info") -> None:
        self.query_one("#vs_ai_stat", StatusBanner).set_status(message, level)

    def _term_write(self, text: str) -> None:
        self.query_one("#vs_term_log", RichLog).write(text)

    def _update_summary(self) -> None:
        findings = self._visible_findings()
        counts = {s: 0 for s in _SEV_ORDER}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        active = self._active_jobs()
        jobs_part = f"  |  [cyan]⏳ {active} scan{'s' if active != 1 else ''} running[/cyan]" if active else ""
        sched = "  |  [yellow]⏰ Scheduled[/yellow]" if self._schedule_seconds > 0 else ""
        self.query_one("#vs_summary", Static).update(
            f"  [bold white]Findings:[/bold white] {len(findings)}  |  "
            f"[bold #ff0000]Critical:[/bold #ff0000] {counts['critical']}  |  "
            f"[bold #ff6600]High:[/bold #ff6600] {counts['high']}  |  "
            f"[bold #ffcc00]Medium:[/bold #ffcc00] {counts['medium']}  |  "
            f"[bold #00cc00]Low:[/bold #00cc00] {counts['low']}"
            f"{jobs_part}{sched}"
        )

    def _visible_findings(self) -> list[dict]:
        findings = self.current_findings
        if self._filter_sev != "all":
            findings = [f for f in findings if f["severity"] == self._filter_sev]
        if self._filter_text:
            ft = self._filter_text.lower()
            findings = [
                f for f in findings
                if any(ft in str(v).lower() for v in (f["host"], f["port"], f["name"], f["cve"], f["engine"]))
            ]
        return sorted(findings, key=lambda f: _SEV_ORDER.get(f["severity"], 9))

    def _repopulate_table(self) -> None:
        tbl = self.query_one("#vs_tbl", DataTable)
        tbl.clear()
        for f in self._visible_findings():
            tbl.add_row(
                _sev_text(f["severity"]),
                Text(f["host"], style="bold white"),
                Text(f["port"], style="cyan"),
                f["name"][:50],
                Text(f["cve"], style="yellow") if f["cve"] else "",
                f["engine"],
                f["confidence"],
                key=f"VF::{f['id']}",
            )
        self._update_summary()

    def _add_finding(self, finding: dict) -> None:
        """Add a finding, dedup by (host, port, cve/name), update table."""
        key = (finding["host"], finding["port"], finding["cve"] or finding["name"])
        for existing in self.current_findings:
            e_key = (existing["host"], existing["port"], existing["cve"] or existing["name"])
            if key == e_key:
                # Keep higher confidence
                if _SEV_ORDER.get(finding["severity"], 9) < _SEV_ORDER.get(existing["severity"], 9):
                    existing.update(finding)
                return
        self.current_findings.append(finding)

    # ── filter ────────────────────────────────────────────────────────────

    def on_input_changed(self, ev: Input.Changed) -> None:
        if ev.input.id == "vs_filter":
            self._filter_text = ev.value.strip()
            ws = load_workspace()
            ws["_vuln_filter"] = self._filter_text
            save_workspace(ws)
            self._repopulate_table()

    def on_select_changed(self, ev: Select.Changed) -> None:
        if ev.select.id == "vs_sev":
            self._filter_sev = str(ev.value)
            self._repopulate_table()
        elif ev.select.id == "vs_schedule":
            self._setup_schedule(int(ev.value))

    # ── schedule ──────────────────────────────────────────────────────────

    def _setup_schedule(self, seconds: int) -> None:
        if self._schedule_handle is not None:
            self._schedule_handle.stop()
            self._schedule_handle = None
        self._schedule_seconds = seconds
        if seconds > 0:
            self._schedule_handle = self.set_interval(seconds, self._scheduled_scan)
            self._update_stat(f"  [yellow]⏰ Scheduled every {seconds // 60} min[/yellow]")
        else:
            self._update_stat("  [dim]Schedule disabled.[/dim]")
        self._update_summary()

    def _scheduled_scan(self) -> None:
        target = self.query_one("#vs_target", Input).value.strip()
        if target:
            self._run_scan()

    # ── button dispatch ───────────────────────────────────────────────────

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "vs_scan":
            self._run_scan()
        elif bid == "vs_ai_triage":
            self.analyze_vulns_ai()
        elif bid == "vs_ai_finding":
            self.analyze_vulns_ai(focus_selected=True)
        elif bid == "vs_stop":
            self._stop_all()
        elif bid == "vs_history":
            if self.view_mode == "results":
                self._show_history()
            else:
                self._switch_to_results(clear=False)
        elif bid == "vs_export":
            self._export_report()
        elif bid == "vs_addall":
            self._add_all_to_workspace()
        elif bid == "vs_clear":
            self._clear_results()
        elif bid == "vs_ai_console":
            self._send_ai_best_exploit_to_console()
        elif bid == "vs_ai_note":
            self._create_ai_triage_note()
        elif bid == "vs_ai_send":
            self._send_ai_commands_to_console()
        elif bid == "vs_use_exploit":
            self._use_selected_exploit()

    def _show_history(self) -> None:
        self.view_mode = "history"
        self.query_one("#vs_history", Button).label = "Back to Vulns"
        self.query_one("#vs_tbl", DataTable).display = False

        hist_tbl = self.query_one("#vs_hist_tbl", DataTable)
        hist_tbl.display = True
        hist_tbl.clear()

        history = load_vuln_history()
        for idx, entry in enumerate(reversed(history)):
            hist_tbl.add_row(
                entry.get("time", ""),
                entry.get("target", ""),
                entry.get("engine", ""),
                entry.get("profile", ""),
                str(len(entry.get("findings", []))),
                key=f"VH::{len(history) - 1 - idx}",
            )
        self._update_stat("  [dim]Vulnerability scan history[/dim]")

    def _switch_to_results(self, *, clear: bool = False) -> None:
        self.view_mode = "results"
        self.query_one("#vs_history", Button).label = "History"
        self.query_one("#vs_hist_tbl", DataTable).display = False

        tbl = self.query_one("#vs_tbl", DataTable)
        tbl.display = True
        if clear:
            self.current_findings = []
            tbl.clear()
        else:
            self._repopulate_table()
        self._update_summary()

    def _extract_port_number(self, port_value: str) -> str:
        return port_value.split("/", 1)[0].strip() if "/" in port_value else port_value.strip()

    def _scan_context_for_hosts(self, hosts: set[str]) -> dict[str, list[dict[str, str]]]:
        if not hosts:
            return {}
        host_ports: dict[str, list[dict[str, str]]] = {host: [] for host in hosts}
        for scan in reversed(load_scans()):
            for row in scan.get("results", []):
                if not isinstance(row, (list, tuple)) or len(row) < 5:
                    continue
                matched_host = find_matching_host(str(row[0]), host_ports.keys())
                if matched_host is None:
                    continue
                host_ports[matched_host].append(
                    {
                        "port": str(row[1]),
                        "service": str(row[3]),
                        "banner": str(row[4]),
                    }
                )
        return {host: entries[:12] for host, entries in host_ports.items()}

    def _cred_context_for_hosts(self, hosts: set[str]) -> dict[str, dict[str, int]]:
        counts = {host: {"creds": 0, "users": 0} for host in hosts}
        users: dict[str, set[str]] = {host: set() for host in hosts}
        for cred in load_credentials():
            matched_host = find_matching_host(str(cred.get("host", "")).strip(), counts.keys())
            if matched_host is None:
                continue
            counts[matched_host]["creds"] += 1
            user = str(cred.get("user", "")).strip()
            if user:
                users[matched_host].add(user)
        for host in hosts:
            counts[host]["users"] = len(users[host])
        return counts

    def _workspace_context_for_hosts(self, hosts: set[str]) -> dict[str, dict[str, str]]:
        workspace = load_workspace()
        target_entries = [
            target
            for target in workspace.get("targets", [])
            if isinstance(target, dict) and target.get("ip")
        ]
        return {
            host: {
                "status": str(
                    next(
                        (
                            target.get("status", "")
                            for target in target_entries
                            if host_matches(host, str(target.get("ip", "")))
                        ),
                        "",
                    )
                ),
                "role": str(
                    next(
                        (
                            target.get("role", "")
                            for target in target_entries
                            if host_matches(host, str(target.get("ip", "")))
                        ),
                        "",
                    )
                ),
                "note": str(
                    next(
                        (
                            str(target.get("note", ""))[:180]
                            for target in target_entries
                            if host_matches(host, str(target.get("ip", "")))
                        ),
                        "",
                    )
                ),
            }
            for host in hosts
        }

    def _host_finding_counts(self, findings: list[dict]) -> Counter[str]:
        counts: Counter[str] = Counter()
        for finding in findings:
            host = str(finding.get("host", "")).strip()
            if host:
                matched_host = find_matching_host(host, counts.keys())
                counts[matched_host or host] += 1
        return counts

    def _finding_local_prechecks(self, finding: dict, host_scan: list[dict[str, str]]) -> list[str]:
        checks: list[str] = []
        port_num = self._extract_port_number(str(finding.get("port", "")))
        name_l = str(finding.get("name", "")).lower()
        cve_l = str(finding.get("cve", "")).lower()
        if port_num in {"445", "139"} or "smb" in name_l:
            checks.append("Validate SMB signing, share exposure, and target build details before exploitation.")
        if port_num == "3389" or "bluekeep" in name_l or "cve-2019-0708" in cve_l:
            checks.append("Confirm RDP is reachable and check encryption / NLA state before running exploit modules.")
        if port_num in {"80", "443", "8080", "8443"} or "http" in name_l:
            checks.append("Validate the web stack, paths, and version headers to reduce false positives.")
        if finding.get("cve"):
            checks.append("Verify the product/version really matches the CVE before spending exploit time.")
        if finding.get("matched_exploits"):
            checks.append("Open the matched Metasploit module and confirm required options and target version fit.")
        if not checks and host_scan:
            checks.append("Cross-check the finding against current service banners and exposed ports before escalation.")
        return checks[:4]

    def _finding_next_actions(self, finding: dict, host_scan: list[dict[str, str]]) -> list[str]:
        actions: list[str] = []
        if finding.get("matched_exploits"):
            actions.append("Review the matched exploit module and prep RHOSTS/RPORT in Console.")
        if host_scan:
            services = {str(item.get("service", "")).lower() for item in host_scan}
            if services & {"http", "https", "ssl/http", "http-proxy"}:
                actions.append("Capture web evidence and version data before escalating to exploit execution.")
            if services & {"microsoft-ds", "netbios-ssn", "smb"}:
                actions.append("Enumerate SMB auth and share posture to confirm impact and lateral-movement value.")
        if finding.get("engine") == "nuclei":
            actions.append("Validate the nuclei result manually so the finding can move from detection to exploitability.")
        if not actions:
            actions.append("Confirm the finding manually, then pivot to Modules or Console with the validated target info.")
        return actions[:4]

    def _finding_command_suggestions(self, finding: dict, host_scan: list[dict[str, str]]) -> list[str]:
        host = str(finding.get("host", "")).strip()
        port = self._extract_port_number(str(finding.get("port", "")))
        commands: list[str] = []
        if finding.get("matched_exploits"):
            exploit = str(finding["matched_exploits"][0])
            exploit_cmds = [f"use {exploit}"]
            if host:
                exploit_cmds.append(f"set RHOSTS {host}")
            if port:
                exploit_cmds.append(f"set RPORT {port}")
            commands.append("\n".join(exploit_cmds))
        if port in {"445", "139"}:
            commands.append(f"nmap -Pn --script smb-os-discovery,smb-enum-shares -p 445 {host}")
        elif port == "3389":
            commands.append(f"nmap -Pn --script rdp-enum-encryption -p 3389 {host}")
        elif port in {"80", "443", "8080", "8443"}:
            commands.append(
                f"nmap -Pn -sV --script http-title,http-headers -p {port or '80,443'} {host}"
            )
        elif host_scan:
            commands.append(f"nmap -Pn -sV {host}")
        return commands[:4]

    def _finding_exploit_score(
        self,
        finding: dict,
        *,
        host_count: int,
        cred_count: int,
    ) -> tuple[int, str]:
        severity = str(finding.get("severity", "info")).lower()
        confidence = str(finding.get("confidence", "possible")).lower()
        score = _SEV_WEIGHT.get(severity, 1) * 12
        score += _CONF_WEIGHT.get(confidence, 1) * 6
        if finding.get("cve"):
            score += 8
        if finding.get("matched_exploits"):
            score += 14
        if host_count > 1:
            score += 4
        if cred_count > 0:
            score += min(cred_count, 3) * 2
        if finding.get("engine") == "msf":
            score += 4
        elif finding.get("engine") == "nmap":
            score += 2
        reason = (
            f"{severity.title()} severity, {confidence} confidence"
            + (" with matched exploit" if finding.get("matched_exploits") else "")
            + (" and known CVE" if finding.get("cve") else "")
        )
        return score, reason

    def _collect_ai_vuln_context(self, *, focus_selected: bool = False) -> tuple[dict, dict]:
        findings = self._visible_findings()
        focus_id = ""
        if focus_selected:
            focus_id = self._highlighted_finding_id
            if focus_id:
                findings = [finding for finding in findings if finding.get("id") == focus_id]

        host_counts = self._host_finding_counts(findings)
        host_keys = set(host_counts.keys())
        workspace_context = self._workspace_context_for_hosts(host_keys)
        cred_context = self._cred_context_for_hosts(host_keys)
        scan_context = self._scan_context_for_hosts(host_keys)

        severity_counts: Counter[str] = Counter()
        ranked_findings: list[dict] = []
        for finding in findings:
            host = str(finding.get("host", "")).strip()
            context_host = find_matching_host(host, host_keys) or host
            severity = str(finding.get("severity", "info")).lower()
            severity_counts[severity] += 1
            score, reason = self._finding_exploit_score(
                finding,
                host_count=int(host_counts.get(context_host, 0)),
                cred_count=int(cred_context.get(context_host, {}).get("creds", 0)),
            )
            host_scan = scan_context.get(context_host, [])
            ranked_findings.append(
                {
                    "id": finding.get("id", ""),
                    "host": host,
                    "port": str(finding.get("port", "")),
                    "name": str(finding.get("name", "")),
                    "severity": severity,
                    "cve": str(finding.get("cve", "")),
                    "engine": str(finding.get("engine", "")),
                    "confidence": str(finding.get("confidence", "")),
                    "matched_exploits": list(finding.get("matched_exploits", []))[:3],
                    "workspace_status": workspace_context.get(context_host, {}).get("status", ""),
                    "workspace_role": workspace_context.get(context_host, {}).get("role", ""),
                    "cred_count": int(cred_context.get(context_host, {}).get("creds", 0)),
                    "user_count": int(cred_context.get(context_host, {}).get("users", 0)),
                    "scan_services": [str(item.get("service", "")) for item in host_scan[:6]],
                    "scan_ports": [str(item.get("port", "")) for item in host_scan[:6]],
                    "exploitability_score": score,
                    "exploitability_reason": reason,
                    "prechecks": self._finding_local_prechecks(finding, host_scan),
                    "next_actions": self._finding_next_actions(finding, host_scan),
                    "suggested_commands": self._finding_command_suggestions(finding, host_scan),
                    "description": str(finding.get("description", ""))[:220],
                }
            )

        ranked_findings.sort(
            key=lambda item: (-int(item["exploitability_score"]), _SEV_ORDER.get(str(item["severity"]), 9), str(item["host"]))
        )
        top_finding = ranked_findings[0] if ranked_findings else {}
        selection = {
            "target": self.query_one("#vs_target", Input).value.strip(),
            "engine": str(self.query_one("#vs_engine", Select).value),
            "profile": str(self.query_one("#vs_profile", Select).value),
            "severity_filter": self._filter_sev,
            "analysis_mode": "selected_finding" if focus_id else "triage",
        }
        if self._highlighted_finding_id:
            selection["highlighted_finding"] = self._highlighted_finding_id
        if focus_id:
            selection["focus_finding"] = focus_id

        extra = {
            "finding_count": len(findings),
            "host_count": len(host_keys),
            "severity_counts": dict(severity_counts),
            "ranked_findings": ranked_findings[:12],
            "priority_finding": top_finding,
        }
        return selection, extra

    def _extract_ai_top_finding_id(self, response, extra: dict) -> str:
        for recommendation in getattr(response, "recommendations", []):
            finding_id = recommendation.metadata.get("finding_id") if recommendation.metadata else None
            if finding_id:
                return str(finding_id)
        priority = extra.get("priority_finding", {})
        if isinstance(priority, dict):
            return str(priority.get("id", ""))
        return ""

    def _build_local_triage_sections(self, extra: dict) -> list[tuple[str, list[str]]]:
        sections: list[tuple[str, list[str]]] = []
        findings = extra.get("ranked_findings", [])
        if findings:
            lines: list[str] = []
            for idx, finding in enumerate(findings[:5], start=1):
                lines.append(
                    f"[cyan]{idx}. {finding.get('name', '')}[/cyan] "
                    f"on {finding.get('host', '')} "
                    f"[dim]score {finding.get('exploitability_score', 0)}, "
                    f"{finding.get('severity', '')}, {finding.get('confidence', '')}[/dim]"
                )
                if finding.get("exploitability_reason"):
                    lines.append(f"  {finding.get('exploitability_reason')}")
                if finding.get("next_actions"):
                    lines.append(f"  [dim]Next:[/dim] {finding.get('next_actions', [''])[0]}")
            sections.append(("Priority Findings", lines))

        sev = extra.get("severity_counts", {})
        if sev:
            lines = [
                f"{key.title()}: {value}"
                for key, value in sev.items()
                if value
            ]
            sections.append(("Severity Mix", lines))

        if findings:
            precheck_lines: list[str] = []
            for finding in findings[:3]:
                for check in finding.get("prechecks", [])[:2]:
                    precheck_lines.append(f"{finding.get('host', '')}: {check}")
            if precheck_lines:
                sections.append(("Pre-checks", precheck_lines[:6]))
        return sections

    def _render_ai_fallback(self, extra: dict) -> None:
        log = self.query_one("#vs_ai_log", RichLog)
        for title, lines in self._build_local_triage_sections(extra):
            if not lines:
                continue
            log.write(f"\n[bold white]{title}[/bold white]")
            for line in lines:
                log.write(f"  {line}")

    def _collect_ai_commands(self, response, extra: dict) -> list[str]:
        commands: list[str] = []
        for command in getattr(response, "commands", []):
            if command.command and command.command not in commands:
                commands.append(command.command)
        for recommendation in getattr(response, "recommendations", []):
            for command in recommendation.commands:
                if command.command and command.command not in commands:
                    commands.append(command.command)
        for finding in extra.get("ranked_findings", [])[:3]:
            for command in finding.get("suggested_commands", []):
                if command and command not in commands:
                    commands.append(command)
        return commands[:8]

    def _build_ai_note_content(self, extra: dict) -> str:
        lines = [
            f"# {self._last_ai_note_name or 'AI Vulnerability Triage'}",
            "",
            f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            f"Mode: {'Selected finding' if self._last_ai_mode == 'selected_finding' else 'Full triage'}",
            "",
        ]
        if self._last_ai_summary:
            lines.extend(["## Summary", "", self._last_ai_summary, ""])
        for title, section_lines in self._build_local_triage_sections(extra):
            if not section_lines:
                continue
            lines.extend([f"## {title}", ""])
            for line in section_lines:
                lines.append(f"- {line}")
            lines.append("")
        if self._last_ai_commands:
            lines.extend(["## Suggested Commands", ""])
            for command in self._last_ai_commands:
                lines.append(f"- `{command}`")
            lines.append("")
        return "\n".join(lines)

    def _prepare_ai_triage(self, mode_label: str) -> None:
        self._last_ai_finding_id = ""
        self._last_ai_summary = ""
        self._last_ai_note_name = ""
        self._last_ai_note_content = ""
        self._last_ai_commands = []
        self._set_ai_actions_enabled(False)
        log = self.query_one("#vs_ai_log", RichLog)
        log.clear()
        log.write(f"[dim]Analyzing {mode_label}...[/dim]")
        self._set_ai_status(f"Analyzing {mode_label}", "info")
        self.query_one("#vs_right_tabs", TabbedContent).active = "vp_ai"

    def _render_ai_response(self, response, extra: dict) -> None:
        log = self.query_one("#vs_ai_log", RichLog)
        log.clear()
        self.query_one("#vs_right_tabs", TabbedContent).active = "vp_ai"

        if not response.ok:
            log.write("[bold red]AI triage failed[/bold red]\n")
            if response.error:
                log.write(f"[dim]{response.error}[/dim]")
            self._render_ai_fallback(extra)
            self._set_ai_status("AI triage failed", "error")
            self._set_ai_actions_enabled(False)
            self.app.notify(
                response.error or "Vulnerability AI triage failed.",
                title="Vulns AI",
                severity="warning",
            )
            return

        self._last_ai_summary = (response.summary or "").strip()
        self._last_ai_finding_id = self._extract_ai_top_finding_id(response, extra)
        priority = extra.get("priority_finding", {})
        target_label = (
            str(priority.get("host", "")) or self._last_ai_finding_id or "priority finding"
        )
        self._last_ai_note_name = f"AI Vuln Triage - {target_label}"
        self._last_ai_commands = self._collect_ai_commands(response, extra)

        if self._last_ai_summary:
            log.write("[bold white]Summary[/bold white]")
            log.write(self._last_ai_summary)
        else:
            log.write("[bold white]Summary[/bold white]")
            log.write("[dim]No AI summary returned. Showing local exploitability triage.[/dim]")

        if response.recommendations:
            log.write("\n[bold cyan]AI Recommendations[/bold cyan]")
            for idx, recommendation in enumerate(response.recommendations, start=1):
                log.write(
                    f"\n[bold]{idx}. {recommendation.title}[/bold] "
                    f"[dim](confidence: {recommendation.confidence})[/dim]"
                )
                if recommendation.reason:
                    log.write(f"  {recommendation.reason}")
                metadata = recommendation.metadata or {}
                if metadata:
                    for key, value in metadata.items():
                        if value in ("", None, [], {}):
                            continue
                        if isinstance(value, list):
                            value = ", ".join(str(item) for item in value[:5])
                        log.write(f"  [dim]{key}:[/dim] {value}")
        self._render_ai_fallback(extra)

        if self._last_ai_commands:
            log.write("\n[bold green]Suggested Commands[/bold green]")
            for command in self._last_ai_commands:
                log.write(f"  [green]$ {command}[/green]")

        self._last_ai_note_content = self._build_ai_note_content(extra)
        self._set_ai_actions_enabled(bool(self._last_ai_commands or self._last_ai_finding_id or self._last_ai_summary))
        self._set_ai_status(
            f"Triage ready for {extra.get('finding_count', 0)} finding(s)",
            "success",
        )
        self.app.notify(
            f"AI triage ready for {extra.get('finding_count', 0)} finding(s).",
            title="Vulns AI",
        )

    @work(thread=True)
    def analyze_vulns_ai(self, focus_selected: bool = False) -> None:
        findings = self._visible_findings()
        if not findings:
            self.app.call_from_thread(self._set_ai_status, "No findings available", "warning")
            self.app.call_from_thread(
                self.app.notify,
                "Run a vulnerability scan before using AI triage.",
                title="Vulns AI",
                severity="warning",
            )
            return
        if focus_selected and not self._highlighted_finding_id:
            self.app.call_from_thread(
                self._set_ai_status,
                "Highlight a finding first for focused AI triage",
                "warning",
            )
            self.app.call_from_thread(
                self.app.notify,
                "Highlight a finding row before running finding-focused AI triage.",
                title="Vulns AI",
                severity="warning",
            )
            return

        selection, extra = self._collect_ai_vuln_context(focus_selected=focus_selected)
        self._last_ai_mode = "selected_finding" if focus_selected else "triage"
        mode_label = "selected finding" if focus_selected else "visible findings"
        self.app.call_from_thread(self._prepare_ai_triage, mode_label)
        response = self.app.ai.run(
            feature="Vulns AI Exploitability Triage",
            tab_name="Vulns",
            goal=(
                "Rank the current findings by real exploitability, identify the best operator targets, "
                "explain why each important finding matters, suggest pre-checks, and recommend the next "
                "action or exploit-prep step per finding."
            ),
            selection=selection,
            extra=extra,
            constraints=[
                "Prioritize exploitability and operator value over scanner severity alone.",
                "Use matched exploits, service evidence, workspace context, and credential presence in the ranking.",
                "Recommend brief pre-checks before exploitation.",
                "Only suggest commands that are practical and reviewable.",
                "Do not assume exploitation is safe without approval.",
            ],
        )
        self.app.call_from_thread(self._render_ai_response, response, extra)

    def _send_ai_best_exploit_to_console(self) -> None:
        finding_id = self._last_ai_finding_id.strip()
        if not finding_id:
            self._set_ai_status("No AI-prioritized finding available", "warning")
            return
        finding = next((item for item in self.current_findings if item.get("id") == finding_id), None)
        if not finding:
            self._set_ai_status("Priority finding is no longer available", "warning")
            return

        cmds: list[str] = []
        if finding.get("matched_exploits"):
            exploit = str(finding["matched_exploits"][0])
            cmds.append(f"use {exploit}")
            if finding.get("host"):
                cmds.append(f"set RHOSTS {finding['host']}")
            port = self._extract_port_number(str(finding.get("port", "")))
            if port:
                cmds.append(f"set RPORT {port}")
        elif self._last_ai_commands:
            cmds.extend(self._last_ai_commands[:2])
        else:
            self._set_ai_status("No exploit setup available for the priority finding", "warning")
            return

        preview = "\n".join(f"- {command}" for command in cmds)

        def _confirm_send() -> None:
            self.app.send_to_console("\n".join(cmds))
            self._set_ai_status("Sent priority exploit setup to Console", "success")
            self.app.notify(
                "Priority exploit setup was sent to the Console tab.",
                title="Vulns AI",
            )

        self.app.confirm(
            "Send Priority Exploit",
            "Review the exploit setup before injection:\n\n" + preview,
            _confirm_send,
            confirm_label="Send",
        )

    def _create_ai_triage_note(self) -> None:
        if not (self._last_ai_summary or self._last_ai_note_content):
            self._set_ai_status("No AI triage available for note creation", "warning")
            return
        try:
            from metashell.tabs.notes import NotesTab

            notes_tab = self.app.query_one(NotesTab)
            notes_tab.programmatic_create(
                self._last_ai_note_name or "AI Vulnerability Triage",
                self._last_ai_note_content or self._build_ai_note_content({}),
            )
            self._set_ai_status("AI triage note created", "success")
            self.app.notify(
                "Created a note from the latest AI vulnerability triage.",
                title="Vulns AI",
            )
        except Exception as exc:
            self._set_ai_status("Failed to create AI triage note", "error")
            self.app.notify(
                f"Could not create AI triage note: {exc}",
                title="Vulns AI",
                severity="error",
            )

    def _send_ai_commands_to_console(self) -> None:
        if not self._last_ai_commands:
            self._set_ai_status("No AI commands available to send", "warning")
            return
        preview = "\n".join(f"- {command}" for command in self._last_ai_commands[:6])

        def _confirm_send() -> None:
            self.app.send_to_console("\n".join(self._last_ai_commands))
            self._set_ai_status("Sent AI commands to Console", "success")
            self.app.notify(
                "Sent AI triage commands to the Console tab.",
                title="Vulns AI",
            )

        self.app.confirm(
            "Send AI Commands",
            "Review the suggested commands before injection:\n\n" + preview,
            _confirm_send,
            confirm_label="Send",
        )

    # ── scan orchestrator ─────────────────────────────────────────────────

    def _run_scan(self) -> None:
        target = self.query_one("#vs_target", Input).value.strip()
        err = validate_scan_target(target)
        if err:
            self._update_stat(f"  [red]{err}[/red]")
            return

        engine = str(self.query_one("#vs_engine", Select).value)
        profile = str(self.query_one("#vs_profile", Select).value)

        self.query_one("#vs_term_log", RichLog).clear()
        self.app.notify(
            f"Starting vulnerability scan against {target}.",
            title="Vulns",
        )

        host, port, original = _parse_target(target)

        engines = [engine] if engine != "all" else ["msf", "nmap", "nuclei"]

        for eng in engines:
            if eng == "msf":
                self._run_msf_engine(host, profile, port)
            elif eng == "nmap":
                self._run_nmap_engine(host, profile, port)
            elif eng == "nuclei":
                # Nuclei accepts full URLs
                self._run_nuclei_engine(original, profile)
            elif eng == "custom":
                self._run_custom_engine(original)

    # ── MSF auxiliary engine ──────────────────────────────────────────────

    @work(thread=True)
    def _run_msf_engine(self, target: str, profile: str, url_port: str = "") -> None:
        if not self.msf.connected:
            self.app.call_from_thread(
                self._term_write,
                " [yellow]MSF not connected — skipping auxiliary scan.[/yellow]\n",
            )
            return

        modules = _MSF_VULN_MODULES.get(profile, _MSF_VULN_MODULES["full_audit"])
        job_id = uuid.uuid4().hex[:8]
        job = _VulnJob(job_id, target, "msf", profile)
        with self._jobs_lock:
            self._jobs[job_id] = job

        self.app.call_from_thread(
            self._update_stat,
            f"  [cyan]Running {len(modules)} MSF auxiliary modules against {target}...[/cyan]",
        )
        self.app.call_from_thread(
            self._term_write,
            f"\n [bold cyan]── MSF Auxiliary Scan: {target} ({profile}) ──[/bold cyan]\n",
        )

        try:
            for mod_path, extra_opts in modules:
                if not job.active:
                    break

                self.app.call_from_thread(
                    self._term_write, f" [dim]▸ {mod_path}[/dim]",
                )

                try:
                    # Execute via console commands for maximum compatibility
                    commands = [
                        f"use {mod_path}",
                        f"set RHOSTS {target}",
                    ]
                    if url_port:
                        commands.append(f"set RPORT {url_port}")
                    for opt_key, opt_val in extra_opts.items():
                        commands.append(f"set {opt_key} {opt_val}")
                    commands.append("run -j")

                    for cmd in commands:
                        self.msf.send_command_async(cmd)

                    # Wait for module output
                    import time
                    time.sleep(5)

                    # Read console output
                    output = ""
                    try:
                        data = self.msf.console.read()
                        if isinstance(data, dict):
                            output = data.get("data", "")
                        elif isinstance(data, str):
                            output = data
                    except Exception:
                        pass

                    if output:
                        self.app.call_from_thread(self._term_write, f"   {output[:500]}")

                    # Parse MSF output for vulnerability indicators
                    findings = self._parse_msf_output(output, target, mod_path)
                    for finding in findings:
                        self.app.call_from_thread(self._add_and_refresh, finding)
                        job.findings_count += 1

                except Exception as exc:
                    self.app.call_from_thread(
                        self._term_write,
                        f"   [red]Error running {mod_path}: {exc}[/red]",
                    )

            self.app.call_from_thread(
                self._term_write,
                f"\n [green]✓ MSF scan complete — {job.findings_count} finding(s)[/green]\n",
            )
        finally:
            job.active = False
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            self.app.call_from_thread(self._scan_complete_actions, target)

    def _parse_msf_output(self, output: str, target: str, mod_path: str) -> list[dict]:
        """Extract vulnerability findings from MSF auxiliary module output."""
        findings = []
        if not output:
            return findings

        lower = output.lower()
        # Common MSF positive indicators
        vuln_indicators = [
            "vulnerable", "is vulnerable", "found", "detected",
            "ms17-010", "bluekeep", "anonymous", "open share",
        ]
        is_vuln = any(ind in lower for ind in vuln_indicators)
        # Negative indicators
        not_vuln = any(ind in lower for ind in ["not vulnerable", "does not appear", "no vuln"])

        if is_vuln and not not_vuln:
            # Determine severity from module name
            sev = "medium"
            if any(w in mod_path.lower() for w in ["ms17_010", "bluekeep", "eternalblue"]):
                sev = "critical"
            elif any(w in mod_path.lower() for w in ["anonymous", "enumshares"]):
                sev = "low"

            # Extract CVEs
            cves = _CVE_RE.findall(output)
            cve_str = cves[0] if cves else ""

            mod_short = mod_path.rsplit("/", 1)[-1]
            findings.append(_make_finding(
                severity=sev,
                host=target,
                port="",
                name=f"MSF: {mod_short}",
                engine="msf",
                cve=cve_str,
                confidence="confirmed",
                description=output[:500].strip(),
                raw_output=output,
            ))

        return findings

    # ── Nmap vuln script engine ───────────────────────────────────────────

    @work(thread=True)
    def _run_nmap_engine(self, target: str, profile: str, url_port: str = "") -> None:
        scripts = _NMAP_VULN_SCRIPTS.get(profile, "vuln")
        job_id = uuid.uuid4().hex[:8]
        job = _VulnJob(job_id, target, "nmap", profile)
        with self._jobs_lock:
            self._jobs[job_id] = job

        self.app.call_from_thread(
            self._update_stat,
            f"  [cyan]Running Nmap vuln scripts ({scripts}) against {target}...[/cyan]",
        )

        temp_xml = ""
        try:
            with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
                temp_xml = tmp.name

            cmd = [self._nmap_bin, "-sV", "--script", scripts, "-oX", temp_xml]
            if url_port:
                cmd.extend(["-p", url_port])
            cmd.append(target)
            display_cmd = " ".join(shlex.quote(c) for c in cmd)

            self.app.call_from_thread(
                self._term_write,
                f"\n [bold cyan]── Nmap Vuln Scan ──[/bold cyan]\n [dim]$ {display_cmd}[/dim]\n",
            )

            job.process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )

            for line in iter(job.process.stdout.readline, ""):
                if not job.active:
                    job.process.terminate()
                    break
                stripped = line.rstrip()
                if stripped:
                    self.app.call_from_thread(self._term_write, f"  {stripped}")

            job.process.wait()

            if job.active and os.path.exists(temp_xml):
                findings = self._parse_nmap_vuln_xml(temp_xml, target)
                for finding in findings:
                    self.app.call_from_thread(self._add_and_refresh, finding)
                    job.findings_count += 1

                self.app.call_from_thread(
                    self._term_write,
                    f"\n [green]✓ Nmap vuln scan complete — {job.findings_count} finding(s)[/green]\n",
                )
        except FileNotFoundError:
            self.app.call_from_thread(
                self._term_write,
                f" [red]✗ nmap not found at '{self._nmap_bin}'. Install: brew install nmap[/red]\n",
            )
        except Exception as exc:
            self.app.call_from_thread(
                self._term_write, f" [red]✗ Nmap error: {exc}[/red]\n",
            )
        finally:
            job.active = False
            job.process = None
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            if temp_xml and os.path.exists(temp_xml):
                try:
                    os.remove(temp_xml)
                except OSError:
                    pass
            self.app.call_from_thread(self._scan_complete_actions, target)

    def _parse_nmap_vuln_xml(self, xml_path: str, target: str) -> list[dict]:
        """Parse nmap XML for vuln script results. Runs in worker thread."""
        findings = []
        try:
            tree = SafeET.parse(xml_path)
            root = tree.getroot()
        except Exception:
            return findings

        for host in root.findall("host"):
            status_el = host.find("status")
            if status_el is not None and status_el.get("state") != "up":
                continue

            ip = "Unknown"
            for addr_el in host.findall("address"):
                if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                    ip = addr_el.get("addr", "Unknown")
                    break

            ports_el = host.find("ports")
            if ports_el is None:
                continue

            for port_el in ports_el.findall("port"):
                portid = port_el.get("portid", "?")
                protocol = port_el.get("protocol", "tcp")
                port_str = f"{portid}/{protocol}"

                for script_el in port_el.findall("script"):
                    script_id = script_el.get("id", "")
                    output = script_el.get("output", "")

                    # Determine if the script found a vulnerability
                    is_vuln = False
                    sev = "info"

                    # Check table elements for STATE=VULNERABLE
                    for table in script_el.findall(".//table"):
                        for elem in table.findall("elem"):
                            if elem.get("key") == "state" and elem.text:
                                state_text = elem.text.upper()
                                if "VULN" in state_text:
                                    is_vuln = True
                                    sev = "high"
                                elif "LIKELY" in state_text:
                                    is_vuln = True
                                    sev = "medium"

                    # Also check output text for vulnerability indicators
                    output_lower = output.lower()
                    if not is_vuln and any(
                        w in output_lower
                        for w in ["vulnerable", "is vulnerable", "state: vulnerable"]
                    ):
                        is_vuln = True
                        sev = "high"

                    if not is_vuln:
                        continue

                    # Classify severity by known script names
                    if any(w in script_id for w in ["ms17-010", "eternalblue", "bluekeep", "cve-2019-0708"]):
                        sev = "critical"
                    elif any(w in script_id for w in ["ms08-067", "heartbleed", "shellshock"]):
                        sev = "critical"
                    elif "vuln" in script_id:
                        sev = max(sev, "high", key=lambda s: _SEV_ORDER.get(s, 9))

                    cves = _CVE_RE.findall(output) or _CVE_RE.findall(script_id.upper())
                    cve_str = cves[0] if cves else ""

                    findings.append(_make_finding(
                        severity=sev,
                        host=ip,
                        port=port_str,
                        name=script_id.replace("-", " ").title(),
                        engine="nmap",
                        cve=cve_str,
                        confidence="confirmed" if "VULNERABLE" in output.upper() else "likely",
                        description=output[:500].strip(),
                        raw_output=output,
                    ))

            # Also check host-level scripts
            hostscript = host.find("hostscript")
            if hostscript is not None:
                for script_el in hostscript.findall("script"):
                    script_id = script_el.get("id", "")
                    output = script_el.get("output", "")
                    output_lower = output.lower()

                    if not any(w in output_lower for w in ["vulnerable", "state: vulnerable"]):
                        continue

                    sev = "high"
                    if any(w in script_id for w in ["ms17-010", "eternalblue", "bluekeep"]):
                        sev = "critical"

                    cves = _CVE_RE.findall(output)
                    findings.append(_make_finding(
                        severity=sev,
                        host=ip,
                        port="",
                        name=script_id.replace("-", " ").title(),
                        engine="nmap",
                        cve=cves[0] if cves else "",
                        confidence="confirmed",
                        description=output[:500].strip(),
                        raw_output=output,
                    ))

        return findings

    # ── Nuclei engine ─────────────────────────────────────────────────────

    @work(thread=True)
    def _run_nuclei_engine(self, target: str, profile: str) -> None:
        job_id = uuid.uuid4().hex[:8]
        job = _VulnJob(job_id, target, "nuclei", profile)
        with self._jobs_lock:
            self._jobs[job_id] = job

        nuclei_path = shutil.which("nuclei")
        if not nuclei_path:
            self.app.call_from_thread(
                self._term_write,
                " [yellow]Nuclei not found in PATH. Install: "
                "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest\n"
                " Or: brew install nuclei[/yellow]\n",
            )
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            return

        profile_args = _NUCLEI_PROFILES.get(profile, ["-severity", "critical,high,medium"])

        cmd = [nuclei_path, "-u", target, "-jsonl", "-silent", "-nc"] + profile_args
        display_cmd = " ".join(shlex.quote(c) for c in cmd)

        self.app.call_from_thread(
            self._term_write,
            f"\n [bold cyan]── Nuclei Scan ──[/bold cyan]\n [dim]$ {display_cmd}[/dim]\n",
        )
        self.app.call_from_thread(
            self._update_stat,
            f"  [cyan]Running Nuclei against {target}...[/cyan]",
        )

        try:
            job.process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1,
            )

            for line in iter(job.process.stdout.readline, ""):
                if not job.active:
                    job.process.terminate()
                    break
                stripped = line.rstrip()
                if not stripped:
                    continue

                try:
                    data = json.loads(stripped)
                    info = data.get("info", {})
                    name = info.get("name", data.get("template-id", "Unknown"))
                    sev = info.get("severity", "info").lower()
                    desc = info.get("description", "")
                    refs = info.get("reference", [])
                    if isinstance(refs, str):
                        refs = [refs]
                    classification = info.get("classification", {})
                    cve_list = classification.get("cve-id", [])
                    if isinstance(cve_list, str):
                        cve_list = [cve_list]
                    cve_str = cve_list[0] if cve_list else ""

                    matched_at = data.get("matched-at", "")
                    # Extract host/port from matched-at URL
                    host = target
                    port = ""
                    if matched_at:
                        parsed = urlparse(matched_at)
                        if parsed.hostname:
                            host = normalize_host(parsed.hostname)
                        if parsed.port:
                            port = str(parsed.port)

                    finding = _make_finding(
                        severity=sev,
                        host=host,
                        port=port,
                        name=name,
                        engine="nuclei",
                        cve=cve_str,
                        confidence="confirmed",
                        description=desc,
                        references=refs,
                        raw_output=stripped[:2000],
                    )
                    self.app.call_from_thread(self._add_and_refresh, finding)
                    job.findings_count += 1

                    sev_colour = _SEV_COLOURS.get(sev, "#aaaaaa")
                    self.app.call_from_thread(
                        self._term_write,
                        f"  [{sev_colour}][{sev.upper()}][/] {name} → {matched_at}",
                    )
                except json.JSONDecodeError:
                    # Non-JSON line (progress or error)
                    self.app.call_from_thread(self._term_write, f"  [dim]{stripped}[/dim]")

            job.process.wait()

            self.app.call_from_thread(
                self._term_write,
                f"\n [green]✓ Nuclei scan complete — {job.findings_count} finding(s)[/green]\n",
            )
        except FileNotFoundError:
            self.app.call_from_thread(
                self._term_write,
                " [red]✗ Nuclei binary not found.[/red]\n",
            )
        except Exception as exc:
            self.app.call_from_thread(
                self._term_write, f" [red]✗ Nuclei error: {exc}[/red]\n",
            )
        finally:
            job.active = False
            job.process = None
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            self.app.call_from_thread(self._scan_complete_actions, target)

    # ── Custom script engine ──────────────────────────────────────────────

    @work(thread=True)
    def _run_custom_engine(self, target: str) -> None:
        custom_cmd = self.query_one("#vs_custom", Input).value.strip()
        if not custom_cmd:
            self.app.call_from_thread(
                self._term_write,
                " [yellow]No custom script specified. Fill the 'Custom' field.[/yellow]\n",
            )
            return

        # Validate — no shell metacharacters
        from metashell.validation import validate_nmap_args
        err = validate_nmap_args(custom_cmd)
        if err:
            self.app.call_from_thread(
                self._update_stat,
                f"  [red]Custom command contains forbidden characters.[/red]",
            )
            return

        job_id = uuid.uuid4().hex[:8]
        job = _VulnJob(job_id, target, "custom", "custom")
        with self._jobs_lock:
            self._jobs[job_id] = job

        # Substitute {TARGET} placeholder
        cmd_str = custom_cmd.replace("{TARGET}", target)
        try:
            argv = shlex.split(cmd_str)
        except ValueError as exc:
            self.app.call_from_thread(
                self._term_write, f" [red]Invalid command syntax: {exc}[/red]\n",
            )
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            return

        display_cmd = " ".join(shlex.quote(c) for c in argv)
        self.app.call_from_thread(
            self._term_write,
            f"\n [bold cyan]── Custom Script ──[/bold cyan]\n [dim]$ {display_cmd}[/dim]\n",
        )

        try:
            job.process = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )

            full_output = []
            for line in iter(job.process.stdout.readline, ""):
                if not job.active:
                    job.process.terminate()
                    break
                stripped = line.rstrip()
                full_output.append(stripped)
                self.app.call_from_thread(self._term_write, f"  {stripped}")

            job.process.wait()

            # Try to extract findings from output
            output_text = "\n".join(full_output)
            findings = self._parse_custom_output(output_text, target)
            for finding in findings:
                self.app.call_from_thread(self._add_and_refresh, finding)
                job.findings_count += 1

            self.app.call_from_thread(
                self._term_write,
                f"\n [green]✓ Custom script complete — {job.findings_count} finding(s)[/green]\n",
            )
        except FileNotFoundError:
            self.app.call_from_thread(
                self._term_write,
                f" [red]✗ Command not found: {argv[0]}[/red]\n",
            )
        except Exception as exc:
            self.app.call_from_thread(
                self._term_write, f" [red]✗ Error: {exc}[/red]\n",
            )
        finally:
            job.active = False
            job.process = None
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            self.app.call_from_thread(self._scan_complete_actions, target)

    def _parse_custom_output(self, output: str, target: str) -> list[dict]:
        """Best-effort extraction of findings from custom script output."""
        findings = []
        cves = _CVE_RE.findall(output)

        # Try JSONL parsing first (many tools support it)
        for line in output.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
                # Generic field extraction
                name = (
                    data.get("name")
                    or data.get("vulnerability")
                    or data.get("title")
                    or data.get("template-id")
                    or "Custom Finding"
                )
                sev = str(
                    data.get("severity") or data.get("risk") or "info"
                ).lower()
                if sev not in _SEV_ORDER:
                    sev = "info"
                findings.append(_make_finding(
                    severity=sev,
                    host=data.get("host", target),
                    port=str(data.get("port", "")),
                    name=str(name),
                    engine="custom",
                    cve=str(data.get("cve", "")),
                    description=str(data.get("description", ""))[:500],
                    raw_output=line[:2000],
                ))
            except (json.JSONDecodeError, TypeError):
                continue

        # Fallback: if no JSON found, look for VULN/CVE lines
        if not findings:
            vuln_re = re.compile(
                r"(CRITICAL|HIGH|MEDIUM|LOW|VULN(?:ERABLE)?)\s*[:\-]\s*(.+)",
                re.IGNORECASE,
            )
            for line in output.splitlines():
                m = vuln_re.search(line)
                if m:
                    sev_word = m.group(1).lower()
                    sev_map = {
                        "critical": "critical", "high": "high",
                        "medium": "medium", "low": "low",
                        "vuln": "high", "vulnerable": "high",
                    }
                    sev = sev_map.get(sev_word, "info")
                    desc = m.group(2).strip()
                    line_cves = _CVE_RE.findall(line)
                    findings.append(_make_finding(
                        severity=sev,
                        host=target,
                        port="",
                        name=desc[:80],
                        engine="custom",
                        cve=line_cves[0] if line_cves else "",
                        raw_output=line[:2000],
                    ))

        return findings

    # ── post-scan actions ─────────────────────────────────────────────────

    def _add_and_refresh(self, finding: dict) -> None:
        """Add a finding and refresh table (UI thread)."""
        self._add_finding(finding)
        self._repopulate_table()

    def _scan_complete_actions(self, target: str) -> None:
        """Run after any engine finishes (UI thread)."""
        remaining = self._active_jobs()
        if remaining == 0:
            total = len(self.current_findings)
            self._update_stat(
                f"  [green]✔ All scans complete — {total} finding(s). "
                f"Highlight → details, click → workspace.[/green]"
            )
            self.app.notify(
                f"Vulnerability scan complete for {target}: {total} finding(s).",
                title="Vulns",
            )
            self._update_summary()
            # Persist findings
            save_vulns([f for f in self.current_findings])
            # Persist this completed vuln scan as a history snapshot
            history = load_vuln_history()
            history.append(
                {
                    "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "target": target,
                    "engine": str(self.query_one("#vs_engine", Select).value),
                    "profile": str(self.query_one("#vs_profile", Select).value),
                    "findings": [dict(finding) for finding in self.current_findings],
                }
            )
            save_vuln_history(history)
            # Auto-generate note
            self._auto_create_note(target)
        else:
            self._update_summary()

    def _auto_create_note(self, target: str) -> None:
        """Create a vulnerability report note in the Notes tab."""
        if not self.current_findings:
            return
        try:
            lines = [
                f"# Vulnerability Report: {target}",
                f"**Scan Date:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                f"**Findings:** {len(self.current_findings)}",
                "",
            ]
            for sev in ("critical", "high", "medium", "low", "info"):
                sev_findings = [f for f in self.current_findings if f["severity"] == sev]
                if sev_findings:
                    lines.append(f"## {sev.upper()} ({len(sev_findings)})")
                    for f in sev_findings:
                        cve_part = f" ({f['cve']})" if f["cve"] else ""
                        port_part = f" — {f['port']}" if f["port"] else ""
                        lines.append(f"- **{f['name']}**{cve_part} → {f['host']}{port_part}")
                        if f["description"]:
                            lines.append(f"  - {f['description'][:200]}")
                    lines.append("")

            from metashell.tabs.notes import NotesTab
            notes_tab = self.app.query_one(NotesTab)
            notes_tab.programmatic_create(
                f"Vuln Report: {target}", "\n".join(lines),
            )
        except Exception:
            pass

    # ── stop ──────────────────────────────────────────────────────────────

    def _stop_all(self) -> None:
        with self._jobs_lock:
            for job in self._jobs.values():
                job.active = False
                if job.process:
                    try:
                        job.process.terminate()
                    except OSError:
                        pass
        self._update_stat("  [yellow]All scans stopped.[/yellow]")
        self._update_summary()
        self.app.notify("All vulnerability scans were stopped.", title="Vulns", severity="warning")

    # ── clear ─────────────────────────────────────────────────────────────

    def _clear_results(self) -> None:
        self.current_findings = []
        self.view_mode = "results"
        self._highlighted_finding_id = ""
        self._last_ai_finding_id = ""
        self._last_ai_summary = ""
        self._last_ai_note_name = ""
        self._last_ai_note_content = ""
        self._last_ai_commands = []
        self._last_ai_mode = "triage"
        self.query_one("#vs_tbl", DataTable).clear()
        try:
            self.query_one("#vs_history", Button).label = "History"
            self.query_one("#vs_hist_tbl", DataTable).display = False
            self.query_one("#vs_tbl", DataTable).display = True
        except Exception:
            pass
        self._filter_text = ""
        try:
            self.query_one("#vs_filter", Input).value = ""
        except Exception:
            pass
        self.query_one("#vs_ai_log", RichLog).clear()
        self.query_one("#vs_ai_log", RichLog).write("[dim]Ready for exploitability triage.[/dim]")
        self._set_ai_status("Awaiting triage", "info")
        self._set_ai_actions_enabled(False)
        self._update_summary()
        self._update_stat("  [dim]Results cleared.[/dim]")
        self.app.notify("Vulnerability results cleared.", title="Vulns")

    # ── export ────────────────────────────────────────────────────────────

    def _export_report(self) -> None:
        findings = self._visible_findings()
        if not findings:
            self._update_stat("  [yellow]No findings to export.[/yellow]")
            return

        lines = [
            "# MetaShell Vulnerability Report",
            f"**Generated:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**Total Findings:** {len(findings)}",
            "",
            "## Executive Summary",
            "",
        ]

        counts = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        for sev in ("critical", "high", "medium", "low", "info"):
            if counts.get(sev, 0):
                lines.append(f"- **{sev.upper()}:** {counts[sev]}")
        lines.append("")

        lines.extend([
            "## Findings",
            "",
            "| Severity | Host | Port | Vulnerability | CVE | Engine | Confidence |",
            "|---|---|---|---|---|---|---|",
        ])
        for f in findings:
            lines.append(
                f"| {f['severity'].upper()} | {f['host']} | {f['port']} "
                f"| {f['name']} | {f['cve']} | {f['engine']} | {f['confidence']} |"
            )

        # Detail sections
        lines.extend(["", "## Detailed Findings", ""])
        for sev in ("critical", "high", "medium", "low"):
            sev_f = [f for f in findings if f["severity"] == sev]
            if not sev_f:
                continue
            lines.append(f"### {sev.upper()}")
            for f in sev_f:
                cve_part = f" ({f['cve']})" if f["cve"] else ""
                lines.append(f"\n**{f['name']}**{cve_part}")
                lines.append(f"- Host: {f['host']}:{f['port']}")
                lines.append(f"- Engine: {f['engine']} | Confidence: {f['confidence']}")
                if f["description"]:
                    lines.append(f"- Description: {f['description'][:300]}")
                if f["remediation"]:
                    lines.append(f"- Remediation: {f['remediation']}")
                if f["references"]:
                    lines.append("- References:")
                    for ref in f["references"][:5]:
                        lines.append(f"  - {ref}")
            lines.append("")

        report_path = os.path.expanduser("~/metashell_vuln_report.md")
        try:
            with open(report_path, "w") as fh:
                fh.write("\n".join(lines))
            self._update_stat(f"  [green]✔ Report exported to {report_path}[/green]")
            # Also show preview in Report pane
            report_log = self.query_one("#vs_report_log", RichLog)
            report_log.clear()
            report_log.write(f" [green]Report saved to {report_path}[/green]\n\n")
            report_log.write("\n".join(lines[:60]))
            if len(lines) > 60:
                report_log.write(f"\n\n[dim]... ({len(lines) - 60} more lines in file)[/dim]")
        except Exception as exc:
            self._update_stat(f"  [red]Export failed: {exc}[/red]")

    # ── workspace integration ─────────────────────────────────────────────

    def _add_all_to_workspace(self) -> None:
        findings = self._visible_findings()
        if not findings:
            self._update_stat("  [yellow]No findings to add.[/yellow]")
            return

        ws = load_workspace()
        tgts = ws.get("targets", [])
        added = 0

        for f in findings:
            ip = f["host"]
            existing = None
            for t in tgts:
                if t["ip"] == ip:
                    existing = t
                    break
            vuln_note = f"{f['name']}"
            if f["cve"]:
                vuln_note += f" ({f['cve']})"
            if f["port"]:
                vuln_note += f" [{f['port']}]"

            if existing:
                if vuln_note not in existing.get("note", ""):
                    existing["note"] = f"{existing.get('note', '')} | {vuln_note}".strip(" |")
            else:
                tgts.append({
                    "ip": ip,
                    "note": vuln_note,
                    "status": "Vulnerable",
                    "role": "—",
                })
                added += 1

        ws["targets"] = tgts
        save_workspace(ws)
        self._update_stat(
            f"  [green]✔ Added {added} new host{'s' if added != 1 else ''} "
            f"({len(findings)} findings) to Workspace.[/green]"
        )

        try:
            from metashell.tabs.workspace import WorkspaceTab
            self.app.query_one(WorkspaceTab).load_targets()
        except Exception:
            pass

    # ── row events ────────────────────────────────────────────────────────

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        if ev.control.id != "vs_tbl":
            return
        try:
            key_str = str(ev.row_key.value)
            if not key_str.startswith("VF::"):
                return
            fid = key_str[4:]
            self._highlighted_finding_id = fid
            finding = None
            for f in self.current_findings:
                if f["id"] == fid:
                    finding = f
                    break
            if not finding:
                return

            # Populate details pane
            detail = self.query_one("#vs_detail_log", RichLog)
            detail.clear()
            sev_colour = _SEV_COLOURS.get(finding["severity"], "#aaaaaa")
            detail.write(f"\n [bold white]── Vulnerability Detail ──[/bold white]\n")
            detail.write(f"  [bold]Name:[/bold]       {finding['name']}")
            detail.write(f"  [bold]Severity:[/bold]   [{sev_colour}]{finding['severity'].upper()}[/]")
            detail.write(f"  [bold]Host:[/bold]       {finding['host']}")
            if finding["port"]:
                detail.write(f"  [bold]Port:[/bold]       {finding['port']}")
            if finding["cve"]:
                detail.write(f"  [bold]CVE:[/bold]        [yellow]{finding['cve']}[/yellow]")
            detail.write(f"  [bold]Engine:[/bold]     {finding['engine']}")
            detail.write(f"  [bold]Confidence:[/bold] {finding['confidence']}")
            detail.write(f"  [bold]Timestamp:[/bold]  {finding['timestamp']}")
            if finding["description"]:
                detail.write(f"\n  [bold]Description:[/bold]\n  {finding['description']}")
            if finding["remediation"]:
                detail.write(f"\n  [bold]Remediation:[/bold]\n  {finding['remediation']}")
            if finding["references"]:
                detail.write(f"\n  [bold]References:[/bold]")
                for ref in finding["references"][:10]:
                    detail.write(f"    • {ref}")

            # Trigger exploit suggestion
            self._suggest_exploits(finding)

        except Exception:
            pass

    def on_data_table_row_selected(self, ev: DataTable.RowSelected) -> None:
        """Click a finding → add its host to workspace."""
        if ev.control.id == "vs_hist_tbl":
            key_str = str(ev.row_key.value)
            if key_str.startswith("VH::"):
                idx = int(key_str[4:])
                history = load_vuln_history()
                if 0 <= idx < len(history):
                    entry = history[idx]
                    self.current_findings = [dict(finding) for finding in entry.get("findings", [])]
                    self._highlighted_finding_id = ""
                    self._switch_to_results(clear=False)
                    try:
                        self.query_one("#vs_target", Input).value = str(entry.get("target", ""))
                    except Exception:
                        pass
                    try:
                        self.query_one("#vs_engine", Select).value = str(entry.get("engine", "all"))
                    except Exception:
                        pass
                    try:
                        self.query_one("#vs_profile", Select).value = str(entry.get("profile", "full_audit"))
                    except Exception:
                        pass
                    self._update_stat(
                        f"  [green]✔ Loaded vuln scan from {entry.get('time', '')}[/green]"
                    )
            return

        if ev.control.id != "vs_tbl":
            return
        try:
            key_str = str(ev.row_key.value)
            if not key_str.startswith("VF::"):
                return
            fid = key_str[4:]
            finding = None
            for f in self.current_findings:
                if f["id"] == fid:
                    finding = f
                    break
            if not finding:
                return

            ws = load_workspace()
            tgts = ws.get("targets", [])
            ip = finding["host"]
            vuln_note = f"{finding['name']}"
            if finding["cve"]:
                vuln_note += f" ({finding['cve']})"

            exists = False
            for t in tgts:
                if t["ip"] == ip:
                    exists = True
                    if vuln_note not in t.get("note", ""):
                        t["note"] = f"{t.get('note', '')} | {vuln_note}".strip(" |")
                    break
            if not exists:
                tgts.append({"ip": ip, "note": vuln_note, "status": "Vulnerable", "role": "—"})

            ws["targets"] = tgts
            save_workspace(ws)
            self._update_stat(f"  [green]✔ Added {ip} to Workspace.[/green]")

            try:
                from metashell.tabs.workspace import WorkspaceTab
                self.app.query_one(WorkspaceTab).load_targets()
            except Exception:
                pass
        except Exception:
            pass

    # ── exploit suggestions ───────────────────────────────────────────────

    def _suggest_exploits(self, finding: dict) -> None:
        if not self.msf.connected:
            log = self.query_one("#vs_exploit_log", RichLog)
            log.clear()
            log.write("\n [yellow]MSF not connected — cannot suggest exploits.[/yellow]\n")
            return

        log = self.query_one("#vs_exploit_log", RichLog)
        log.clear()
        query = finding["cve"] or finding["name"].split(":")[0].strip()
        log.write(f"\n [dim]Searching MSF for '{query}'...[/dim]\n")

        if self._suggest_timer is not None:
            self._suggest_timer.stop()
        self._suggest_timer = self.set_timer(
            0.4, lambda: self._suggest_worker(query, finding),
        )

    @work(thread=True)
    def _suggest_worker(self, query: str, finding: dict) -> None:
        search_term = query.split()[0] if len(query.split()) > 2 else query
        results = self.msf.search_modules(search_term)
        self.app.call_from_thread(self._render_exploits, query, results, finding)

    def _render_exploits(self, query: str, results: list, finding: dict) -> None:
        log = self.query_one("#vs_exploit_log", RichLog)
        log.clear()

        if not results:
            log.write(f"\n [red]No matching modules for '{query}'.[/red]\n")
            return

        log.write(
            f"\n [bold green]Found {len(results)} modules for '{query}':[/bold green]\n"
            f" [dim]{'─' * 50}[/dim]\n"
        )

        # Show exploits first, then auxiliary/post
        exploits = [m for m in results if m[0] == "exploit"]
        others = [m for m in results if m[0] != "exploit"]

        for m in (exploits + others)[:15]:
            rank = m[3] if m[3] else "normal"
            rank_colour = "green" if rank in ("excellent", "great") else "yellow"
            mod_path = f"{m[0]}/{m[1]}"
            log.write(f"  [{rank_colour}][{rank}][/] [white]{mod_path}[/white]")

        if exploits:
            best = exploits[0]
            best_path = f"{best[0]}/{best[1]}"
            finding["matched_exploits"] = [best_path]
            host = finding["host"]
            port = finding["port"].split("/")[0] if "/" in finding["port"] else finding["port"]

            log.write(f"\n [bold yellow]Quick Exploit:[/bold yellow]")
            log.write(f"  use {best_path}")
            if host:
                log.write(f"  set RHOSTS {host}")
            if port:
                log.write(f"  set RPORT {port}")
            log.write("  run")
            log.write("")

            # Add a clickable button-like hint
            log.write(
                f" [bold]Tip:[/bold] Press Enter on this finding, then switch to Console "
                f"to run 'use {best_path}' automatically."
            )

        if len(results) > 15:
            log.write(
                f"\n [dim]...and {len(results) - 15} more. "
                f"Check the Modules tab for the full list.[/dim]\n"
            )

    def _use_selected_exploit(self) -> None:
        """Send the matched exploit for the highlighted finding to Console."""
        tbl = self.query_one("#vs_tbl", DataTable)
        if tbl.cursor_row is None:
            self._update_stat("  [yellow]No finding selected.[/yellow]")
            return
        try:
            row_key = tbl.get_row_at(tbl.cursor_row)
            # Get finding id from row key
            key_str = str(list(tbl.rows.keys())[tbl.cursor_row].value)
            if not key_str.startswith("VF::"):
                return
            fid = key_str[4:]
            finding = None
            for f in self.current_findings:
                if f["id"] == fid:
                    finding = f
                    break
            if not finding or not finding.get("matched_exploits"):
                self._update_stat("  [yellow]No matched exploit for this finding.[/yellow]")
                return

            exploit = finding["matched_exploits"][0]
            host = finding["host"]
            port = finding["port"].split("/")[0] if "/" in finding["port"] else finding["port"]

            cmds = [f"use {exploit}"]
            if host:
                cmds.append(f"set RHOSTS {host}")
            if port:
                cmds.append(f"set RPORT {port}")

            self.app.send_to_console("\n".join(cmds))
            self._update_stat(f"  [green]✔ Sent '{exploit}' to Console.[/green]")
        except Exception as exc:
            self._update_stat(f"  [red]Error: {exc}[/red]")

    # ── auto-suggest from ScannerTab ──────────────────────────────────────

    def suggest_from_scan(self, scan_results: list[tuple]) -> None:
        """Called by ScannerTab after results arrive. Pre-fill target & suggest profile."""
        if not scan_results:
            return

        # Collect unique IPs
        ips = set()
        services = set()
        for r in scan_results:
            ips.add(r[0])
            if len(r) > 3 and r[3]:
                services.add(r[3].lower() if isinstance(r[3], str) else str(r[3]).lower())

        # Pick first IP as target
        target = sorted(ips)[0]
        try:
            self.query_one("#vs_target", Input).value = target
        except Exception:
            pass

        # Suggest profile based on detected services
        smb_svc = services & {"microsoft-ds", "netbios-ssn", "smb", "ms-wbt-server", "rdp"}
        web_svc = services & {"http", "https", "ssl/http", "http-proxy"}

        if smb_svc:
            profile_suggestion = "SMB/RDP"
            profile_val = "smb_rdp"
        elif web_svc:
            profile_suggestion = "Quick Web"
            profile_val = "quick_web"
        else:
            profile_suggestion = "Full Audit"
            profile_val = "full_audit"

        try:
            self.query_one("#vs_profile", Select).value = profile_val
        except Exception:
            pass

        svc_list = ", ".join(sorted(services)[:5])
        self._update_stat(
            f"  [bold yellow]💡 Scan results imported ({len(ips)} host(s), "
            f"services: {svc_list}). Suggested: {profile_suggestion} scan[/bold yellow]"
        )
