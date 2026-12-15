"""Nmap scanner tab with concurrent scanning, progress tracking, and defusedxml parsing."""

from __future__ import annotations

from collections import Counter
import datetime
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time as _time
import uuid
from typing import TYPE_CHECKING

import defusedxml.ElementTree as SafeET  # type: ignore[import-untyped]
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button, DataTable, Input, Label, RichLog, Static, TabbedContent, TabPane,
)

from metashell.config import resolve_binary
from metashell.host_identity import find_matching_host, host_matches
from metashell.persistence import (
    load_credentials,
    load_scans,
    load_vulns,
    load_workspace,
    save_scans,
    save_workspace,
)
from metashell.ui import ActionStrip, SectionHeader, StatusBanner
from metashell.validation import validate_nmap_args, validate_scan_target

if TYPE_CHECKING:
    from metashell.tabs.workspace import WorkspaceTab

# Regex patterns for parsing nmap progress output
_PROGRESS_RE = re.compile(r"About\s+([\d.]+)%\s+done")
_STAGE_RE = re.compile(r"(\S[\w\- ]+?)\s+Timing:")
# Detect nmap phase transitions ("Initiating ...", "Completed ...")
_PHASE_RE = re.compile(r"^(Initiating|Completed)\s+(.+?)(?:\s+at\s|$)")
# Detect live port discoveries ("Discovered open port ...")
_DISC_RE = re.compile(r"Discovered open port\s+(\S+)")
# NSE script activity lines
_NSE_RE = re.compile(r"^NSE:\s")
# Narrow filter: only suppress the repetitive stats/timing noise lines.
# Phase transitions, discoveries, NSE activity, and normal output pass through.
_NOISE_RE = re.compile(
    r"About\s+[\d.]+%\s+done"
    r"|Timing:\s"
    r"|stats:\s"
    r"|elapsed;\s"
    r"|remaining;\s"
    r"|ETC:\s"
    r"|adjust_timeouts"
    r"|SYN Stealth Scan Timing"
    r"|Service scan Timing"
    r"|Script scan Timing",
    re.IGNORECASE,
)

# Scan profile presets: label → nmap args
_PROFILES: dict[str, str] = {
    "Quick":    "-sV -T4 -F",
    "Default":  "-sV -sC -T4 -p 21,22,80,443,445,3389",
    "Full":     "-sV -sC -T4 -p-",
    "Stealth":  "-sS -T2 -f -p 21,22,80,443,445,3389",
    "Vuln":     "-sV --script vuln -T4 -p 21,22,80,443,445,3389",
    "UDP":      "-sU -T4 --top-ports 50",
}

# Service → colour map for visual distinction
_SVC_COLOURS: dict[str, str] = {
    "http": "#4fc3f7", "https": "#4fc3f7", "ssl/http": "#4fc3f7",
    "ssh": "#81c784", "ftp": "#fff176", "smb": "#ce93d8",
    "microsoft-ds": "#ce93d8", "netbios-ssn": "#ce93d8",
    "mysql": "#ffb74d", "postgresql": "#ffb74d", "ms-sql-s": "#ffb74d",
    "rdp": "#ef5350", "ms-wbt-server": "#ef5350",
    "smtp": "#a1887f", "imap": "#a1887f", "pop3": "#a1887f",
    "dns": "#90caf9", "domain": "#90caf9",
    "telnet": "#e57373", "vnc": "#e57373",
}

_HIGH_VALUE_PORTS: dict[str, str] = {
    "21": "FTP often exposes weak authentication or writable content.",
    "22": "SSH may lead to credential reuse, key harvesting, or shell access.",
    "23": "Telnet is legacy and often weakly protected.",
    "25": "SMTP can expose user enumeration or relay misconfiguration.",
    "53": "DNS can reveal internal naming and zone transfer exposure.",
    "80": "HTTP may expose a broad web attack surface.",
    "443": "HTTPS commonly fronts web apps, admin panels, or VPN portals.",
    "445": "SMB is high value for shares, auth abuse, and RCE checks.",
    "3306": "MySQL can leak databases or accept reused credentials.",
    "3389": "RDP is high impact for remote access and legacy CVEs.",
    "5432": "PostgreSQL services may expose data or weak auth.",
    "5900": "VNC is frequently weakly authenticated.",
    "8080": "Alternate HTTP ports often host management panels.",
    "8443": "TLS admin or management surfaces commonly live here.",
}

_WEB_SERVICES = {"http", "https", "ssl/http", "http-proxy"}
_SMB_SERVICES = {"microsoft-ds", "netbios-ssn", "smb"}
_RDP_SERVICES = {"rdp", "ms-wbt-server"}
_DB_SERVICES = {"mysql", "postgresql", "ms-sql-s"}
_MAIL_SERVICES = {"smtp", "imap", "pop3"}
_DNS_SERVICES = {"dns", "domain"}


def _find_nmap_binary() -> str:
    """Auto-detect nmap: Homebrew paths first, then PATH fallback."""
    return resolve_binary(
        "nmap_path",
        "nmap",
        ("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap"),
    )


def _svc_text(service: str) -> Text:
    """Return a Rich Text with colour based on service name."""
    colour = _SVC_COLOURS.get(service, "#aaaaaa")
    return Text(service, style=colour)


def _port_hints(port: str, service: str) -> list[str]:
    """Return quick pentesting hints for common ports/services."""
    hints: dict[str, list[str]] = {
        "21":   ["Try anonymous FTP login", "Check for writable directories", "Look for version-specific exploits"],
        "22":   ["Try default/weak credentials", "Check SSH version for known vulns", "Enumerate users if possible"],
        "23":   ["Telnet sends credentials in cleartext", "Try default credentials", "Consider sniffing traffic"],
        "25":   ["Enumerate users via VRFY/EXPN", "Check for open relay", "Test STARTTLS support"],
        "53":   ["Try zone transfer (AXFR)", "Enumerate subdomains", "Check for cache poisoning"],
        "80":   ["Run directory brute-force (gobuster/feroxbuster)", "Check for default pages", "Look for web app vulnerabilities"],
        "443":  ["Check SSL/TLS configuration", "Run directory brute-force", "Inspect certificate for hostnames"],
        "445":  ["Enumerate SMB shares (smbclient/enum4linux)", "Check for EternalBlue (MS17-010)", "Try null session"],
        "3306": ["Try default MySQL credentials (root:root)", "Check version for known CVEs", "Enumerate databases"],
        "3389": ["Try default/weak RDP credentials", "Check for BlueKeep (CVE-2019-0708)", "Enable NLA status"],
        "5432": ["Try default PostgreSQL credentials", "Check version for known CVEs", "List databases"],
        "5900": ["VNC often has weak/no authentication", "Try common passwords", "Check for unauth access"],
        "8080": ["Check for management consoles", "Run directory brute-force", "Look for default credentials"],
        "8443": ["Check for management interfaces", "Inspect SSL certificate", "Test for web app vulns"],
    }
    return hints.get(port, [])


def _service_group(service: str, port: str) -> str:
    service_name = service.lower().strip()
    port_num = port.split("/", 1)[0].strip()
    if service_name in _WEB_SERVICES or port_num in {"80", "443", "8080", "8443"}:
        return "web"
    if service_name in _SMB_SERVICES:
        return "smb"
    if service_name in _RDP_SERVICES or port_num == "3389":
        return "remote_access"
    if service_name in _DB_SERVICES or port_num in {"3306", "5432", "1433"}:
        return "database"
    if service_name in _MAIL_SERVICES or port_num in {"25", "110", "143", "587", "993", "995"}:
        return "mail"
    if service_name in _DNS_SERVICES or port_num == "53":
        return "dns"
    if service_name in {"ssh", "ftp", "telnet"} or port_num in {"21", "22", "23"}:
        return "access"
    return "other"


def _infer_tech_stack(services: list[str], banners: list[str]) -> list[str]:
    tech: list[str] = []
    joined = " ".join(banners).lower()
    if any(service in _WEB_SERVICES for service in services):
        tech.append("Web stack")
    if "nginx" in joined:
        tech.append("Nginx")
    if "apache" in joined:
        tech.append("Apache")
    if "iis" in joined or "microsoft-httpapi" in joined:
        tech.append("IIS")
    if "tomcat" in joined:
        tech.append("Tomcat")
    if "jetty" in joined:
        tech.append("Jetty")
    if "php" in joined:
        tech.append("PHP")
    if "wordpress" in joined:
        tech.append("WordPress")
    if any(service in _DB_SERVICES for service in services):
        tech.append("Database")
    if any(service in _SMB_SERVICES for service in services):
        tech.append("Windows file/auth")
    if any(service in _RDP_SERVICES for service in services):
        tech.append("Remote desktop")
    seen: set[str] = set()
    ordered: list[str] = []
    for item in tech:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered[:6]


def _guess_host_role(services: list[str], os_hint: str, ports: list[dict]) -> tuple[str, str]:
    service_set = {service.lower() for service in services}
    port_nums = {str(item.get("port", "")).split("/", 1)[0] for item in ports}
    os_l = os_hint.lower()

    if (_SMB_SERVICES & service_set) and ("windows" in os_l or "3389" in port_nums or _RDP_SERVICES & service_set):
        return "Windows server", "SMB/RDP exposure suggests a Windows host worth deeper auth and vuln checks."
    if _WEB_SERVICES & service_set and (port_nums & {"80", "443", "8080", "8443"}):
        return "Web application host", "Multiple web surfaces suggest an application or management host."
    if _DB_SERVICES & service_set:
        return "Database host", "Database services are exposed and should be reviewed for auth, version, and data risk."
    if _DNS_SERVICES & service_set:
        return "Infrastructure host", "DNS exposure can reveal naming, trust paths, and internal structure."
    if service_set & {"ssh", "ftp", "telnet"} and len(port_nums) <= 3:
        return "Access or jump host", "Remote access services dominate the host footprint."
    if "windows" in os_l:
        return "Windows host", "OS detection points to Windows even if services are mixed."
    if "linux" in os_l or "unix" in os_l:
        return "Linux or Unix host", "OS detection suggests a Unix-like host profile."
    return "General host", "The current service mix is broad, so this host needs deeper validation before role certainty."


def _build_local_followup(host: dict) -> tuple[list[str], list[str]]:
    services = {service.lower() for service in host.get("services", [])}
    ports = host.get("ports", [])
    host_ip = str(host.get("host", ""))
    steps: list[str] = []
    commands: list[str] = []

    web_ports = [str(item.get("port", "")) for item in ports if _service_group(str(item.get("service", "")), str(item.get("port", ""))) == "web"]
    smb_ports = [str(item.get("port", "")) for item in ports if _service_group(str(item.get("service", "")), str(item.get("port", ""))) == "smb"]
    rdp_ports = [str(item.get("port", "")) for item in ports if _service_group(str(item.get("service", "")), str(item.get("port", ""))) == "remote_access"]
    db_ports = [str(item.get("port", "")) for item in ports if _service_group(str(item.get("service", "")), str(item.get("port", ""))) == "database"]

    if web_ports:
        steps.append("Inspect titles, headers, TLS details, and exposed admin paths on the web surface.")
        commands.append(
            f"nmap -Pn -sV --script http-title,http-headers -p {','.join(port.split('/', 1)[0] for port in web_ports[:4])} {host_ip}"
        )
    if smb_ports:
        steps.append("Enumerate SMB shares and host details before moving to vuln or auth checks.")
        commands.append("nmap -Pn --script smb-os-discovery,smb-enum-shares -p 445 " + host_ip)
    if rdp_ports:
        steps.append("Check RDP encryption and exposed remote access posture.")
        commands.append("nmap -Pn --script rdp-enum-encryption -p 3389 " + host_ip)
    if db_ports:
        steps.append("Validate database versions and whether auth is reachable from the scan position.")
        commands.append(
            f"nmap -Pn -sV -p {','.join(port.split('/', 1)[0] for port in db_ports[:3])} {host_ip}"
        )
    if "ssh" in services:
        steps.append("Capture SSH host keys and supported algorithms before any auth testing.")
        commands.append("nmap -Pn --script ssh-hostkey,ssh2-enum-algos -p 22 " + host_ip)
    if "ftp" in services:
        steps.append("Check for anonymous FTP and exposed directory structure.")
        commands.append("nmap -Pn --script ftp-anon,ftp-syst -p 21 " + host_ip)
    if "domain" in services or "dns" in services:
        steps.append("Validate DNS role and test for zone transfer or name disclosure.")
        commands.append("nmap -Pn --script dns-recursion -p 53 " + host_ip)

    if not steps:
        steps.append("Run a tighter service-version pass and validate the most interesting exposed ports manually.")
        commands.append(f"nmap -Pn -sV {host_ip}")

    return steps[:4], commands[:5]


class _ScanJob:
    """Tracks one concurrent nmap scan."""
    __slots__ = ("id", "target", "args", "process", "xml_path",
                 "active", "progress", "stage", "start_time",
                 "ports_found", "last_activity")

    def __init__(self, job_id: str, target: str, args: str) -> None:
        self.id = job_id
        self.target = target
        self.args = args
        self.process: subprocess.Popen | None = None
        self.xml_path = ""
        self.active = True
        self.progress = 0
        self.stage = ""
        self.start_time = datetime.datetime.now()
        self.ports_found = 0
        self.last_activity = ""


class ScannerTab(Horizontal):
    DEFAULT_CSS = """
    ScannerTab {
        height: 1fr;
        width: 1fr;
    }

    ScannerTab #scan_left {
        width: 56%;
        min-width: 86;
        height: 1fr;
        border-right: solid #1b1b1b;
    }

    ScannerTab #scan_right {
        width: 44%;
        min-width: 64;
        height: 1fr;
    }

    ScannerTab SectionHeader .section-copy {
        width: auto;
        min-width: 12;
    }

    ScannerTab .scan-action {
        min-width: 8;
        margin-right: 1;
    }

    ScannerTab .scan-profiles {
        height: auto;
        align: left middle;
        padding: 0 1 1 1;
    }

    ScannerTab .scan-profile-label {
        width: 9;
        color: #8a8a8a;
        content-align: left middle;
    }

    ScannerTab .scan-profiles Button {
        min-width: 7;
        margin-right: 1;
    }

    ScannerTab .scan-inputs {
        height: auto;
        padding: 0 1 1 1;
    }

    ScannerTab .scan-input-col {
        width: 1fr;
        height: auto;
    }

    ScannerTab .scan-input-col-left {
        margin-right: 1;
    }

    ScannerTab .scan-input-label {
        height: auto;
        color: #8a8a8a;
        padding: 0 0 1 0;
    }

    ScannerTab #scan_target,
    ScannerTab #scan_ports {
        width: 1fr;
    }

    ScannerTab .scan-summary {
        height: auto;
        margin: 0 1 1 1;
        padding: 1 2;
        background: #101010;
        border: solid #1c1c1c;
        color: #eeeeee;
    }

    ScannerTab .scan-filter {
        height: auto;
        align: left middle;
        padding: 0 1 1 1;
    }

    ScannerTab .scan-filter Input {
        width: 1fr;
    }

    ScannerTab #scan_tbl,
    ScannerTab #scan_hist_tbl {
        width: 1fr;
        height: 1fr;
        margin: 0 1;
    }

    ScannerTab #scan_right_tabs {
        height: 1fr;
    }

    ScannerTab #scan_right_tabs > Tabs > Tab {
        padding: 0 1;
    }

    ScannerTab RichLog {
        height: 1fr;
        background: #050505;
        border: solid #1a1a1a;
        padding: 0 1;
    }

    ScannerTab .scan-progress-bar {
        height: auto;
        max-height: 2;
        background: #0d0d0d;
        border-top: solid #1a1a1a;
        color: #888888;
        padding: 0 1;
    }

    ScannerTab StatusBanner {
        margin: 1 1 0 1;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._suggest_timer = None
        self._jobs: dict[str, _ScanJob] = {}
        self._jobs_lock = threading.Lock()
        self._nmap_bin = _find_nmap_binary()
        self.view_mode = "results"
        self.current_scan_results: list[tuple] = []
        self._filter_text = ""
        self._active_profile = "Default"
        self._last_stop_ts: float = 0.0
        self._last_progress_ts: float = 0.0
        self._highlighted_scan_row: dict[str, str] = {}
        self._last_ai_top_host: str = ""
        self._last_ai_summary: str = ""
        self._last_ai_note_name: str = ""
        self._last_ai_note_content: str = ""
        self._last_ai_commands: list[str] = []
        self._last_ai_mode: str = "scan"

    def compose(self) -> ComposeResult:
        with Vertical(id="scan_left"):
            yield SectionHeader(
                "Scanner",
                Button("Run Nmap", id="btn_scan_start", variant="success", classes="scan-action"),
                Button("AI Analyze", id="btn_scan_ai", variant="primary", classes="scan-action"),
                Button("AI Host", id="btn_scan_ai_host", variant="default", classes="scan-action"),
                Button("Stop", id="btn_scan_stop", variant="error", classes="scan-action"),
                Button("History", id="btn_scan_hist", variant="primary", classes="scan-action"),
                Button("Export", id="btn_scan_export", variant="warning", classes="scan-action"),
                Button("Clear", id="btn_scan_clear", classes="scan-action"),
                Button("Add All", id="btn_scan_addall", classes="scan-action"),
            )
            yield Horizontal(
                Label("Profile", classes="scan-profile-label"),
                *(Button(name, id=f"prof_{name.lower()}", classes="tbtn") for name in _PROFILES),
                classes="scan-profiles",
            )
            yield Horizontal(
                Vertical(
                    Static("Target", classes="scan-input-label"),
                    Input(placeholder="IP, CIDR, or hostname", id="scan_target"),
                    classes="scan-input-col scan-input-col-left",
                ),
                Vertical(
                    Static("Args", classes="scan-input-label"),
                    Input(placeholder="Example: -sV -sC -p-", id="scan_ports", value=_PROFILES["Default"]),
                    classes="scan-input-col",
                ),
                classes="scan-inputs",
            )
            yield Static(
                "  [dim]Hosts: 0 up  |  Ports: 0 open  |  Services: 0 unique[/dim]",
                id="scan_summary", classes="scan-summary",
            )
            yield Horizontal(
                Label("Filter", classes="scan-profile-label"),
                Input(placeholder="Type to filter results by IP, port, service...", id="scan_filter"),
                classes="scan-filter",
            )
            yield DataTable(id="scan_tbl", cursor_type="row")
            yield DataTable(id="scan_hist_tbl", cursor_type="row")
            yield StatusBanner("Ready", id="scan_stat")
        with Vertical(id="scan_right"):
            with TabbedContent(id="scan_right_tabs"):
                with TabPane("Terminal Output", id="tab_nmap_term"):
                    yield RichLog(id="nmap_term_log", highlight=True, markup=True, wrap=True)
                    yield Static("", id="scan_progress", classes="scan-progress-bar")
                with TabPane("AI Analysis", id="tab_nmap_ai"):
                    yield ActionStrip(
                        Button("Top Host → Vulns", id="btn_ai_to_vulns", variant="success"),
                        Button("Create Note", id="btn_ai_note", variant="primary"),
                        Button("Send Cmds", id="btn_ai_send_cmds", variant="warning"),
                    )
                    yield RichLog(id="scan_ai_log", highlight=True, markup=True, wrap=True)
                    yield StatusBanner("Awaiting analysis", id="scan_ai_stat")
                with TabPane("MSF Suggestions", id="tab_nmap_msf"):
                    yield RichLog(id="scan_sug_log", highlight=True, markup=True, wrap=True)
                with TabPane("Port Detail", id="tab_port_detail"):
                    yield RichLog(id="port_detail_log", highlight=True, markup=True, wrap=True)

    def on_mount(self) -> None:
        tbl = self.query_one("#scan_tbl", DataTable)
        tbl.add_column("IP", width=18)
        tbl.add_column("Port", width=10)
        tbl.add_column("State", width=8)
        tbl.add_column("Service", width=14)
        tbl.add_column("Version/Banner", width=34)
        tbl.add_column("OS", width=18)

        hist_tbl = self.query_one("#scan_hist_tbl", DataTable)
        hist_tbl.add_column("Date", width=19)
        hist_tbl.add_column("Target", width=26)
        hist_tbl.add_column("Arguments", width=30)
        hist_tbl.add_column("Ports Found", width=12)
        hist_tbl.display = False

        # Mark default profile active
        try:
            self.query_one("#prof_default", Button).add_class("tbtn-active")
        except Exception:
            pass

        bin_label = self._nmap_bin if self._nmap_bin != "nmap" else "nmap (from PATH)"
        self.query_one("#nmap_term_log", RichLog).write(
            f"[dim]Nmap: {bin_label}[/dim]"
        )
        self.query_one("#scan_ai_log", RichLog).write("[dim]Ready for recon analysis.[/dim]")
        self.query_one("#scan_sug_log", RichLog).clear()
        self.query_one("#port_detail_log", RichLog).clear()
        self.query_one("#scan_stat", StatusBanner).set_status(
            "Ready",
            "info",
        )
        self.query_one("#scan_ai_stat", StatusBanner).set_status(
            "Awaiting analysis",
            "info",
        )
        self._set_ai_actions_enabled(False)
        # Restore persisted filter state
        ws = load_workspace()
        saved_filter = ws.get("_scanner_filter", "")
        saved_profile = ws.get("_scanner_profile", "Default")
        if saved_filter:
            self._filter_text = saved_filter
            try:
                self.query_one("#scan_filter", Input).value = saved_filter
            except Exception:
                pass
        if saved_profile != "Default":
            self._apply_profile(saved_profile.lower())

    def refresh_binaries(self) -> None:
        self._nmap_bin = _find_nmap_binary()
        try:
            log = self.query_one("#nmap_term_log", RichLog)
            log.write(f"\n[dim]Nmap: {self._nmap_bin}[/dim]")
        except Exception:
            pass

    # ── helpers ───────────────────────────────────────────────────────────

    def _active_job_count(self) -> int:
        with self._jobs_lock:
            return sum(1 for j in self._jobs.values() if j.active)

    def _set_ai_actions_enabled(self, enabled: bool) -> None:
        for button_id in ("#btn_ai_to_vulns", "#btn_ai_note", "#btn_ai_send_cmds"):
            try:
                self.query_one(button_id, Button).disabled = not enabled
            except Exception:
                pass

    def _update_stat(self, text: str) -> None:
        self.query_one("#scan_stat", Static).update(text)

    def _set_ai_status(self, message: str, level: str = "info") -> None:
        self.query_one("#scan_ai_stat", StatusBanner).set_status(message, level)

    def _update_summary(self) -> None:
        """Recalculate and refresh the summary stats bar from current_scan_results."""
        results = self._visible_results()
        ips = set()
        ports_open = 0
        services = set()
        for r in results:
            ips.add(r[0])
            ports_open += 1
            if r[3] and r[3] != "unknown":
                services.add(r[3])
        active = self._active_job_count()
        jobs_part = f"  |  [cyan]⏳ {active} scan{'s' if active != 1 else ''} running[/cyan]" if active else ""
        self.query_one("#scan_summary", Static).update(
            f"  [bold white]Hosts:[/bold white] {len(ips)} up  |  "
            f"[bold white]Ports:[/bold white] {ports_open} open  |  "
            f"[bold white]Services:[/bold white] {len(services)} unique"
            f"{jobs_part}"
        )

    def _visible_results(self) -> list[tuple]:
        """Return results filtered by current filter text."""
        if not self._filter_text:
            return self.current_scan_results
        ft = self._filter_text.lower()
        return [
            r for r in self.current_scan_results
            if any(ft in str(field).lower() for field in r)
        ]

    def _repopulate_table(self) -> None:
        """Rebuild the results table (respecting active filter)."""
        tbl = self.query_one("#scan_tbl", DataTable)
        tbl.clear()
        for r in self._visible_results():
            ip, port_str, state = r[0], r[1], r[2]
            service, banner = r[3], r[4]
            os_str = r[5] if len(r) > 5 else ""
            state_style = "bold green" if state == "OPEN" else "yellow"
            tbl.add_row(
                Text(ip, style="bold white"),
                Text(port_str, style="cyan"),
                Text(state, style=state_style),
                _svc_text(service), banner, os_str,
                key=f"SC::{ip}:{port_str}",
            )
        self._update_summary()

    def _update_progress(self, job: _ScanJob) -> None:
        """Refresh inline progress widget and status bar with activity info.

        Debounced: skips UI updates if called within 0.5s of the last one.
        """
        now = _time.monotonic()
        if now - self._last_progress_ts < 0.5:
            return
        self._last_progress_ts = now

        active = self._active_job_count()
        elapsed = datetime.datetime.now() - job.start_time
        elapsed_str = str(elapsed).split(".")[0]

        # Build activity-based display instead of relying on stuck percentage
        parts: list[str] = []
        if job.stage:
            parts.append(f"[bold]{job.stage}[/bold]")
        if job.ports_found:
            parts.append(f"{job.ports_found} port{'s' if job.ports_found != 1 else ''} found")
        if job.progress > 0:
            parts.append(f"{job.progress}%")
        parts.append(f"⏱ {elapsed_str}")
        if job.last_activity:
            parts.append(f"[dim]{job.last_activity}[/dim]")

        stage_str = "  ·  ".join(parts) if parts else "running"
        jobs_note = f" | {active} active" if active > 1 else ""

        progress_display = f"  [cyan]⏳ {job.target}:[/cyan] {stage_str}{jobs_note}"
        self.app.call_from_thread(
            self._set_progress_widget, progress_display,
        )
        self.app.call_from_thread(
            self._update_stat, progress_display,
        )
        self.app.call_from_thread(self._update_summary)

    def _set_progress_widget(self, text: str) -> None:
        """Overwrite the inline progress Static with *text*."""
        w = self.query_one("#scan_progress", Static)
        w.update(text)
        w.display = True

    def _clear_progress_widget(self) -> None:
        """Hide the inline progress Static."""
        w = self.query_one("#scan_progress", Static)
        w.update("")
        w.display = False

    # ── filter input ──────────────────────────────────────────────────────

    def on_input_changed(self, ev: Input.Changed) -> None:
        if ev.input.id == "scan_filter":
            self._filter_text = ev.value.strip()
            # Persist filter
            ws = load_workspace()
            ws["_scanner_filter"] = self._filter_text
            save_workspace(ws)
            self._repopulate_table()

    # ── button dispatch ───────────────────────────────────────────────────

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "btn_scan_start":
            self.start_scan()
        elif bid == "btn_scan_ai":
            self.analyze_scan_ai()
        elif bid == "btn_scan_ai_host":
            self.analyze_scan_ai(focus_selected=True)
        elif bid == "btn_scan_stop":
            self._stop_all_scans()
        elif bid == "btn_scan_hist":
            if self.view_mode == "results":
                self._show_history()
            else:
                self._switch_to_results(clear=False)
        elif bid == "btn_scan_export":
            self._export_results()
        elif bid == "btn_scan_clear":
            self._clear_results()
        elif bid == "btn_scan_addall":
            self._add_all_to_workspace()
        elif bid == "btn_ai_to_vulns":
            self._send_ai_top_host_to_vulns()
        elif bid == "btn_ai_note":
            self._create_ai_recon_note()
        elif bid == "btn_ai_send_cmds":
            self._send_ai_commands_to_console()
        elif bid and bid.startswith("prof_"):
            self._apply_profile(bid[5:])

    def _apply_profile(self, key: str) -> None:
        """Apply a scan profile preset."""
        for name, args in _PROFILES.items():
            if name.lower() == key:
                self.query_one("#scan_ports", Input).value = args
                self._active_profile = name
                # Persist profile
                ws = load_workspace()
                ws["_scanner_profile"] = name
                save_workspace(ws)
                # Update button styles
                for btn_name in _PROFILES:
                    try:
                        btn = self.query_one(f"#prof_{btn_name.lower()}", Button)
                        if btn_name.lower() == key:
                            btn.add_class("tbtn-active")
                        else:
                            btn.remove_class("tbtn-active")
                    except Exception:
                        pass
                self._update_stat(f"  [dim]Profile: {name} — {args}[/dim]")
                break

    def _clear_results(self) -> None:
        """Clear scan results table and summary."""
        self.current_scan_results = []
        self._highlighted_scan_row = {}
        self._last_ai_top_host = ""
        self._last_ai_summary = ""
        self._last_ai_note_name = ""
        self._last_ai_note_content = ""
        self._last_ai_commands = []
        self._last_ai_mode = "scan"
        self.query_one("#scan_tbl", DataTable).clear()
        self._filter_text = ""
        try:
            self.query_one("#scan_filter", Input).value = ""
        except Exception:
            pass
        self.query_one("#scan_ai_log", RichLog).clear()
        self.query_one("#scan_ai_log", RichLog).write("[dim]Ready for recon analysis.[/dim]")
        self._set_ai_status("Awaiting analysis", "info")
        self._set_ai_actions_enabled(False)
        self._update_summary()
        self._update_stat("  [dim]Results cleared.[/dim]")
        self.app.notify("Scan results cleared.", title="Scanner")

    def _export_results(self) -> None:
        """Export current scan results as a markdown report to ~/metashell_scan_report.md."""
        results = self._visible_results()
        if not results:
            self._update_stat("  [yellow]No results to export.[/yellow]")
            return

        lines: list[str] = [
            "# MetaShell Scan Report",
            f"**Generated:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**Profile:** {self._active_profile}",
            "",
            "## Results",
            "",
            "| IP | Port | State | Service | Version/Banner | OS |",
            "|---|---|---|---|---|---|",
        ]
        for r in results:
            os_str = r[5] if len(r) > 5 else ""
            lines.append(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {os_str} |")

        # Unique hosts summary
        hosts = {}
        for r in results:
            hosts.setdefault(r[0], []).append(f"{r[1]} ({r[3]})")
        lines += ["", "## Host Summary", ""]
        for ip, ports in hosts.items():
            os_str = ""
            for r in results:
                if r[0] == ip and len(r) > 5 and r[5]:
                    os_str = f" — {r[5]}"
                    break
            lines.append(f"### {ip}{os_str}")
            for p in ports:
                lines.append(f"- {p}")
            lines.append("")

        report_path = os.path.expanduser("~/metashell_scan_report.md")
        try:
            with open(report_path, "w") as fh:
                fh.write("\n".join(lines))
            self._update_stat(f"  [green]✔ Report exported to {report_path}[/green]")
            self.app.notify(f"Recon report exported to {report_path}", title="Scanner")
        except Exception as exc:
            self._update_stat(f"  [red]Export failed: {exc}[/red]")

    def _add_all_to_workspace(self) -> None:
        """Bulk-add all visible scan results to workspace targets."""
        results = self._visible_results()
        if not results:
            self._update_stat("  [yellow]No results to add.[/yellow]")
            return

        ws = load_workspace()
        tgts = ws.get("targets", [])
        added = 0

        for r in results:
            ip = r[0]
            port = r[1]
            service = r[3]
            existing = None
            for t in tgts:
                if t["ip"] == ip:
                    existing = t
                    break
            if existing:
                if f"Port {port}" not in existing.get("note", ""):
                    existing["note"] = f"{existing.get('note', '')} | Port {port} ({service})".strip(" |")
            else:
                tgts.append({"ip": ip, "note": f"Port {port} ({service})", "status": "Unknown", "role": "—"})
                added += 1

        ws["targets"] = tgts
        save_workspace(ws)
        self._update_stat(
            f"  [green]✔ Added {added} new host{'s' if added != 1 else ''} "
            f"({len(results)} ports) to Workspace.[/green]"
        )
        try:
            from metashell.tabs.workspace import WorkspaceTab
            self.app.query_one(WorkspaceTab).load_targets()
        except Exception:
            pass

    def _stop_all_scans(self) -> None:
        now = _time.monotonic()
        if now - self._last_stop_ts > 3.0:
            self._last_stop_ts = now
            self._update_stat("  [yellow]Press Stop again within 3 s to confirm.[/yellow]")
            return
        self._last_stop_ts = 0.0
        with self._jobs_lock:
            for job in self._jobs.values():
                job.active = False
                if job.process:
                    try:
                        job.process.terminate()
                    except OSError:
                        pass
        self._update_stat("  [yellow]All scans stopped by user.[/yellow]")
        self.app.notify("All running scans were stopped.", title="Scanner", severity="warning")

    # ── history / results view toggle ─────────────────────────────────────

    def _show_history(self) -> None:
        self.view_mode = "history"
        self.query_one("#btn_scan_hist", Button).label = "Back to Scan"
        self.query_one("#scan_tbl", DataTable).display = False

        hist_tbl = self.query_one("#scan_hist_tbl", DataTable)
        hist_tbl.display = True
        hist_tbl.clear()

        scans = load_scans()
        for idx, s in enumerate(reversed(scans)):
            hist_tbl.add_row(
                s.get("time", ""),
                s.get("target", ""),
                s.get("ports", ""),
                str(len(s.get("results", []))),
                key=f"SH::{len(scans) - 1 - idx}",
            )
        self._update_stat("  [dim]Scan history[/dim]")

    def _switch_to_results(self, *, clear: bool = False) -> None:
        self.view_mode = "results"
        self.query_one("#btn_scan_hist", Button).label = "History"
        self.query_one("#scan_hist_tbl", DataTable).display = False

        tbl = self.query_one("#scan_tbl", DataTable)
        tbl.display = True

        if clear:
            self.current_scan_results = []
            tbl.clear()
        else:
            self._repopulate_table()
        self._update_summary()

    def _port_number(self, port_value: str) -> str:
        return port_value.split("/", 1)[0].strip() if "/" in port_value else port_value.strip()

    def _scan_signature(self, results: list[tuple]) -> set[tuple[str, str, str, str, str]]:
        return {
            (
                str(row[0]),
                str(row[1]),
                str(row[3] or ""),
                str(row[4] or ""),
                str(row[5] or "") if len(row) > 5 else "",
            )
            for row in results
        }

    def _rows_for_host(self, host: str, rows: list[tuple] | None = None) -> list[tuple]:
        if not host:
            return []
        source = self._visible_results() if rows is None else rows
        return [row for row in source if host_matches(str(row[0]), host)]

    def _build_previous_scan_delta(
        self,
        results: list[tuple],
        target_hint: str,
    ) -> dict:
        current_hosts = {str(row[0]) for row in results}
        current_signature = self._scan_signature(results)
        scans = list(reversed(load_scans()))

        for past in scans:
            raw_results = past.get("results", [])
            if not raw_results:
                continue
            past_results = [
                tuple(item) if isinstance(item, list) else item
                for item in raw_results
            ]
            past_signature = self._scan_signature(past_results)
            if past_signature == current_signature:
                continue

            past_hosts = {str(row[0]) for row in past_results}
            same_target = host_matches(str(past.get("target", "")).strip(), target_hint)
            if not same_target and not current_hosts.intersection(past_hosts):
                continue

            current_ports = {(str(row[0]), str(row[1])) for row in results}
            past_ports = {(str(row[0]), str(row[1])) for row in past_results}
            new_ports = sorted(current_ports - past_ports)[:12]
            disappeared_ports = sorted(past_ports - current_ports)[:12]

            banner_changes: list[dict[str, str]] = []
            past_lookup = {
                (str(row[0]), str(row[1])): str(row[4] or "")
                for row in past_results
            }
            for row in results:
                key = (str(row[0]), str(row[1]))
                old_banner = past_lookup.get(key, "")
                new_banner = str(row[4] or "")
                if old_banner and new_banner and old_banner != new_banner:
                    banner_changes.append(
                        {
                            "host": key[0],
                            "port": key[1],
                            "before": old_banner,
                            "after": new_banner,
                        }
                    )
                    if len(banner_changes) >= 8:
                        break

            return {
                "time": str(past.get("time", "")),
                "target": str(past.get("target", "")),
                "new_hosts": sorted(current_hosts - past_hosts)[:10],
                "missing_hosts": sorted(past_hosts - current_hosts)[:10],
                "new_ports": [
                    {"host": host, "port": port}
                    for host, port in new_ports
                ],
                "missing_ports": [
                    {"host": host, "port": port}
                    for host, port in disappeared_ports
                ],
                "banner_changes": banner_changes,
            }

        return {}

    def _build_workspace_context(self, hosts: list[str]) -> dict[str, dict]:
        workspace = load_workspace()
        workspace_targets = {
            str(item.get("ip", "")): item
            for item in workspace.get("targets", [])
            if isinstance(item, dict) and item.get("ip")
        }
        vuln_counts: Counter[str] = Counter()
        for finding in load_vulns():
            host = str(finding.get("host", "")).strip()
            if host:
                vuln_counts[host] += 1
        cred_counts: Counter[str] = Counter()
        for cred in load_credentials():
            host = str(cred.get("host", "")).strip()
            if host:
                cred_counts[host] += 1

        data: dict[str, dict] = {}
        for host in hosts:
            target_key = find_matching_host(host, workspace_targets.keys())
            vuln_key = find_matching_host(host, vuln_counts.keys())
            cred_key = find_matching_host(host, cred_counts.keys())
            target = workspace_targets.get(target_key or "", {})
            data[host] = {
                "status": str(target.get("status", "")),
                "role": str(target.get("role", "")),
                "note": str(target.get("note", ""))[:180],
                "vuln_count": int(vuln_counts.get(vuln_key or "", 0)),
                "cred_count": int(cred_counts.get(cred_key or "", 0)),
            }
        return data

    def _build_service_groups(self, hosts: list[dict]) -> list[dict[str, str | int]]:
        grouped: Counter[str] = Counter()
        for host in hosts:
            local_groups = {
                _service_group(str(item.get("service", "")), str(item.get("port", "")))
                for item in host.get("ports", [])
            }
            for group in local_groups:
                grouped[group] += 1
        labels = {
            "web": "Web surfaces",
            "smb": "SMB / file sharing",
            "remote_access": "Remote access",
            "database": "Databases",
            "mail": "Mail services",
            "dns": "DNS / infra",
            "access": "Legacy / access services",
            "other": "Other exposure",
        }
        return [
            {"group": labels.get(group, group.title()), "count": count}
            for group, count in grouped.most_common()
        ]

    def _build_local_sections(self, extra: dict) -> list[tuple[str, list[str]]]:
        sections: list[tuple[str, list[str]]] = []
        priority_hosts = extra.get("priority_hosts", [])
        if priority_hosts:
            lines = []
            for idx, host in enumerate(priority_hosts[:5], start=1):
                lines.append(
                    f"[cyan]{idx}. {host.get('host', '')}[/cyan]  "
                    f"{host.get('role_guess', 'Host')}  "
                    f"[dim]{host.get('open_ports', 0)} port(s), "
                    f"{host.get('vuln_count', 0)} vuln(s), "
                    f"{host.get('cred_count', 0)} cred(s)[/dim]"
                )
                if host.get("priority_reason"):
                    lines.append(f"  {host.get('priority_reason')}")
                next_steps = host.get("next_steps", [])
                if next_steps:
                    lines.append(f"  [dim]Next:[/dim] {next_steps[0]}")
            sections.append(("Priority Hosts", lines))

        service_groups = extra.get("service_groups", [])
        if service_groups:
            lines = [
                f"{item.get('group', 'Other')}: {item.get('count', 0)} host(s)"
                for item in service_groups[:6]
            ]
            sections.append(("Service Groups", lines))

        high_value_ports = extra.get("high_value_ports", [])
        if high_value_ports:
            lines = [
                f"{item.get('host', '')} {item.get('port', '')} - {item.get('reason', '')}"
                for item in high_value_ports[:8]
            ]
            sections.append(("Interesting Ports", lines))

        delta = extra.get("comparison", {})
        if delta:
            lines: list[str] = []
            if delta.get("time"):
                lines.append(f"Compared with scan from {delta.get('time')}")
            if delta.get("new_hosts"):
                lines.append("New hosts: " + ", ".join(delta.get("new_hosts", [])[:6]))
            if delta.get("new_ports"):
                lines.append(
                    "New ports: " + ", ".join(
                        f"{item.get('host', '')}:{item.get('port', '')}"
                        for item in delta.get("new_ports", [])[:6]
                    )
                )
            if delta.get("missing_ports"):
                lines.append(
                    "Missing ports: " + ", ".join(
                        f"{item.get('host', '')}:{item.get('port', '')}"
                        for item in delta.get("missing_ports", [])[:6]
                    )
                )
            if delta.get("banner_changes"):
                lines.append(
                    f"Banner changes detected on {len(delta.get('banner_changes', []))} service(s)"
                )
            if lines:
                sections.append(("Comparison", lines))

        suspicious = extra.get("suspicious_patterns", [])
        if suspicious:
            sections.append(("Suspicion Flags", suspicious[:6]))
        return sections

    def _collect_ai_scan_context(self, *, focus_selected: bool = False) -> tuple[dict, dict]:
        results = self._visible_results()
        focus_host = ""
        if focus_selected:
            focus_host = self._highlighted_scan_row.get("host", "").strip()
            if focus_host:
                results = self._rows_for_host(focus_host, results)

        host_map: dict[str, dict] = {}
        service_counts: Counter[str] = Counter()
        high_value_entries: list[dict[str, str]] = []

        for row in results:
            ip = str(row[0])
            port = str(row[1])
            service = str(row[3] or "unknown")
            banner = str(row[4] or "")
            os_value = str(row[5] or "") if len(row) > 5 else ""
            port_num = self._port_number(port)

            host = host_map.setdefault(
                ip,
                {
                    "host": ip,
                    "open_ports": 0,
                    "ports": [],
                    "services": set(),
                    "banners": [],
                    "os": os_value,
                    "interesting_count": 0,
                    "group_counts": Counter(),
                },
            )
            host["open_ports"] += 1
            host["ports"].append(
                {
                    "port": port,
                    "service": service,
                    "banner": banner,
                }
            )
            host["group_counts"][_service_group(service, port)] += 1
            if service and service != "unknown":
                host["services"].add(service)
                service_counts[service] += 1
            if banner:
                host["banners"].append(banner)
            if os_value and not host["os"]:
                host["os"] = os_value

            reason = _HIGH_VALUE_PORTS.get(port_num)
            if reason:
                host["interesting_count"] += 1
                high_value_entries.append(
                    {
                        "host": ip,
                        "port": port,
                        "service": service,
                        "reason": reason,
                    }
                )

        workspace_context = self._build_workspace_context(list(host_map.keys()))
        hosts: list[dict] = []
        for item in host_map.values():
            item["services"] = sorted(item["services"])
            item["banners"] = item["banners"][:4]
            item["ports"] = item["ports"][:10]
            item["group_counts"] = dict(item["group_counts"])
            context = workspace_context.get(str(item["host"]), {})
            item["workspace_status"] = context.get("status", "")
            item["workspace_role"] = context.get("role", "")
            item["workspace_note"] = context.get("note", "")
            item["vuln_count"] = int(context.get("vuln_count", 0))
            item["cred_count"] = int(context.get("cred_count", 0))
            item["role_guess"], item["priority_reason"] = _guess_host_role(
                item["services"],
                str(item.get("os", "")),
                item["ports"],
            )
            item["tech_stack"] = _infer_tech_stack(item["services"], item["banners"])
            next_steps, commands = _build_local_followup(item)
            item["next_steps"] = next_steps
            item["suggested_commands"] = commands
            item["score"] = (
                int(item["open_ports"])
                + int(item["interesting_count"]) * 2
                + len(item["services"])
                + int(item["vuln_count"]) * 2
                + int(item["cred_count"])
            )
            hosts.append(item)

        hosts.sort(key=lambda item: (-int(item["score"]), -int(item["open_ports"]), str(item["host"])))
        top_services = [
            {"service": service, "count": count}
            for service, count in service_counts.most_common(8)
        ]
        priority_host = hosts[0] if hosts else {}
        comparison = self._build_previous_scan_delta(
            results,
            self.query_one("#scan_target", Input).value.strip(),
        )
        suspicious_patterns: list[str] = []
        for host in hosts[:8]:
            groups = host.get("group_counts", {})
            if groups.get("web", 0) and groups.get("database", 0):
                suspicious_patterns.append(
                    f"{host.get('host', '')}: web and database surfaces are exposed together."
                )
            if groups.get("remote_access", 0) and groups.get("smb", 0):
                suspicious_patterns.append(
                    f"{host.get('host', '')}: remote access and SMB exposure suggest a strong lateral-movement target."
                )
            if groups.get("access", 0):
                suspicious_patterns.append(
                    f"{host.get('host', '')}: legacy access service detected; validate weak auth quickly."
                )
            if len(suspicious_patterns) >= 8:
                break

        selection = {
            "target": self.query_one("#scan_target", Input).value.strip(),
            "args": self.query_one("#scan_ports", Input).value.strip(),
            "profile": self._active_profile,
            "filter": self._filter_text,
            "analysis_mode": "selected_host" if focus_host else "scan",
        }
        if self._highlighted_scan_row:
            selection["highlighted_host"] = self._highlighted_scan_row.get("host", "")
            selection["highlighted_port"] = self._highlighted_scan_row.get("port", "")
            selection["highlighted_service"] = self._highlighted_scan_row.get("service", "")
        if focus_host:
            selection["focus_host"] = focus_host

        extra = {
            "result_count": len(results),
            "host_count": len(hosts),
            "hosts": hosts[:12],
            "priority_hosts": hosts[:5],
            "priority_host": priority_host,
            "top_services": top_services,
            "high_value_ports": high_value_entries[:16],
            "service_groups": self._build_service_groups(hosts),
            "comparison": comparison,
            "suspicious_patterns": suspicious_patterns,
            "focus_host": focus_host,
        }
        return selection, extra

    def _extract_ai_top_host(self, response, extra: dict) -> str:
        for recommendation in getattr(response, "recommendations", []):
            host = recommendation.metadata.get("host") if recommendation.metadata else None
            if host:
                return str(host)
        priority = extra.get("priority_host", {})
        if isinstance(priority, dict):
            return str(priority.get("host", ""))
        return ""

    def _render_ai_fallback(self, extra: dict) -> None:
        log = self.query_one("#scan_ai_log", RichLog)
        for title, lines in self._build_local_sections(extra):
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
        for host in extra.get("priority_hosts", [])[:3]:
            for command in host.get("suggested_commands", []):
                if command and command not in commands:
                    commands.append(command)
        return commands[:8]

    def _build_ai_note_content(self, extra: dict) -> str:
        lines = [
            f"# {self._last_ai_note_name or 'AI Recon Summary'}",
            "",
            f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            f"Mode: {'Selected host' if self._last_ai_mode == 'selected_host' else 'Full scan'}",
            "",
        ]
        if self._last_ai_summary:
            lines.extend(["## Summary", "", self._last_ai_summary, ""])
        for title, section_lines in self._build_local_sections(extra):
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

    def _prepare_ai_analysis(self, mode_label: str) -> None:
        self._last_ai_top_host = ""
        self._last_ai_summary = ""
        self._last_ai_note_name = ""
        self._last_ai_note_content = ""
        self._last_ai_commands = []
        self._set_ai_actions_enabled(False)
        log = self.query_one("#scan_ai_log", RichLog)
        log.clear()
        log.write(f"[dim]Analyzing {mode_label}...[/dim]")
        self._set_ai_status(f"Analyzing {mode_label}", "info")
        self.query_one("#scan_right_tabs", TabbedContent).active = "tab_nmap_ai"

    def _render_ai_response(self, response, extra: dict) -> None:
        log = self.query_one("#scan_ai_log", RichLog)
        log.clear()
        self.query_one("#scan_right_tabs", TabbedContent).active = "tab_nmap_ai"

        if not response.ok:
            log.write("[bold red]AI analysis failed[/bold red]\n")
            if response.error:
                log.write(f"[dim]{response.error}[/dim]")
            self._render_ai_fallback(extra)
            self._set_ai_status("AI analysis failed", "error")
            self._set_ai_actions_enabled(False)
            self.app.notify(
                response.error or "Scanner AI analysis failed.",
                title="Scanner AI",
                severity="warning",
            )
            return

        summary = (response.summary or "").strip()
        top_host = self._extract_ai_top_host(response, extra)
        self._last_ai_top_host = top_host
        self._last_ai_summary = summary
        self._last_ai_commands = self._collect_ai_commands(response, extra)
        target_label = top_host or str(extra.get("priority_host", {}).get("host", "") or "top recon target")
        self._last_ai_note_name = f"AI Recon - {target_label}"

        if summary:
            log.write("[bold white]Summary[/bold white]")
            log.write(summary)
        else:
            log.write("[bold white]Summary[/bold white]")
            log.write("[dim]The AI returned no summary text. Showing local highlights instead.[/dim]")

        if top_host:
            log.write(f"\n[bold yellow]Priority Host[/bold yellow]\n  [white]{top_host}[/white]")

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
        self._set_ai_actions_enabled(bool(top_host or summary or self._last_ai_commands))
        self._set_ai_status(
            f"Analysis ready for {extra.get('host_count', 0)} host(s)",
            "success",
        )
        self.app.notify(
            f"Recon AI analysis ready for {extra.get('host_count', 0)} host(s).",
            title="Scanner AI",
        )

    @work(thread=True)
    def analyze_scan_ai(self, focus_selected: bool = False) -> None:
        results = self._visible_results()
        if not results:
            self.app.call_from_thread(
                self._set_ai_status,
                "No scan results available",
                "warning",
            )
            self.app.call_from_thread(
                self.app.notify,
                "Run or load a scan before using Scanner AI.",
                title="Scanner AI",
                severity="warning",
            )
            return

        if focus_selected and not self._highlighted_scan_row.get("host"):
            self.app.call_from_thread(
                self._set_ai_status,
                "Highlight a host row first for focused analysis",
                "warning",
            )
            self.app.call_from_thread(
                self.app.notify,
                "Highlight a Scanner row before running host-focused AI analysis.",
                title="Scanner AI",
                severity="warning",
            )
            return

        selection, extra = self._collect_ai_scan_context(focus_selected=focus_selected)
        self._last_ai_mode = "selected_host" if focus_selected else "scan"
        mode_label = (
            f"host {selection.get('focus_host', '')}"
            if focus_selected and selection.get("focus_host")
            else "current recon results"
        )
        self.app.call_from_thread(self._prepare_ai_analysis, mode_label)
        response = self.app.ai.run(
            feature="Scanner AI Recon Analyzer",
            tab_name="Scanner",
            goal=(
                "Summarize the current recon results, prioritize hosts, compare them with earlier scans when possible, "
                "highlight unusual or high-value services, infer likely technologies and host roles, and recommend the "
                "next recon or vulnerability steps per host."
            ),
            selection=selection,
            extra=extra,
            constraints=[
                "Prioritize actionable reconnaissance follow-up over generic explanations.",
                "Call out the host that should move to vulnerability analysis first.",
                "Use the workspace, vuln, credential, and scan-delta context when ranking hosts.",
                "Give brief per-host next steps instead of one generic list.",
                "Only suggest commands when they are practical and low-noise.",
                "Do not assume exploitation has already happened.",
            ],
        )
        self.app.call_from_thread(self._render_ai_response, response, extra)

    def _send_ai_top_host_to_vulns(self) -> None:
        host = self._last_ai_top_host.strip()
        if not host:
            self._set_ai_status("No AI-prioritized host available", "warning")
            return

        try:
            from metashell.tabs.vulns import VulnScannerTab

            vuln_tab = self.app.query_one(VulnScannerTab)
            host_results = self._rows_for_host(host)
            if host_results:
                vuln_tab.suggest_from_scan(host_results)
            else:
                vuln_tab.query_one("#vs_target", Input).value = host
            self.app.action_tab_vulns()
            self._set_ai_status(f"Sent {host} to Vulns", "success")
            self.app.notify(
                f"{host} was pushed to vulnerability analysis.",
                title="Scanner AI",
            )
        except Exception as exc:
            self._set_ai_status(f"Unable to open Vulns for {host}", "error")
            self.app.notify(
                f"Could not push {host} to Vulns: {exc}",
                title="Scanner AI",
                severity="error",
            )

    def _create_ai_recon_note(self) -> None:
        if not (self._last_ai_summary or self._last_ai_top_host or self._last_ai_note_content):
            self._set_ai_status("No AI analysis available for note creation", "warning")
            return

        try:
            from metashell.tabs.notes import NotesTab

            notes_tab = self.app.query_one(NotesTab)
            notes_tab.programmatic_create(
                self._last_ai_note_name or "AI Recon Summary",
                self._last_ai_note_content or self._build_ai_note_content({}),
            )
            self._set_ai_status("AI recon note created", "success")
            self.app.notify(
                "Created a recon note from the latest Scanner AI analysis.",
                title="Scanner AI",
            )
        except Exception as exc:
            self._set_ai_status("Failed to create AI recon note", "error")
            self.app.notify(
                f"Could not create AI recon note: {exc}",
                title="Scanner AI",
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
                "Sent AI recon commands to the Console tab.",
                title="Scanner AI",
            )

        self.app.confirm(
            "Send AI Commands",
            "Review the suggested recon commands before injection:\n\n" + preview,
            _confirm_send,
            confirm_label="Send",
        )

    # ── scan execution ────────────────────────────────────────────────────

    @work(thread=True)
    def start_scan(self) -> None:
        target_str = self.query_one("#scan_target", Input).value.strip()
        args_str = self.query_one("#scan_ports", Input).value.strip()

        err = validate_scan_target(target_str)
        if err:
            self.app.call_from_thread(self._update_stat, f"  [red]{err}[/red]")
            return
        err = validate_nmap_args(args_str)
        if err:
            self.app.call_from_thread(self._update_stat, f"  [red]{err}[/red]")
            return
        try:
            parsed_args = shlex.split(args_str)
        except ValueError as exc:
            self.app.call_from_thread(
                self._update_stat, f"  [red]Invalid Nmap arguments: {exc}[/red]"
            )
            return

        job_id = uuid.uuid4().hex[:8]
        job = _ScanJob(job_id, target_str, args_str)
        with self._jobs_lock:
            self._jobs[job_id] = job
        self.app.call_from_thread(
            self.app.notify,
            f"Starting Nmap against {target_str}.",
            title="Scanner",
        )

        is_first = self._active_job_count() <= 1
        if is_first:
            self.app.call_from_thread(self._switch_to_results, clear=True)

        log = self.query_one("#nmap_term_log", RichLog)
        if is_first:
            self.app.call_from_thread(log.clear)

        self.app.call_from_thread(
            self._update_stat, f"  [cyan]Starting Nmap against {target_str}...[/cyan]"
        )

        temp_xml_path = ""
        try:
            with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
                temp_xml_path = tmp.name
            job.xml_path = temp_xml_path

            args_list = list(parsed_args)
            # Inject --stats-every for progress tracking on long scans
            if "--stats-every" not in args_str:
                args_list += ["--stats-every", "3s"]

            cmd = [self._nmap_bin] + args_list + ["-oX", temp_xml_path, target_str]

            multi = self._active_job_count() > 1
            tag = f"[dim][{target_str}][/dim] " if multi else ""
            self.app.call_from_thread(log.write, f"{tag}[dim]$ {' '.join(cmd)}[/dim]\n")

            job.process = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )

            for line in iter(job.process.stdout.readline, ""):
                if not job.active:
                    job.process.terminate()
                    break

                stripped = line.rstrip()

                # ── classify the line ──────────────────────────
                is_noise = False

                # 1. Percentage ("About X% done") — rare, just capture
                m_pct = _PROGRESS_RE.search(stripped)
                if m_pct:
                    job.progress = int(float(m_pct.group(1)))
                    is_noise = True

                # 2. Phase transition ("Initiating ...", "Completed ...")
                m_ph = _PHASE_RE.search(stripped)
                if m_ph:
                    job.stage = m_ph.group(2).strip()
                    job.last_activity = stripped[:60]

                # 3. Port discovery ("Discovered open port ...")
                m_disc = _DISC_RE.search(stripped)
                if m_disc:
                    job.ports_found += 1
                    job.last_activity = f"found {m_disc.group(1)}"

                # 4. NSE script activity — track as activity
                if _NSE_RE.match(stripped):
                    job.last_activity = stripped[:60]

                # 5. Timing stage line ("... Timing:")
                m_stg = _STAGE_RE.search(stripped)
                if m_stg and not m_ph:
                    job.stage = m_stg.group(1)

                # 6. Repetitive stats noise — suppress from log
                if not is_noise and _NOISE_RE.search(stripped):
                    is_noise = True

                # Always refresh the progress widget on any tracked change
                if is_noise or m_ph or m_disc or _NSE_RE.match(stripped):
                    self._update_progress(job)

                # Only append non-noise lines to the terminal log
                if not is_noise:
                    self.app.call_from_thread(log.write, f"{tag}{stripped}")

            job.process.wait()

            # Clear inline progress widget now that scanning is done
            self.app.call_from_thread(self._clear_progress_widget)

            if job.active:
                # Parse XML in worker thread (no UI calls), then display on UI thread
                results, hosts_up, hosts_down, os_info = self._parse_nmap_xml(temp_xml_path)
                self.app.call_from_thread(
                    self._display_results, results, hosts_up, hosts_down,
                    os_info, target_str, args_str, job_id,
                )
        except FileNotFoundError:
            self.app.call_from_thread(
                log.write,
                f"\n[bold red]Error: nmap not found at '{self._nmap_bin}'. "
                "Install via: brew install nmap[/bold red]",
            )
            self.app.call_from_thread(self._update_stat, "  [red]Failed to start Nmap.[/red]")
            self.app.call_from_thread(
                self.app.notify,
                "Nmap binary not found. Scanner could not start.",
                title="Scanner",
                severity="error",
            )
        except Exception as exc:
            self.app.call_from_thread(
                log.write, f"\n[bold red]Execution Error: {exc}[/bold red]",
            )
            self.app.call_from_thread(
                self.app.notify,
                f"Scan failed: {exc}",
                title="Scanner",
                severity="error",
            )
        finally:
            job.active = False
            job.process = None
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
            if temp_xml_path and os.path.exists(temp_xml_path):
                try:
                    os.remove(temp_xml_path)
                except OSError:
                    pass

    # ── XML parsing (defusedxml, runs in worker thread) ───────────────────

    def _parse_nmap_xml(
        self, xml_path: str,
    ) -> tuple[list[tuple], int, int, dict[str, str]]:
        """Parse nmap XML. Returns (rows, hosts_up, hosts_down, os_detections).

        Pure computation — no UI calls. Safe for worker threads.
        """
        tree = SafeET.parse(xml_path)
        root = tree.getroot()

        results: list[tuple] = []
        hosts_up = 0
        hosts_down = 0
        os_detections: dict[str, str] = {}

        for host in root.findall("host"):
            # Host status
            status_el = host.find("status")
            host_state = (
                status_el.get("state", "unknown") if status_el is not None else "unknown"
            )
            if host_state != "up":
                hosts_down += 1
                continue
            hosts_up += 1

            # Prefer IPv4/IPv6 address
            ip = "Unknown"
            for addr_el in host.findall("address"):
                if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                    ip = addr_el.get("addr", "Unknown")
                    break
            if ip == "Unknown":
                first = host.find("address")
                if first is not None:
                    ip = first.get("addr", "Unknown")

            # OS detection — take highest-accuracy match
            os_str = ""
            os_el = host.find("os")
            if os_el is not None:
                for osmatch in os_el.findall("osmatch"):
                    name = osmatch.get("name", "")
                    acc = osmatch.get("accuracy", "")
                    os_str = f"{name} ({acc}%)" if acc else name
                    os_detections[ip] = os_str
                    break

            # Ports
            ports_el = host.find("ports")
            if ports_el is None:
                continue
            for port_el in ports_el.findall("port"):
                st_el = port_el.find("state")
                state = st_el.get("state", "unknown") if st_el is not None else "unknown"
                if state != "open":
                    continue

                portid = port_el.get("portid", "?")
                protocol = port_el.get("protocol", "?")
                port_str = f"{portid}/{protocol}"

                svc = port_el.find("service")
                if svc is not None:
                    service = svc.get("name", "unknown")
                    product = svc.get("product", "")
                    version = svc.get("version", "")
                    extra = svc.get("extrainfo", "")
                else:
                    service, product, version, extra = "unknown", "", "", ""

                banner_parts = [
                    p for p in [product, version, f"({extra})" if extra else ""] if p
                ]
                banner = " ".join(banner_parts)

                results.append((ip, port_str, state.upper(), service, banner, os_str))

        return results, hosts_up, hosts_down, os_detections

    # ── display parsed results (UI thread) ────────────────────────────────

    def _display_results(
        self,
        results: list[tuple],
        hosts_up: int,
        hosts_down: int,
        os_detections: dict[str, str],
        target_str: str,
        args_str: str,
        job_id: str,
    ) -> None:
        tbl = self.query_one("#scan_tbl", DataTable)
        found = 0

        for r in results:
            self.current_scan_results.append(r)
            ip, port_str, state = r[0], r[1], r[2]
            service, banner = r[3], r[4]
            os_str = r[5] if len(r) > 5 else ""
            state_style = "bold green" if state == "OPEN" else "yellow"
            tbl.add_row(
                Text(ip, style="bold white"),
                Text(port_str, style="cyan"),
                Text(state, style=state_style),
                _svc_text(service), banner, os_str,
                key=f"SC::{ip}:{port_str}:{job_id}",
            )
            found += 1

        # Build summary
        parts = [f"{found} open port{'s' if found != 1 else ''}"]
        if hosts_up:
            parts.append(f"{hosts_up} host{'s' if hosts_up != 1 else ''} up")
        if hosts_down:
            parts.append(f"{hosts_down} down")
        if os_detections:
            parts.append(f"{len(os_detections)} OS detected")

        remaining = self._active_job_count()
        jobs_note = (
            f" | {remaining} scan{'s' if remaining != 1 else ''} still running"
            if remaining > 0 else ""
        )
        self._update_stat(
            f"  [green]✔ {', '.join(parts)}{jobs_note}[/green]"
        )
        self.app.notify(
            f"Recon complete for {target_str}: {', '.join(parts)}.",
            title="Scanner",
        )
        self._update_summary()

        # Log OS detections to terminal
        if os_detections:
            log = self.query_one("#nmap_term_log", RichLog)
            log.write("\n[bold magenta]── OS Detection ──[/bold magenta]")
            for ip, os_info in os_detections.items():
                log.write(f"  [white]{ip}[/white]: [cyan]{os_info}[/cyan]")

        # Persist this scan's results
        scan_data = {
            "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "target": target_str,
            "ports": args_str,
            "results": [list(r) for r in results],
        }
        scans = load_scans()
        scans.append(scan_data)
        save_scans(scans)

        # Auto-suggest vuln scan to VulnScannerTab
        if results:
            try:
                from metashell.tabs.vulns import VulnScannerTab
                vuln_tab = self.app.query_one(VulnScannerTab)
                vuln_tab.suggest_from_scan(results)
            except Exception:
                pass

    # ── row events ────────────────────────────────────────────────────────

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        if ev.control.id == "scan_hist_tbl":
            return
        try:
            row = self.query_one("#scan_tbl", DataTable).get_row(ev.row_key)
            ip_val = row[0].plain if hasattr(row[0], "plain") else str(row[0])
            port_val = row[1].plain if hasattr(row[1], "plain") else str(row[1])
            state_val = row[2].plain if hasattr(row[2], "plain") else str(row[2])
            service = row[3].plain if hasattr(row[3], "plain") else str(row[3])
            banner = row[4].plain if hasattr(row[4], "plain") else str(row[4])
            os_val = row[5].plain if hasattr(row[5], "plain") else str(row[5]) if len(row) > 5 else ""
            self._highlighted_scan_row = {
                "host": ip_val,
                "port": port_val,
                "service": service,
                "os": os_val,
            }

            # Populate Port Detail pane
            detail = self.query_one("#port_detail_log", RichLog)
            detail.clear()
            detail.write(f"\n [bold white]── Port Detail ──[/bold white]\n")
            detail.write(f"  [bold]Host:[/bold]     {ip_val}")
            detail.write(f"  [bold]Port:[/bold]     {port_val}")
            detail.write(f"  [bold]State:[/bold]    [green]{state_val}[/green]")
            svc_colour = _SVC_COLOURS.get(service, "#aaaaaa")
            detail.write(f"  [bold]Service:[/bold]  [{svc_colour}]{service}[/]")
            if banner:
                detail.write(f"  [bold]Banner:[/bold]   {banner}")
            if os_val:
                detail.write(f"  [bold]OS:[/bold]       [cyan]{os_val}[/cyan]")

            # Common port info hints
            port_num = port_val.split("/")[0] if "/" in port_val else port_val
            hints = _port_hints(port_num, service)
            if hints:
                detail.write(f"\n [bold yellow]💡 Quick Notes:[/bold yellow]")
                for hint in hints:
                    detail.write(f"  [dim]• {hint}[/dim]")

            # Trigger MSF suggestion search
            if service == "unknown" and not banner:
                sug_log = self.query_one("#scan_sug_log", RichLog)
                sug_log.clear()
                sug_log.write("[dim]Unknown service. No suggestions available.[/dim]")
                return

            query = banner if banner else service
            if self._suggest_timer is not None:
                self._suggest_timer.stop()
            self._suggest_timer = self.set_timer(0.4, lambda: self._start_suggest_worker(query))
        except Exception:
            pass

    def _start_suggest_worker(self, query: str) -> None:
        if not self.app.msf.connected:
            sug_log = self.query_one("#scan_sug_log", RichLog)
            sug_log.clear()
            sug_log.write("\n[yellow]MSF offline[/yellow]\n")
            return
        sug_log = self.query_one("#scan_sug_log", RichLog)
        sug_log.clear()
        sug_log.write(f"\n[dim] Searching MSF for '{query}'...[/dim]\n")
        self._suggest_worker(query)

    @work(thread=True)
    def _suggest_worker(self, query: str) -> None:
        search_term = query.split()[0] if len(query.split()) > 2 else query
        results = self.app.msf.search_modules(search_term)
        self.app.call_from_thread(self._render_suggestions, search_term, results)

    def _render_suggestions(self, query: str, results: list) -> None:
        log = self.query_one("#scan_sug_log", RichLog)
        log.clear()
        if not results:
            log.write(f"\n[red]  No modules found for '{query}'.[/red]")
            return
        log.write(
            f"\n [bold green]Found {len(results)} matching modules for '{query}':[/bold green]\n"
            f" [dim]{'─' * 50}[/dim]\n"
        )
        for m in results[:15]:
            rank = m[3] if m[3] else "normal"
            rank_color = "green" if rank in ["excellent", "great"] else "yellow"
            log.write(f" [{rank_color}][{rank}][/] [white]{m[0]}/{m[1]}[/]\n")
        if len(results) > 15:
            log.write(f"\n [dim]...and {len(results) - 15} more. Go to the Modules tab to search the full list.[/dim]\n")

    def on_data_table_row_selected(self, ev: DataTable.RowSelected) -> None:
        if ev.control.id == "scan_hist_tbl":
            key = str(ev.row_key.value)
            if key.startswith("SH::"):
                idx = int(key[4:])
                scans = load_scans()
                if 0 <= idx < len(scans):
                    past_scan = scans[idx]
                    self.query_one("#scan_target", Input).value = past_scan.get("target", "")
                    self.query_one("#scan_ports", Input).value = past_scan.get("ports", "")
                    self.current_scan_results = past_scan.get("results", [])
                    self._switch_to_results(clear=False)
                    self._update_stat(
                        f"  [green]✔ Loaded previous scan from {past_scan.get('time', '')}[/green]"
                    )
            return

        try:
            row = self.query_one("#scan_tbl", DataTable).get_row(ev.row_key)
            ip = row[0].plain if hasattr(row[0], "plain") else str(row[0])
            port = row[1].plain if hasattr(row[1], "plain") else str(row[1])
            service = row[3].plain if hasattr(row[3], "plain") else str(row[3])

            ws = load_workspace()
            tgts = ws.get("targets", [])
            exists = False
            for t in tgts:
                if t["ip"] == ip:
                    exists = True
                    if f"Port {port}" not in t.get("note", ""):
                        t["note"] = f"{t.get('note', '')} | Port {port} ({service})".strip(" |")
                    break
            if not exists:
                tgts.append({"ip": ip, "note": f"Port {port} ({service})", "status": "Unknown", "role": "—"})

            ws["targets"] = tgts
            save_workspace(ws)
            self._update_stat(f"  [green]✔ Added {ip}:{port} to Workspace Targets![/green]")

            try:
                from metashell.tabs.workspace import WorkspaceTab
                self.app.query_one(WorkspaceTab).load_targets()
            except Exception:
                pass
        except Exception as exc:
            self._update_stat(f"  [red]Error adding to workspace: {exc}[/red]")
