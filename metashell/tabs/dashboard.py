"""Overview dashboard tab with live engagement stats and operator actions."""

from __future__ import annotations

import datetime
from collections import defaultdict

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, RichLog

from metashell.msf_client import MsfClient
from metashell.health import build_health_snapshot
from metashell.persistence import (
    load_credentials,
    load_exploits,
    load_history,
    load_notes_store,
    load_scans,
    load_vulns,
    load_workspace,
)
from metashell.ui import ActionGrid, EmptyState, MetricCard, SectionHeader, StatusBanner

_STATUS_COLOURS = {
    "Unknown": "white",
    "Alive": "green",
    "Vulnerable": "yellow",
    "Exploited": "red",
}

_ACTIVITY_COLOURS = {
    "CMD": "cyan",
    "SCAN": "green",
    "VULN": "yellow",
    "XPLT": "magenta",
}


def _parse_time(value: str) -> datetime.datetime:
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return datetime.datetime.min


def _short(text: str, limit: int = 64) -> str:
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


class DashboardTab(Vertical):
    DEFAULT_CSS = (
        "DashboardTab { height: 1fr; width: 1fr; } "
        "DashboardTab #dash_metrics { height: auto; padding: 1 0 0 0; } "
        "DashboardTab #dash_stage { height: 1fr; padding: 1 0 0 0; } "
        "DashboardTab #dash_primary { width: 47%; height: 1fr; border-right: solid #1e1e1e; padding-right: 1; } "
        "DashboardTab #dash_secondary { width: 53%; height: 1fr; padding-left: 1; } "
        "DashboardTab #dash_activity_wrap { height: 1fr; } "
        "DashboardTab #dash_activity_tbl { height: 1fr; } "
        "DashboardTab #dash_targets_tbl { height: 1fr; } "
        "DashboardTab #dash_targets_wrap { height: 1fr; } "
        "DashboardTab #dash_secondary_top { height: 1fr; } "
        "DashboardTab #dash_targets_panel { width: 48%; height: 1fr; border-right: solid #1e1e1e; padding-right: 1; } "
        "DashboardTab #dash_jobs_panel { width: 52%; height: 1fr; padding-left: 1; } "
        "DashboardTab #dash_jobs_log { height: 1fr; } "
        "DashboardTab #dash_overview_panel { height: 1fr; padding-top: 1; } "
        "DashboardTab #dash_overview { height: 1fr; } "
    )

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf

    def compose(self) -> ComposeResult:
        yield SectionHeader(
            "Dashboard",
            Button("Refresh", id="dash_refresh", variant="primary"),
            subtitle="Operations cockpit for live Metasploit status, recon posture, and next actions.",
        )
        yield StatusBanner("", id="dash_pulse")
        yield Horizontal(
            MetricCard("MSF Link", id="dash_metric_msf"),
            MetricCard("Workspace", id="dash_metric_workspace"),
            MetricCard("Sessions", id="dash_metric_sessions"),
            MetricCard("Jobs", id="dash_metric_jobs"),
            MetricCard("Critical Findings", id="dash_metric_findings"),
            id="dash_metrics",
        )
        with Horizontal(id="dash_stage"):
            with Vertical(id="dash_primary"):
                yield SectionHeader(
                    "Next Actions",
                    Button("Focus Main", id="dash_focus", variant="default"),
                    subtitle="Jump into the next phase without hunting through tabs.",
                )
                yield ActionGrid(
                    [
                        ("Open Console", "dash_console_action", "", "success"),
                        ("Resume Sessions", "dash_sessions_action", "", "primary"),
                        ("Start Recon", "dash_scanner_action", "", "primary"),
                        ("Review Findings", "dash_vulns_action", "", "warning"),
                        ("Launch Handler", "dash_listeners_action", "", "default"),
                        ("Open Workspace", "dash_workspace_action", "", "default"),
                    ],
                    columns=2,
                    id="dash_actions",
                )
                yield SectionHeader(
                    "Recent Activity",
                    subtitle="Latest commands, scans, findings, and exploit attempts.",
                )
                with Vertical(id="dash_activity_wrap"):
                    yield DataTable(id="dash_activity_tbl", cursor_type="row")
                    yield EmptyState(
                        "No recent activity yet",
                        "",
                        "Open Console",
                        "dash_console_empty",
                        id="dash_activity_empty",
                    )
            with Vertical(id="dash_secondary"):
                with Horizontal(id="dash_secondary_top"):
                    with Vertical(id="dash_targets_panel"):
                        yield SectionHeader(
                            "Hot Targets",
                            Button("Workspace", id="dash_workspace_jump", variant="primary"),
                            subtitle="Hosts with the highest immediate pentest value.",
                        )
                        with Vertical(id="dash_targets_wrap"):
                            yield DataTable(id="dash_targets_tbl", cursor_type="row")
                            yield EmptyState(
                                "No high-signal targets yet",
                                "",
                                "Open Workspace",
                                "dash_workspace_empty",
                                id="dash_targets_empty",
                            )
                    with Vertical(id="dash_jobs_panel"):
                        yield SectionHeader(
                            "Exploit + Job Status",
                            Button("AutoExp", id="dash_autoexp_jump", variant="default"),
                            subtitle="Running jobs, exploit outcomes, and saved attack posture.",
                        )
                        yield RichLog(id="dash_jobs_log", highlight=True, markup=True, wrap=True)
                with Vertical(id="dash_overview_panel"):
                    yield SectionHeader(
                        "Engagement Snapshot",
                        Button("Notes", id="dash_notes_jump", variant="default"),
                        subtitle="Workspace context, recon posture, and recommended next steps.",
                    )
                    yield RichLog(id="dash_overview", highlight=True, markup=True, wrap=True)
        yield StatusBanner("", id="dash_stat")

    def on_mount(self) -> None:
        self.query_one("#dash_targets_tbl", DataTable).add_columns("Host", "Status", "Role", "Ports")
        self.query_one("#dash_activity_tbl", DataTable).add_columns("Time", "Type", "Summary")
        self.refresh_dashboard()
        self.set_interval(5.0, self.refresh_dashboard)

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id or ""
        routes = {
            "dash_refresh": self.refresh_dashboard,
            "dash_focus": self.app.action_focus_primary_action,
            "dash_console_action": self.app.action_tab_console,
            "dash_console_empty": self.app.action_tab_console,
            "dash_sessions_action": self.app.action_tab_sessions,
            "dash_scanner_action": self.app.action_tab_scanner,
            "dash_vulns_action": self.app.action_tab_vulns,
            "dash_listeners_action": self.app.action_tab_listeners,
            "dash_workspace_action": self.app.action_tab_workspace,
            "dash_workspace_jump": self.app.action_tab_workspace,
            "dash_workspace_empty": self.app.action_tab_workspace,
            "dash_notes_jump": self.app.action_tab_notes,
            "dash_autoexp_jump": self.app.action_tab_autoexploit,
        }
        handler = routes.get(bid)
        if handler:
            handler()

    def refresh_dashboard(self) -> None:
        workspace = load_workspace()
        targets = workspace.get("targets", [])
        scans = load_scans()
        vulns = load_vulns()
        notes_store = load_notes_store()
        creds = load_credentials()
        exploits = load_exploits()
        history = load_history()

        sessions = self.msf.get_sessions()
        msf_status = self.msf.status()
        status_state = (
            "success" if msf_status == "LIVE"
            else "warning" if msf_status in ("BOOTING", "RECONNECTING")
            else "error"
        )
        try:
            jobs_count = len(self.msf.client.jobs.list) if self.msf.connected else 0
        except Exception:
            jobs_count = 0

        target_counts = {"Unknown": 0, "Alive": 0, "Vulnerable": 0, "Exploited": 0}
        for target in targets:
            target_counts[target.get("status", "Unknown")] = (
                target_counts.get(target.get("status", "Unknown"), 0) + 1
            )

        vuln_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in vulns:
            vuln_counts[finding.get("severity", "info")] = (
                vuln_counts.get(finding.get("severity", "info"), 0) + 1
            )

        notes = notes_store.get("notes", [])
        folders = len(notes_store.get("folders", []))
        pinned_notes = sum(1 for note in notes if note.get("pinned"))

        known_ports: dict[str, set[str]] = defaultdict(set)
        for scan in scans:
            for result in scan.get("results", []):
                if isinstance(result, (list, tuple)) and len(result) >= 2:
                    host = str(result[0])
                    port = str(result[1])
                    state = str(result[2]).upper() if len(result) > 2 else "OPEN"
                    if state == "OPEN":
                        known_ports[host].add(port)

        exploit_counts = {"pending": 0, "queued": 0, "running": 0, "success": 0, "failed": 0}
        for match in exploits:
            status = match.get("status", "pending")
            exploit_counts[status] = exploit_counts.get(status, 0) + 1

        self.query_one("#dash_metric_msf", MetricCard).update_metric(
            value=msf_status,
            detail=f"{self.msf.status().lower()} · {self.msf.connected and 'rpc ready' or 'local mode'}",
            state=status_state,
        )
        self.query_one("#dash_metric_workspace", MetricCard).update_metric(
            value=workspace.get("name", "default"),
            detail=_short(workspace.get("client", "") or "client not set", 28),
            state="info",
        )
        self.query_one("#dash_metric_sessions", MetricCard).update_metric(
            value=str(len(sessions)),
            detail="active shells / meterpreters",
            state="success" if sessions else "default",
        )
        self.query_one("#dash_metric_jobs", MetricCard).update_metric(
            value=str(jobs_count),
            detail=f"{exploit_counts['running']} exploit task(s) running",
            state="warning" if jobs_count else "default",
        )
        findings_state = "error" if vuln_counts["critical"] else "warning" if vuln_counts["high"] else "default"
        self.query_one("#dash_metric_findings", MetricCard).update_metric(
            value=str(vuln_counts["critical"]),
            detail=f"{vuln_counts['high']} high · {len(vulns)} total findings",
            state=findings_state,
        )

        pulse = (
            f"[bold white]{workspace.get('name', 'default')}[/bold white]  "
            f"[dim]·[/dim]  [green]{target_counts['Alive']}[/green] alive  "
            f"[dim]·[/dim]  [yellow]{target_counts['Vulnerable']}[/yellow] vulnerable  "
            f"[dim]·[/dim]  [red]{vuln_counts['critical']}[/red] critical  "
            f"[dim]·[/dim]  [cyan]{jobs_count}[/cyan] job(s)  "
            f"[dim]·[/dim]  [white]{len(notes)}[/white] notes / [white]{len(creds)}[/white] creds"
        )
        self.query_one("#dash_pulse", StatusBanner).set_status(pulse, "info")

        self._render_overview(
            workspace=workspace,
            targets=targets,
            scans=scans,
            vulns=vulns,
            exploits=exploits,
            notes=notes,
            creds=creds,
            folders=folders,
            pinned_notes=pinned_notes,
            known_ports=known_ports,
        )
        self._render_targets(targets, known_ports)
        self._render_activity(history, scans, vulns, exploits)
        self._render_jobs(msf_status, jobs_count, exploits, scans)

        refreshed = datetime.datetime.now().strftime("%H:%M:%S")
        self.query_one("#dash_stat", StatusBanner).set_status(
            f"Refreshed {refreshed}",
            "info",
        )

    def _render_overview(
        self,
        workspace: dict,
        targets: list[dict],
        scans: list[dict],
        vulns: list[dict],
        exploits: list[dict],
        notes: list[dict],
        creds: list[dict],
        folders: int,
        pinned_notes: int,
        known_ports: dict[str, set[str]],
    ) -> None:
        log = self.query_one("#dash_overview", RichLog)
        log.clear()

        log.write(f"\n [bold red]Mission Context[/bold red]")
        log.write(
            f"  [bold white]{workspace.get('name', 'default')}[/bold white]  "
            f"[dim]client:[/dim] {workspace.get('client', '—') or '—'}  "
            f"[dim]tester:[/dim] {workspace.get('tester', '—') or '—'}"
        )
        log.write(f"  [dim]scope:[/dim] {workspace.get('scope', '—') or '—'}")
        try:
            health = build_health_snapshot(msf=self.msf, ai_engine=getattr(self.app, "ai", None))
            log.write(f"\n [bold red]Runtime Health[/bold red]")
            log.write(
                f"  RPC: [bold white]{health['rpc']['status']}[/bold white]  "
                f"[dim]·[/dim] AI: [bold white]{health['ai']['provider']}[/bold white]  "
                f"[dim]·[/dim] Storage: [bold white]{health['storage']['backend']}[/bold white]"
            )
            missing = [name for name, item in health["binaries"].items() if not item.get("present")]
            if missing:
                log.write(f"  [yellow]Missing tools:[/yellow] {', '.join(missing)}")
        except Exception:
            pass

        if targets:
            log.write(f"\n [bold red]Target Posture[/bold red]")
            log.write(
                f"  [green]{sum(1 for t in targets if t.get('status') == 'Alive')}[/green] alive  "
                f"[yellow]{sum(1 for t in targets if t.get('status') == 'Vulnerable')}[/yellow] vulnerable  "
                f"[red]{sum(1 for t in targets if t.get('status') == 'Exploited')}[/red] exploited"
            )
            richest = sorted(
                ((ip, len(ports)) for ip, ports in known_ports.items()),
                key=lambda item: item[1],
                reverse=True,
            )[:3]
            if richest:
                log.write("  [dim]top service density:[/dim]")
                for ip, count in richest:
                    log.write(f"    [dim]•[/dim] {ip} [dim]({count} open ports)[/dim]")
        else:
            log.write("\n [yellow]No targets.[/yellow]")

        if scans:
            latest_scan = scans[-1]
            log.write(f"\n [bold red]Recon Snapshot[/bold red]")
            log.write(
                f"  [cyan]{latest_scan.get('target', '—')}[/cyan]  "
                f"[dim]at[/dim] {latest_scan.get('time', '—')}"
            )
            log.write(f"  [dim]{len(latest_scan.get('results', []))} result rows persisted[/dim]")
        else:
            log.write("\n [yellow]No scan history.[/yellow]")

        if vulns:
            latest_finding = sorted(vulns, key=lambda item: _parse_time(item.get("timestamp", "")), reverse=True)[0]
            log.write(f"\n [bold red]Findings Snapshot[/bold red]")
            log.write(
                f"  [red]{sum(1 for f in vulns if f.get('severity') == 'critical')}[/red] critical  "
                f"[yellow]{sum(1 for f in vulns if f.get('severity') == 'high')}[/yellow] high  "
                f"[white]{len(vulns)}[/white] total"
            )
            log.write(
                f"  [dim]latest:[/dim] {_short(latest_finding.get('name', 'Unknown'), 40)} "
                f"[dim]→[/dim] {latest_finding.get('host', '—')}"
            )
        else:
            log.write("\n [yellow]No findings.[/yellow]")

        log.write(f"\n [bold red]Artifacts[/bold red]")
        log.write(
            f"  [white]{len(notes)}[/white] notes  "
            f"[dim]({folders} folders / {pinned_notes} pinned)[/dim]  "
            f"[white]{len(creds)}[/white] creds"
        )

        next_steps: list[str] = []
        if not targets:
            next_steps.append("Open Workspace and add or import targets.")
        if targets and not scans:
            next_steps.append("Run Scanner to build host and service visibility.")
        if scans and not vulns:
            next_steps.append("Run Vulns to turn recon into prioritized findings.")
        if vulns and not exploits:
            next_steps.append("Open AutoExp to correlate findings with exploit paths.")

        if next_steps:
            log.write(f"\n [bold red]Recommended Next Move[/bold red]")
            for step in next_steps[:2]:
                log.write(f"  [dim]•[/dim] {step}")

    def _render_targets(self, targets: list[dict], known_ports: dict[str, set[str]]) -> None:
        tbl = self.query_one("#dash_targets_tbl", DataTable)
        empty = self.query_one("#dash_targets_empty", EmptyState)
        tbl.clear()

        rank = {"Vulnerable": 0, "Exploited": 1, "Alive": 2, "Unknown": 3}
        ordered = sorted(
            targets,
            key=lambda target: (
                rank.get(target.get("status", "Unknown"), 4),
                -len(known_ports.get(target.get("ip", ""), set())),
                target.get("ip", ""),
            ),
        )[:10]

        if not ordered:
            tbl.display = False
            empty.display = True
            return

        tbl.display = True
        empty.display = False

        for idx, target in enumerate(ordered):
            host = target.get("ip", "")
            status = target.get("status", "Unknown")
            tbl.add_row(
                host,
                Text(status, style=f"bold {_STATUS_COLOURS.get(status, 'white')}"),
                target.get("role", "—"),
                str(len(known_ports.get(host, set()))),
                key=f"DT::{idx}",
            )

    def _render_activity(
        self,
        history: list[dict],
        scans: list[dict],
        vulns: list[dict],
        exploits: list[dict],
    ) -> None:
        tbl = self.query_one("#dash_activity_tbl", DataTable)
        empty = self.query_one("#dash_activity_empty", EmptyState)
        tbl.clear()

        activity: list[tuple[datetime.datetime, str, str]] = []

        for entry in history[-6:]:
            when = _parse_time(entry.get("time", ""))
            activity.append((when, "CMD", _short(entry.get("command", ""), 52)))

        for scan in scans[-4:]:
            when = _parse_time(scan.get("time", ""))
            target = scan.get("target", "—")
            results = len(scan.get("results", []))
            activity.append((when, "SCAN", f"{target} ({results} result rows)"))

        for finding in vulns[-5:]:
            when = _parse_time(finding.get("timestamp", ""))
            host = finding.get("host", "—")
            port = finding.get("port", "")
            port_part = f":{port}" if port else ""
            summary = f"[{finding.get('severity', 'info').upper()}] {finding.get('name', 'Unknown')} → {host}{port_part}"
            activity.append((when, "VULN", _short(summary, 52)))

        for match in exploits[-5:]:
            when = _parse_time(match.get("timestamp", ""))
            exploit = match.get("exploit", "").split("/")[-1]
            target = match.get("target", "—")
            status = match.get("status", "pending").upper()
            activity.append((when, "XPLT", _short(f"{exploit} → {target} [{status}]", 52)))

        activity.sort(key=lambda item: item[0], reverse=True)

        if not activity:
            tbl.display = False
            empty.display = True
            return

        tbl.display = True
        empty.display = False
        for idx, (when, kind, summary) in enumerate(activity[:12]):
            time_label = when.strftime("%H:%M:%S") if when != datetime.datetime.min else "—"
            tbl.add_row(
                time_label,
                Text(kind, style=f"bold {_ACTIVITY_COLOURS.get(kind, 'white')}"),
                summary,
                key=f"DA::{idx}",
            )

    def _render_jobs(
        self,
        msf_status: str,
        jobs_count: int,
        exploits: list[dict],
        scans: list[dict],
    ) -> None:
        log = self.query_one("#dash_jobs_log", RichLog)
        log.clear()

        exploit_counts = {"pending": 0, "queued": 0, "running": 0, "success": 0, "failed": 0}
        for match in exploits:
            status = match.get("status", "pending")
            exploit_counts[status] = exploit_counts.get(status, 0) + 1

        log.write(f"\n [bold red]MSF Runtime[/bold red]")
        log.write(f"  [bold white]{msf_status}[/bold white]  [dim]·[/dim]  [cyan]{jobs_count} job(s)[/cyan]")

        log.write(f"\n [bold red]Exploit Pipeline[/bold red]")
        log.write(
            f"  [green]{exploit_counts['success']}[/green] success  "
            f"[yellow]{exploit_counts['running']}[/yellow] running  "
            f"[white]{exploit_counts['pending']}[/white] pending  "
            f"[red]{exploit_counts['failed']}[/red] failed"
        )

        if scans:
            latest_scan = scans[-1]
            log.write(f"\n [bold red]Recon Freshness[/bold red]")
            log.write(
                f"  [dim]last target:[/dim] {latest_scan.get('target', '—')}\n"
                f"  [dim]captured:[/dim] {latest_scan.get('time', '—')}"
            )

        recent_exploits = sorted(
            exploits,
            key=lambda item: _parse_time(item.get("timestamp", "")),
            reverse=True,
        )[:4]
        if recent_exploits:
            log.write(f"\n [bold red]Recent Exploit Activity[/bold red]")
            for match in recent_exploits:
                exploit = match.get("exploit", "").split("/")[-1] or "unknown"
                target = match.get("target", "—")
                status = match.get("status", "pending").upper()
                log.write(f"  [dim]•[/dim] {exploit} [dim]→[/dim] {target} [{status}]")
        else:
            log.write("\n [dim]No exploit activity.[/dim]")
