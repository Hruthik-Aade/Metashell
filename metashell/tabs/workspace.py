"""Workspace / engagement management tab.

Split-panel layout:
  Left  — engagement metadata + target table with status/role tags
  Right — detail view for the highlighted target (ports, services, actions)

Also provides:
  • Summary stats bar (total / alive / vulnerable / exploited)
  • Import hosts from scan history
  • Export engagement as a Markdown report
  • Bulk RHOSTS (all targets of a selected status)
  • Per-target role tags (Web, DB, DC, Router, Other)
"""

from __future__ import annotations

import datetime
import os

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, RichLog, Static

from metashell.msf_client import MsfClient
from metashell.host_identity import host_matches
from metashell.persistence import (
    load_credentials,
    load_scans,
    load_vuln_history,
    load_vulns,
    load_workspace,
    save_workspace,
)
from metashell.ui import SectionHeader, StatusBanner

_STATUS_CYCLE = ["Unknown", "Alive", "Vulnerable", "Exploited"]
_STATUS_COLOURS = {
    "Unknown": "white",
    "Alive": "green",
    "Vulnerable": "yellow",
    "Exploited": "red",
}
_ROLE_CYCLE = ["—", "Web", "DB", "DC", "Router", "Mail", "Other"]
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_COLOURS = {
    "critical": "#ff0000",
    "high": "#ff6600",
    "medium": "#ffcc00",
    "low": "#00cc00",
    "info": "#0099ff",
}


def _port_sort_key(value: str) -> tuple[int, str]:
    raw = str(value or "")
    head = raw.split("/", 1)[0].strip()
    return (int(head), raw) if head.isdigit() else (99999, raw)


def _mask_secret(value: str) -> str:
    raw = str(value or "")
    if len(raw) <= 4:
        return "*" * len(raw)
    return f"{raw[:2]}{'*' * max(0, len(raw) - 4)}{raw[-2:]}"


class WorkspaceTab(Horizontal):
    DEFAULT_CSS = (
        "WorkspaceTab { height: 1fr; width: 1fr; } "
        "WorkspaceTab #ws_left { width: 55%; height: 1fr; border-right: solid #1e1e1e; } "
        "WorkspaceTab #ws_right { width: 45%; height: 1fr; } "
        "WorkspaceTab #ttbl { height: 1fr; } "
        "WorkspaceTab #ws_detail_log { height: 1fr; } "
        "WorkspaceTab .ws-summary { height: auto; padding: 1 2; background: #111111; color: #eeeeee; } "
    )

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._selected_idx: int | None = None

    # ── layout ────────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        ws = load_workspace()
        with Vertical(id="ws_left"):
            # engagement header
            yield SectionHeader(
                "Workspace",
                Button("Save", id="wssave", variant="success"),
                Button("Export Report", id="ws_export", variant="warning"),
                subtitle="Manage targets, engagement context, and rapid follow-up actions from one place.",
            )
            # metadata fields
            yield Horizontal(
                Label("  Name: ", classes="flbl"),
                Input(value=ws.get("name", "default"), id="wsname", placeholder="engagement name"),
                Label("  Client: ", classes="flbl"),
                Input(value=ws.get("client", ""), id="wsclient", placeholder="client / org"),
                classes="frow",
            )
            yield Horizontal(
                Label("  Tester: ", classes="flbl"),
                Input(value=ws.get("tester", ""), id="wstester", placeholder="your handle"),
                Label("  Scope: ", classes="flbl"),
                Input(value=ws.get("scope", ""), id="wsscope", placeholder="192.168.1.0/24"),
                classes="frow",
            )
            # summary stats
            yield Static("", id="ws_summary", classes="ws-summary")
            # target table (now with Role column)
            yield DataTable(id="ttbl", cursor_type="row")
            # target action buttons
            yield Horizontal(
                Button("Quick Scan", id="ws_scan", variant="warning"),
                Button("Set RHOSTS", id="ws_rhost", variant="primary"),
                Button("Bulk RHOSTS", id="ws_bulk_rhost", variant="primary"),
                Button("Import Scans", id="ws_import", variant="default"),
                classes="tbar",
            )
            yield Horizontal(
                Input(placeholder="IP / hostname", id="tip"),
                Input(placeholder="Note", id="tnote"),
                Button("Add", id="tadd", variant="success"),
                Button("Remove", id="trm", variant="error"),
                classes="tbar",
            )
            yield StatusBanner("", id="wsstat")
        with Vertical(id="ws_right"):
            yield SectionHeader(
                "Target Detail",
                Button("Cycle Status", id="ws_status", variant="success"),
                Button("Cycle Role", id="ws_role", variant="default"),
                Button("Create Note", id="ws_note", variant="default"),
                subtitle="Highlight a host to inspect ports, notes, and quick pivot actions.",
            )
            yield RichLog(id="ws_detail_log", highlight=True, markup=True, wrap=True)

    # ── mount ─────────────────────────────────────────────────────────────

    def on_mount(self) -> None:
        tbl = self.query_one("#ttbl", DataTable)
        tbl.add_columns("#", "IP / Host", "Status", "Role", "Note")
        self.load_targets()
        self.query_one("#wsstat", StatusBanner).set_status(
            "Workspace loaded",
            "info",
        )
        self.query_one("#ws_detail_log", RichLog).clear()

    # ── target table ──────────────────────────────────────────────────────

    def load_targets(self) -> None:
        """Refresh the target table and summary from persisted data."""
        tbl = self.query_one("#ttbl", DataTable)
        tbl.clear()
        ws = load_workspace()
        targets = ws.get("targets", [])
        scan_runs = load_scans()
        vuln_runs = load_vuln_history()
        current_findings = load_vulns()
        counts = {s: 0 for s in _STATUS_CYCLE}
        for i, tgt in enumerate(targets, 1):
            stat = tgt.get("status", "Unknown")
            colour = _STATUS_COLOURS.get(stat, "white")
            role = tgt.get("role", "—")
            tbl.add_row(
                str(i),
                tgt.get("ip", ""),
                Text(stat, style=f"bold {colour}"),
                role,
                tgt.get("note", ""),
                key=f"T::{i - 1}",
            )
            counts[stat] = counts.get(stat, 0) + 1
        total = len(targets)
        self.query_one("#ws_summary", Static).update(
            f"  [bold white]{total}[/bold white] targets  "
            f"[dim]|[/dim]  [green]{counts['Alive']}[/green] alive  "
            f"[dim]|[/dim]  [yellow]{counts['Vulnerable']}[/yellow] vulnerable  "
            f"[dim]|[/dim]  [red]{counts['Exploited']}[/red] exploited  "
            f"[dim]|[/dim]  [white]{counts['Unknown']}[/white] unknown  "
            f"[dim]|[/dim]  [cyan]{len(scan_runs)}[/cyan] scan runs  "
            f"[dim]|[/dim]  [magenta]{len(vuln_runs)}[/magenta] vuln runs  "
            f"[dim]|[/dim]  [#ff6600]{len(current_findings)}[/#ff6600] findings"
        )
        if self._selected_idx is not None:
            if 0 <= self._selected_idx < total:
                self._render_target_detail(self._selected_idx)
            else:
                self._selected_idx = None
                self.query_one("#ws_detail_log", RichLog).clear()

    # ── detail panel ──────────────────────────────────────────────────────

    def _collect_target_intel(self, ip: str) -> dict:
        scan_runs: list[dict] = []
        ports_by_key: dict[tuple[str, str, str, str], dict[str, str]] = {}
        services: set[str] = set()
        os_hints: set[str] = set()

        for scan in load_scans():
            matched_rows = []
            for result in scan.get("results", []):
                if not isinstance(result, (list, tuple)) or not result:
                    continue
                row_host = str(result[0])
                if not host_matches(ip, row_host):
                    continue
                matched_rows.append(result)
                port = str(result[1]) if len(result) > 1 else ""
                state = str(result[2]) if len(result) > 2 else ""
                service = str(result[3]) if len(result) > 3 else ""
                banner = str(result[4]) if len(result) > 4 else ""
                os_hint = str(result[5]) if len(result) > 5 else ""
                key = (port, state, service, banner)
                ports_by_key[key] = {
                    "port": port,
                    "state": state,
                    "service": service,
                    "banner": banner,
                    "os": os_hint,
                    "last_seen": str(scan.get("time", "")),
                }
                if service and service != "unknown":
                    services.add(service)
                if os_hint:
                    os_hints.add(os_hint)
            if matched_rows:
                scan_runs.append(
                    {
                        "time": str(scan.get("time", "")),
                        "target": str(scan.get("target", "")),
                        "args": str(scan.get("ports", "")),
                        "count": len(matched_rows),
                    }
                )

        current_vulns = [
            finding for finding in load_vulns()
            if host_matches(ip, str(finding.get("host", "")))
        ]
        current_vulns.sort(key=lambda item: _SEV_ORDER.get(str(item.get("severity", "")).lower(), 9))

        vuln_runs: list[dict] = []
        for entry in load_vuln_history():
            matched = [
                finding for finding in entry.get("findings", [])
                if host_matches(ip, str(finding.get("host", "")))
            ]
            if matched:
                vuln_runs.append(
                    {
                        "time": str(entry.get("time", "")),
                        "engine": str(entry.get("engine", "")),
                        "profile": str(entry.get("profile", "")),
                        "count": len(matched),
                        "top_names": ", ".join(
                            str(item.get("name", "")) for item in matched[:3] if item.get("name")
                        ),
                    }
                )

        creds = [
            cred for cred in load_credentials()
            if host_matches(ip, str(cred.get("host", "")))
        ]

        ports = sorted(ports_by_key.values(), key=lambda item: _port_sort_key(item["port"]))
        scan_runs.sort(key=lambda item: item.get("time", ""), reverse=True)
        vuln_runs.sort(key=lambda item: item.get("time", ""), reverse=True)

        return {
            "scan_runs": scan_runs,
            "ports": ports,
            "services": sorted(services),
            "os_hints": sorted(os_hints),
            "current_vulns": current_vulns,
            "vuln_runs": vuln_runs,
            "creds": creds,
        }

    def _render_target_detail(self, idx: int) -> None:
        """Show detailed info for target at *idx* (0-based) in the detail panel."""
        log = self.query_one("#ws_detail_log", RichLog)
        log.clear()
        ws = load_workspace()
        targets = ws.get("targets", [])
        if idx < 0 or idx >= len(targets):
            log.write("[red]  Target not found.[/red]")
            return
        tgt = targets[idx]
        ip = tgt.get("ip", "?")
        stat = tgt.get("status", "Unknown")
        role = tgt.get("role", "—")
        note = tgt.get("note", "")
        scol = _STATUS_COLOURS.get(stat, "white")
        intel = self._collect_target_intel(ip)

        log.write(f"\n [bold magenta]Target: {ip}[/bold magenta]\n [dim]{'─' * 62}[/dim]\n")
        log.write(f" [cyan]Status :[/cyan]  [{scol}]{stat}[/{scol}]")
        log.write(f" [cyan]Role   :[/cyan]  {role}")
        if note:
            log.write(f" [cyan]Note   :[/cyan]  {note}")
        log.write(f" [dim]{'─' * 62}[/dim]")
        log.write(
            " [bold white]Intel:[/bold white]  "
            f"[cyan]{len(intel['scan_runs'])}[/cyan] scan runs  "
            f"[dim]|[/dim]  [white]{len(intel['ports'])}[/white] unique ports  "
            f"[dim]|[/dim]  [#ff6600]{len(intel['current_vulns'])}[/#ff6600] current findings  "
            f"[dim]|[/dim]  [magenta]{len(intel['vuln_runs'])}[/magenta] vuln snapshots  "
            f"[dim]|[/dim]  [green]{len(intel['creds'])}[/green] creds"
        )
        if intel["services"]:
            log.write(f" [cyan]Services:[/cyan] {', '.join(intel['services'][:10])}")
        if intel["os_hints"]:
            log.write(f" [cyan]OS Hints:[/cyan] {' | '.join(intel['os_hints'][:4])}")
        log.write("")

        if intel["scan_runs"]:
            log.write(" [bold white]Recent Scan Runs:[/bold white]")
            for entry in intel["scan_runs"][:5]:
                log.write(
                    f"   [cyan]{entry['time']}[/cyan]  "
                    f"[dim]target:[/dim] {entry['target'] or '—'}  "
                    f"[dim]rows:[/dim] {entry['count']}"
                )
                if entry["args"]:
                    log.write(f"   [dim]args:[/dim] {entry['args']}")
            log.write("")

        if intel["ports"]:
            log.write(f" [bold white]Known Open Ports ({len(intel['ports'])}):[/bold white]")
            log.write(f"   [bold white]{'Port':<12} {'State':<8} {'Service':<16} {'Banner / Last Seen'}[/bold white]")
            log.write(f"   [dim]{'-' * 12} {'-' * 8} {'-' * 16} {'-' * 34}[/dim]")
            for item in intel["ports"][:18]:
                state = item["state"] or "OPEN"
                banner = item["banner"] or item["last_seen"] or "—"
                log.write(
                    f"   [cyan]{item['port']:<12}[/cyan] "
                    f"{state:<8} "
                    f"{item['service'][:16]:<16} "
                    f"{banner}"
                )
            log.write("")
        else:
            log.write(" [dim]No scanner results stored for this target yet.[/dim]\n")

        if intel["current_vulns"]:
            log.write(f" [bold white]Current Vulnerability Findings ({len(intel['current_vulns'])}):[/bold white]")
            for finding in intel["current_vulns"][:12]:
                sev = str(finding.get("severity", "info")).lower()
                sev_colour = _SEV_COLOURS.get(sev, "#aaaaaa")
                title = str(finding.get("name", "Unnamed finding"))
                host = str(finding.get("host", "")).strip()
                cve = str(finding.get("cve", "")).strip()
                engine = str(finding.get("engine", "")).strip()
                confidence = str(finding.get("confidence", "")).strip()
                extra = []
                if cve:
                    extra.append(cve)
                if engine:
                    extra.append(engine)
                if confidence:
                    extra.append(confidence)
                if host and host != ip:
                    extra.append(host)
                log.write(
                    f"   [{sev_colour}]{sev.upper():<8}[/{sev_colour}] "
                    f"{title}"
                    + (f" [dim]({' | '.join(extra)})[/dim]" if extra else "")
                )
            log.write("")

        if intel["vuln_runs"]:
            log.write(f" [bold white]Vulnerability Scan History ({len(intel['vuln_runs'])}):[/bold white]")
            for entry in intel["vuln_runs"][:6]:
                log.write(
                    f"   [magenta]{entry['time']}[/magenta]  "
                    f"[dim]{entry['engine'] or 'engine?'}[/dim] / "
                    f"[dim]{entry['profile'] or 'profile?'}[/dim]  "
                    f"[bold white]{entry['count']} finding(s)[/bold white]"
                )
                if entry["top_names"]:
                    log.write(f"   [dim]{entry['top_names']}[/dim]")
            log.write("")

        if intel["creds"]:
            log.write(f" [bold white]Stored Credentials ({len(intel['creds'])}):[/bold white]")
            for cred in intel["creds"][:8]:
                user = str(cred.get("user", "")) or str(cred.get("username", "")) or "?"
                service = str(cred.get("service", "")) or str(cred.get("type", "")) or "service?"
                secret = _mask_secret(str(cred.get("secret", "")))
                port = str(cred.get("port", ""))
                port_label = f":{port}" if port else ""
                log.write(
                    f"   [green]{user}[/green]  "
                    f"[dim]{service}{port_label}[/dim]  "
                    f"[dim]{secret}[/dim]"
                )
            log.write("")

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        if ev.control.id != "ttbl":
            return
        key = str(ev.row_key.value)
        if key.startswith("T::"):
            idx = int(key[3:])
            self._selected_idx = idx
            self._render_target_detail(idx)

    def get_selected_target(self) -> dict | None:
        """Return the currently highlighted workspace target, if any."""
        if self._selected_idx is None:
            return None
        ws = load_workspace()
        targets = ws.get("targets", [])
        idx = self._selected_idx
        if idx < 0 or idx >= len(targets):
            return None
        target = targets[idx]
        if not isinstance(target, dict):
            return None
        return dict(target)

    def get_selected_target_ip(self) -> str:
        """Return the highlighted target IP/host, or an empty string."""
        target = self.get_selected_target()
        return str(target.get("ip", "")).strip() if target else ""

    # ── buttons ───────────────────────────────────────────────────────────

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "wssave":
            self._save_engagement()
        elif bid == "tadd":
            self._add_target()
        elif bid == "ws_export":
            self._export_report()
        elif bid == "ws_import":
            self._import_from_scans()
        elif bid == "ws_bulk_rhost":
            self._bulk_rhosts()
        elif bid in ("trm", "ws_note", "ws_rhost", "ws_scan", "ws_status", "ws_role"):
            self._handle_target_action(bid)

    # ── engagement save ───────────────────────────────────────────────────

    def _save_engagement(self) -> None:
        ws = load_workspace()
        ws["name"] = self.query_one("#wsname", Input).value.strip() or "default"
        ws["client"] = self.query_one("#wsclient", Input).value.strip()
        ws["tester"] = self.query_one("#wstester", Input).value.strip()
        ws["scope"] = self.query_one("#wsscope", Input).value.strip()
        save_workspace(ws)
        self.query_one("#wsstat", StatusBanner).set_status("Workspace saved.", "success")
        self.app.notify("Workspace saved.", title="MetaShell")

    # ── add target ────────────────────────────────────────────────────────

    def _add_target(self) -> None:
        ip = self.query_one("#tip", Input).value.strip()
        if not ip:
            return

        from metashell.validation import validate_ip_address
        err = validate_ip_address(ip)
        if err:
            self.query_one("#wsstat", StatusBanner).set_status(err, "error")
            return

        ws = load_workspace()
        ws.setdefault("targets", []).append({
            "ip": ip,
            "note": self.query_one("#tnote", Input).value.strip(),
            "status": "Unknown",
            "role": "—",
        })
        save_workspace(ws)
        self.query_one("#tip", Input).value = ""
        self.query_one("#tnote", Input).value = ""
        self.load_targets()

    # ── per-target actions ────────────────────────────────────────────────

    def _handle_target_action(self, bid: str) -> None:
        if self._selected_idx is None:
            self.query_one("#wsstat", StatusBanner).set_status("Select a target row first.", "warning")
            return
        idx = self._selected_idx
        ws = load_workspace()
        tgts = ws.get("targets", [])
        if idx < 0 or idx >= len(tgts):
            self.query_one("#wsstat", StatusBanner).set_status("Select a target row first.", "warning")
            return
        ip = tgts[idx].get("ip", "")

        if bid == "trm":
            def _remove() -> None:
                tgts.pop(idx)
                ws["targets"] = tgts
                save_workspace(ws)
                self._selected_idx = None
                self.load_targets()
                self.query_one("#ws_detail_log", RichLog).clear()
                self.query_one("#ws_detail_log", RichLog).write("[dim]\n  Target removed.[/dim]")
                self.query_one("#wsstat", StatusBanner).set_status(f"Removed {ip} from the workspace.", "warning")

            self.app.confirm(
                "Remove target?",
                f"{ip} will be removed from the workspace target list.",
                _remove,
                confirm_label="Remove Target",
            )
        elif bid == "ws_note":
            self.app.generate_target_note(ip)
        elif bid == "ws_rhost":
            self.app.send_to_console(f"set RHOSTS {ip}")
        elif bid == "ws_scan":
            self.app.send_to_console(
                f"use auxiliary/scanner/portscan/tcp\nset RHOSTS {ip}"
            )
        elif bid == "ws_status":
            current = tgts[idx].get("status", "Unknown")
            try:
                nxt = _STATUS_CYCLE[(_STATUS_CYCLE.index(current) + 1) % len(_STATUS_CYCLE)]
            except ValueError:
                nxt = "Unknown"
            tgts[idx]["status"] = nxt
            ws["targets"] = tgts
            save_workspace(ws)
            self.load_targets()
            self._render_target_detail(idx)
        elif bid == "ws_role":
            current = tgts[idx].get("role", "—")
            try:
                nxt = _ROLE_CYCLE[(_ROLE_CYCLE.index(current) + 1) % len(_ROLE_CYCLE)]
            except ValueError:
                nxt = "—"
            tgts[idx]["role"] = nxt
            ws["targets"] = tgts
            save_workspace(ws)
            self.load_targets()
            self._render_target_detail(idx)

    # ── import from scan history ──────────────────────────────────────────

    def _import_from_scans(self) -> None:
        """Bulk-import unique IPs from all past scans into the workspace."""
        scans = load_scans()
        ws = load_workspace()
        existing_ips = {t.get("ip") for t in ws.get("targets", [])}
        added = 0
        for scan in scans:
            for result in scan.get("results", []):
                ip = result[0] if isinstance(result, (list, tuple)) else ""
                if ip and ip not in existing_ips:
                    ws.setdefault("targets", []).append({
                        "ip": ip,
                        "note": f"Imported from scan ({scan.get('time', '?')})",
                        "status": "Alive",
                        "role": "—",
                    })
                    existing_ips.add(ip)
                    added += 1
        save_workspace(ws)
        self.load_targets()
        self.query_one("#wsstat", StatusBanner).set_status(
            f"Imported {added} new host(s) from scan history."
            if added else "No new hosts to import — all scanned hosts already exist in the workspace.",
            "success" if added else "info",
        )

    # ── bulk RHOSTS ───────────────────────────────────────────────────────

    def _bulk_rhosts(self) -> None:
        """Set RHOSTS to all alive + vulnerable targets at once."""
        ws = load_workspace()
        ips = [
            t.get("ip", "")
            for t in ws.get("targets", [])
            if t.get("status") in ("Alive", "Vulnerable")
        ]
        if not ips:
            self.query_one("#wsstat", StatusBanner).set_status(
                "No alive or vulnerable targets are available for bulk RHOSTS.",
                "warning",
            )
            return
        rhosts_str = " ".join(ips)
        self.app.send_to_console(f"set RHOSTS {rhosts_str}")
        self.query_one("#wsstat", StatusBanner).set_status(
            f"Set RHOSTS to {len(ips)} target(s).",
            "success",
        )

    # ── export engagement report ──────────────────────────────────────────

    def _export_report(self) -> None:
        """Export the full workspace as a Markdown engagement report."""
        ws = load_workspace()
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        name = ws.get("name", "default")
        client = ws.get("client", "—")
        tester = ws.get("tester", "—")
        scope = ws.get("scope", "—")
        targets = ws.get("targets", [])

        lines = [
            f"# Engagement Report: {name}",
            f"",
            f"| Field    | Value |",
            f"|----------|-------|",
            f"| Client   | {client} |",
            f"| Tester   | {tester} |",
            f"| Scope    | {scope} |",
            f"| Exported | {now} |",
            f"| Targets  | {len(targets)} |",
            f"",
            f"---",
            f"",
            f"## Target Summary",
            f"",
            f"| # | IP / Host | Status | Role | Note |",
            f"|---|-----------|--------|------|------|",
        ]
        for i, tgt in enumerate(targets, 1):
            ip = tgt.get("ip", "")
            stat = tgt.get("status", "Unknown")
            role = tgt.get("role", "—")
            note = tgt.get("note", "")
            lines.append(f"| {i} | {ip} | {stat} | {role} | {note} |")

        # append scan data per target
        scans = load_scans()
        ports_by_ip: dict[str, list[tuple]] = {}
        for scan in scans:
            for result in scan.get("results", []):
                if isinstance(result, (list, tuple)) and len(result) >= 2:
                    ports_by_ip.setdefault(result[0], []).append(result)

        for tgt in targets:
            ip = tgt.get("ip", "")
            if ip in ports_by_ip:
                lines.append(f"")
                lines.append(f"### {ip}")
                lines.append(f"")
                lines.append(f"| Port | State | Service | Banner |")
                lines.append(f"|------|-------|---------|--------|")
                seen = set()
                for row in ports_by_ip[ip]:
                    port = row[1] if len(row) > 1 else ""
                    state = row[2] if len(row) > 2 else ""
                    svc = row[3] if len(row) > 3 else ""
                    banner = row[4] if len(row) > 4 else ""
                    if port in seen:
                        continue
                    seen.add(port)
                    lines.append(f"| {port} | {state} | {svc} | {banner} |")

        safe_name = "".join(
            c for c in name if c.isalnum() or c in " ._-"
        ).rstrip() or "report"
        path = os.path.expanduser(
            f"~/metashell_{safe_name}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        )
        try:
            with open(path, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            self.query_one("#wsstat", StatusBanner).set_status(
                f"Report exported → {path}",
                "success",
            )
            self.app.notify(f"Engagement report exported to {path}", title="MetaShell")
        except Exception as exc:
            self.query_one("#wsstat", StatusBanner).set_status(
                f"Export failed: {exc}",
                "error",
            )
