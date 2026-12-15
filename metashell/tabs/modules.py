"""Module explorer tab with tree view and live detail fetching."""

from __future__ import annotations

from collections import Counter
import datetime
import re
import textwrap
from typing import Any

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button, DataTable, Input, LoadingIndicator, RichLog, Static, TabbedContent, TabPane,
)

from metashell.host_identity import find_matching_host, host_matches
from metashell.msf_client import MsfClient
from metashell.persistence import load_credentials, load_scans, load_vulns, load_workspace
from metashell.ui import SectionHeader, StatusBanner

_SEV_WEIGHT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_MODULE_TYPE_WEIGHT = {"exploit": 10, "auxiliary": 6, "post": 4, "payload": 1}
_MODULE_RANK_WEIGHT = {"excellent": 8, "great": 6, "good": 5, "average": 4, "normal": 2, "manual": 1}
_ROLE_BONUS = {"Web": 2, "DB": 2, "DC": 3, "Router": 2, "Mail": 1, "Other": 1, "—": 0}


def _build_tree(modules: list[tuple]) -> dict[str, dict[str, list[str]]]:
    """Organise flat module list into type -> platform -> [name] tree."""
    tree: dict[str, dict[str, list[str]]] = {}
    for m in modules:
        mtype, name = m[0], m[1]
        parts = name.split("/")
        platform = parts[0] if len(parts) > 1 else "generic"
        tree.setdefault(mtype, {}).setdefault(platform, []).append(name)
    return tree


def _payload_hint(module_path: str) -> str:
    lowered = module_path.lower()
    if lowered.startswith("post/"):
        return ""
    if "/windows/" in lowered:
        return "windows/x64/meterpreter/reverse_tcp"
    if "/linux/" in lowered:
        return "linux/x64/meterpreter/reverse_tcp"
    if "/multi/" in lowered or "/unix/" in lowered:
        return "generic/shell_reverse_tcp"
    return "generic/shell_reverse_tcp" if lowered.startswith("exploit/") else ""


def _required_option_names(info: dict[str, Any]) -> list[str]:
    options = info.get("options", {})
    if not isinstance(options, dict):
        return []
    names: list[str] = []
    for option_name, option_data in options.items():
        if not isinstance(option_data, dict):
            continue
        if option_data.get("advanced", False):
            continue
        if option_data.get("required"):
            names.append(str(option_name))
    return names[:8]


def _module_score(candidate: dict[str, Any]) -> int:
    severity = _SEV_WEIGHT.get(str(candidate.get("severity", "info")).lower(), 1) * 10
    mod_type = _MODULE_TYPE_WEIGHT.get(str(candidate.get("type", "")).lower(), 1)
    rank = _MODULE_RANK_WEIGHT.get(str(candidate.get("rank", "normal")).lower(), 2)
    source = str(candidate.get("source", "")).lower()
    score = severity + mod_type + rank
    if source == "matched_exploit":
        score += 18
    elif source == "selected_module":
        score += 10
    elif source == "search_result":
        score += 6
    if candidate.get("cve"):
        score += 4
    if candidate.get("target"):
        score += 3
    if candidate.get("workspace_status") == "Vulnerable":
        score += 4
    elif candidate.get("workspace_status") == "Alive":
        score += 2
    score += _ROLE_BONUS.get(str(candidate.get("workspace_role", "—")), 0)
    if candidate.get("required_options"):
        score += min(len(candidate["required_options"]), 3)
    if candidate.get("payload_hint"):
        score += 1
    return score


class ModulesTab(Horizontal):
    DEFAULT_CSS = (
        "ModulesTab { height: 1fr; width: 1fr; } "
        "ModulesTab #tree_panel { width: 38%; height: 1fr; border-right: solid #1e1e1e; } "
        "ModulesTab #detail_panel { width: 62%; height: 1fr; } "
        "ModulesTab #tree_tbl { height: 1fr; } "
        "ModulesTab #mdetlog { height: 1fr; } "
        "ModulesTab #mod_ai_log { height: 1fr; } "
        "ModulesTab #mod_right_tabs { height: 1fr; } "
        "ModulesTab #mod_ai_stat { margin-top: 1; } "
        "LoadingIndicator { height: 1fr; color: #cc3333; }"
    )

    ICONS: dict[str, str] = {
        "exploit": "💥",
        "auxiliary": "🔧",
        "post": "🎯",
        "payload": "📦",
    }
    RANK_STYLE: dict[str, str] = {
        "excellent": "bold green",
        "great": "cyan",
        "average": "yellow",
        "normal": "white",
        "": "dim",
    }

    def __init__(self, msf: MsfClient, **kwargs) -> None:
        super().__init__(**kwargs)
        self.msf = msf
        self._all: list[tuple] = []
        self._tree: dict[str, dict[str, list[str]]] = {}
        self._expanded: set[str] = set()
        self._selected: str | None = None
        self._detail_timer = None
        self._selected_detail: dict[str, Any] = {}
        self._last_ai_module_path: str = ""
        self._last_ai_summary: str = ""
        self._last_ai_note_name: str = ""
        self._last_ai_note_content: str = ""
        self._last_ai_commands: list[str] = []

    def compose(self) -> ComposeResult:
        with Vertical(id="tree_panel"):
            yield SectionHeader(
                "Explorer",
                subtitle="Browse module families, expand platforms, and drill into live metadata.",
            )
            yield Horizontal(
                Input(placeholder="search modules...", id="msearch"),
                Button("Go", id="msrch", variant="primary"),
                Button("Reset", id="mreset", variant="default"),
                classes="tbar",
            )
            yield LoadingIndicator(id="mod_loader")
            yield DataTable(id="tree_tbl", cursor_type="row", show_header=False)
            yield StatusBanner("", id="tree_stat")
        with Vertical(id="detail_panel"):
            yield SectionHeader(
                "Module Detail",
                Button("Use Module", id="btn_use", variant="success"),
                Button("AI Recommend", id="btn_mod_ai", variant="primary"),
                Button("Use AI Top", id="btn_mod_ai_use", variant="default"),
                Button("Create Note", id="btn_mod_ai_note", variant="default"),
                subtitle="Inspect rank, options, and metadata before sending the module to the console.",
            )
            with TabbedContent(id="mod_right_tabs"):
                with TabPane("Detail", id="mod_tab_detail"):
                    yield RichLog(id="mdetlog", highlight=True, markup=True, wrap=True)
                with TabPane("AI Recommender", id="mod_tab_ai"):
                    yield RichLog(id="mod_ai_log", highlight=True, markup=True, wrap=True)
            yield StatusBanner("", id="mod_ai_stat")

    def on_mount(self) -> None:
        tbl = self.query_one("#tree_tbl", DataTable)
        tbl.add_column("")
        tbl.display = False
        self.query_one("#tree_stat", StatusBanner).set_status(
            "Loading modules",
            "info",
        )
        self.query_one("#mdetlog", RichLog).clear()
        self.query_one("#mod_ai_log", RichLog).clear()
        self._set_ai_status("Awaiting recommendation", "info")
        self._set_ai_actions_enabled(False)

    @work(thread=True)
    def load_modules_async(self) -> None:
        self._all = []
        for mt in ["exploit", "auxiliary", "post", "payload"]:
            self._all.extend(self.msf.get_modules(mt))
        self._tree = _build_tree(self._all)
        self.app.call_from_thread(self._finish_loading)

    def _finish_loading(self) -> None:
        self.query_one("#mod_loader").display = False
        self.query_one("#tree_tbl").display = True
        self._refresh_tree()
        self._set_ai_status(f"{len(self._all)} modules available for recommendation", "success" if self._all else "warning")

    def _lookup(self, name: str) -> tuple | None:
        for m in self._all:
            if m[1] == name:
                return m
        return None

    def _refresh_tree(self) -> None:
        tbl = self.query_one("#tree_tbl", DataTable)
        cursor_idx = 0
        try:
            cursor_idx = tbl.cursor_row
        except Exception:
            pass

        tbl.clear()
        total = len(self._all)

        for mt in ["exploit", "auxiliary", "post", "payload"]:
            count = sum(len(v) for v in self._tree.get(mt, {}).values())
            icon = self.ICONS.get(mt, "📁")
            arrow = "▼" if mt in self._expanded else "▶"
            style = (
                "bold red" if mt == "exploit"
                else "yellow" if mt == "auxiliary"
                else "magenta" if mt == "post"
                else "cyan"
            )
            tbl.add_row(Text(f" {arrow} {icon}  {mt}  ({count})", style=style), key=f"T::{mt}")

            if mt in self._expanded:
                for plat in sorted(self._tree.get(mt, {}).keys()):
                    pkey = f"P::{mt}::{plat}"
                    cnt = len(self._tree[mt][plat])
                    parr = "▼" if pkey in self._expanded else "▶"
                    tbl.add_row(
                        Text(f"   {parr} 📂  {plat}  ({cnt})", style="bold #aaaaaa"),
                        key=pkey,
                    )
                    if pkey in self._expanded:
                        for name in sorted(self._tree[mt][plat]):
                            m = self._lookup(name)
                            rs = self.RANK_STYLE.get(m[3] if m else "", "white")
                            short = name.split("/")[-1]
                            tbl.add_row(Text(f"      📄  {short}", style=rs), key=f"M::{name}")

        try:
            if cursor_idx < tbl.row_count:
                tbl.move_cursor(row=cursor_idx)
        except Exception:
            pass
        self.query_one("#tree_stat", StatusBanner).set_status(
            f"{total} modules loaded",
            "success" if total else "warning",
        )

    # ── row events ────────────────────────────────────────────────────────

    def on_data_table_row_selected(self, ev: DataTable.RowSelected) -> None:
        key = str(ev.row_key.value)
        if key.startswith("T::"):
            mt = key[3:]
            self._expanded.symmetric_difference_update({mt})
            self._refresh_tree()
        elif key.startswith("P::"):
            self._expanded.symmetric_difference_update({key})
            self._refresh_tree()

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        key = str(ev.row_key.value)
        if not key.startswith("M::"):
            return
        name = key[3:]
        if self._selected == name:
            return
        self._selected = name
        m = self._lookup(name)
        if not m:
            return

        log = self.query_one("#mdetlog", RichLog)
        log.clear()
        log.write(f"\n[dim] Waiting... (paused on {name})[/dim]\n")
        if self._detail_timer is not None:
            self._detail_timer.stop()
        self._detail_timer = self.set_timer(
            0.4,
            lambda: self._start_fetch_worker(m[0], m[1], m[2], m[3], name),
        )

    def _start_fetch_worker(
        self, mtype: str, mname: str, fallback_desc: str, fallback_rank: str, check_name: str,
    ) -> None:
        log = self.query_one("#mdetlog", RichLog)
        log.clear()
        log.write(f"\n[dim] Fetching live MSF details for {mname}...[/dim]\n")
        self._fetch_and_show_detail(mtype, mname, fallback_desc, fallback_rank, check_name)

    @work(thread=True)
    def _fetch_and_show_detail(
        self, mtype: str, mname: str, fallback_desc: str, fallback_rank: str, check_name: str,
    ) -> None:
        if self._selected != check_name:
            return
        info = self.msf.get_module_info(mtype, mname)
        if not info:
            info = {"description": fallback_desc, "rank": fallback_rank}
        if self._selected == check_name:
            self.app.call_from_thread(self._render_detail, mtype, mname, info)

    def _render_detail(self, mtype: str, mname: str, info: dict) -> None:
        log = self.query_one("#mdetlog", RichLog)
        log.clear()
        self.query_one("#mod_right_tabs", TabbedContent).active = "mod_tab_detail"

        rank = str(info.get("rank", "normal")).capitalize()
        rs = self.RANK_STYLE.get(rank.lower(), "white")
        name = info.get("name", mname)
        fullname = info.get("fullname", f"{mtype}/{mname}")
        self._selected_detail = {
            "type": mtype,
            "name": mname,
            "path": fullname,
            "rank": str(info.get("rank", "normal")),
            "info": info,
        }

        platform = info.get("platform", [])
        if isinstance(platform, list):
            platform = ", ".join(platform)
        arch = info.get("arch", [])
        if isinstance(arch, list):
            arch = ", ".join(arch)

        needs_admin = "Yes" if info.get("privileged") else "No"

        log.write(f"\n       [bold white]Name:[/bold white] {name}\n     [bold white]Module:[/bold white] {fullname}\n")
        if platform:
            log.write(f"   [bold white]Platform:[/bold white] {platform}\n")
        if arch:
            log.write(f"       [bold white]Arch:[/bold white] {arch}\n")
        log.write(f"[bold white]Needs Admin:[/bold white] {needs_admin}\n       [bold white]Rank:[/bold white] [{rs}]{rank}[/{rs}]\n\n")

        authors = info.get("authors", [])
        if authors:
            log.write("[bold white]Provided by:[/bold white]\n")
            if isinstance(authors, list):
                for a in authors:
                    log.write(f"  {a}\n")
            else:
                log.write(f"  {authors}\n")
            log.write("\n")

        opts = info.get("options", {})
        if opts:
            log.write(
                "[bold white]Basic options:[/bold white]\n"
                f"  [bold white]{'Name':<20} {'Current Setting':<17} {'Required':<10} {'Description'}[/bold white]\n"
                f"  [dim]{'-' * 20} {'-' * 17} {'-' * 10} {'-' * 35}[/dim]\n"
            )
            for opt_name, opt_data in opts.items():
                if isinstance(opt_data, dict) and opt_data.get("advanced", False):
                    continue
                req = "yes" if isinstance(opt_data, dict) and opt_data.get("required") else "no"
                default = str(opt_data.get("default", "") if isinstance(opt_data, dict) else "")
                if len(default) > 15:
                    default = default[:14] + "…"
                odesc = str(opt_data.get("desc", "") if isinstance(opt_data, dict) else "")
                log.write(f"  {opt_name:<20} [cyan]{default:<17}[/cyan] {req:<10} {odesc}\n")
            log.write("\n")

        desc = info.get("description", "").strip()
        log.write("[bold white]Description:[/bold white]\n")
        clean_desc = re.sub(r"\n\s+", " ", desc)
        wrapped_desc = textwrap.fill(clean_desc, width=90)
        for line in wrapped_desc.split("\n"):
            log.write(f"  {line}\n")
        log.write("\n[dim]View the full module info with the info -d command.[/dim]\n")

    def _set_ai_status(self, message: str, level: str = "info") -> None:
        self.query_one("#mod_ai_stat", StatusBanner).set_status(message, level)

    def _set_ai_actions_enabled(self, enabled: bool) -> None:
        for button_id in ("#btn_mod_ai_use", "#btn_mod_ai_note"):
            try:
                self.query_one(button_id, Button).disabled = not enabled
            except Exception:
                pass

    def _search_candidate_modules(self, query: str, limit: int = 5) -> list[tuple]:
        search = str(query or "").strip()
        if not search:
            return []
        terms = [search]
        if " " in search:
            terms.append(search.split()[0])
        seen: set[str] = set()
        results: list[tuple] = []
        for term in terms:
            if self.msf.connected:
                source = self.msf.search_modules(term)
            else:
                lowered = term.lower()
                source = [
                    item for item in self._all
                    if lowered in item[1].lower() or lowered in str(item[2] or "").lower()
                ]
            for item in source:
                path = f"{item[0]}/{item[1]}"
                if path in seen or item[0] == "payload":
                    continue
                seen.add(path)
                results.append(item)
                if len(results) >= limit:
                    return results
        return results

    def _workspace_context_for_targets(self, targets: set[str]) -> dict[str, dict[str, str]]:
        workspace = load_workspace()
        entries = [
            target for target in workspace.get("targets", [])
            if isinstance(target, dict) and target.get("ip")
        ]
        return {
            target: {
                "status": str(
                    next((entry.get("status", "") for entry in entries if host_matches(target, str(entry.get("ip", "")))), "")
                ),
                "role": str(
                    next((entry.get("role", "") for entry in entries if host_matches(target, str(entry.get("ip", "")))), "")
                ),
                "note": str(
                    next((entry.get("note", "") for entry in entries if host_matches(target, str(entry.get("ip", "")))), "")
                )[:180],
            }
            for target in targets
        }

    def _scan_context_for_targets(self, targets: set[str]) -> dict[str, list[dict[str, str]]]:
        context = {target: [] for target in targets}
        for scan in reversed(load_scans()):
            for row in scan.get("results", []):
                if not isinstance(row, (list, tuple)) or len(row) < 5:
                    continue
                matched = find_matching_host(str(row[0]), context.keys())
                if matched is None:
                    continue
                context[matched].append(
                    {
                        "port": str(row[1]),
                        "service": str(row[3]),
                        "banner": str(row[4]),
                    }
                )
        return {target: rows[:10] for target, rows in context.items()}

    def _cred_context_for_targets(self, targets: set[str]) -> dict[str, dict[str, int]]:
        counts = {target: {"creds": 0, "users": 0} for target in targets}
        users: dict[str, set[str]] = {target: set() for target in targets}
        for cred in load_credentials():
            matched = find_matching_host(str(cred.get("host", "")), counts.keys())
            if matched is None:
                continue
            counts[matched]["creds"] += 1
            user = str(cred.get("user", "")).strip()
            if user:
                users[matched].add(user)
        for target in targets:
            counts[target]["users"] = len(users[target])
        return counts

    def _recent_service_summary(self) -> list[dict[str, Any]]:
        counts: Counter[str] = Counter()
        for scan in load_scans():
            for row in scan.get("results", []):
                if not isinstance(row, (list, tuple)) or len(row) < 4:
                    continue
                service = str(row[3]).strip().lower()
                if service and service != "unknown":
                    counts[service] += 1
        return [{"service": service, "count": count} for service, count in counts.most_common(8)]

    def _build_module_candidate(
        self,
        path: str,
        *,
        source: str,
        reason: str,
        target: str = "",
        port: str = "",
        severity: str = "info",
        cve: str = "",
        workspace_status: str = "",
        workspace_role: str = "",
        rank_hint: str = "normal",
        description_hint: str = "",
    ) -> dict[str, Any]:
        module_type, _, module_name = path.partition("/")
        info: dict[str, Any] = {}
        if self.msf.connected and module_type and module_name:
            info = self.msf.get_module_info(module_type, module_name) or {}
        rank = str(info.get("rank", rank_hint or "normal"))
        required_options = _required_option_names(info)
        description = str(info.get("description", description_hint)).strip()
        candidate = {
            "path": path,
            "type": module_type,
            "name": module_name.split("/")[-1] if module_name else path,
            "target": target,
            "port": port,
            "severity": severity,
            "cve": cve,
            "source": source,
            "reason": reason,
            "rank": rank,
            "payload_hint": _payload_hint(path),
            "required_options": required_options,
            "workspace_status": workspace_status,
            "workspace_role": workspace_role,
            "description": description[:220],
        }
        candidate["score"] = _module_score(candidate)
        return candidate

    def _build_module_candidates(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        findings = list(load_vulns())
        findings.sort(
            key=lambda item: (
                -_SEV_WEIGHT.get(str(item.get("severity", "info")).lower(), 1),
                -len(item.get("matched_exploits", [])),
                str(item.get("timestamp", "")),
            ),
            reverse=False,
        )
        priority_findings = findings[:6]
        targets = {str(item.get("host", "")).strip() for item in priority_findings if item.get("host")}
        if self._selected_detail.get("path"):
            targets.update(str(item.get("ip", "")).strip() for item in load_workspace().get("targets", []) if item.get("ip"))
        workspace_context = self._workspace_context_for_targets(targets)
        scan_context = self._scan_context_for_targets(targets)
        cred_context = self._cred_context_for_targets(targets)
        recent_services = self._recent_service_summary()

        candidates: dict[tuple[str, str, str], dict[str, Any]] = {}
        for finding in priority_findings:
            host = str(finding.get("host", "")).strip()
            matched_host = find_matching_host(host, workspace_context.keys()) or host
            port = str(finding.get("port", ""))
            severity = str(finding.get("severity", "info")).lower()
            reason_prefix = f"{severity.title()} finding on {host or 'target'}"
            for exploit in finding.get("matched_exploits", [])[:3]:
                path = str(exploit).strip()
                if not path:
                    continue
                candidate = self._build_module_candidate(
                    path,
                    source="matched_exploit",
                    reason=f"{reason_prefix}; directly matched to the finding.",
                    target=host,
                    port=port,
                    severity=severity,
                    cve=str(finding.get("cve", "")),
                    workspace_status=workspace_context.get(matched_host, {}).get("status", ""),
                    workspace_role=workspace_context.get(matched_host, {}).get("role", ""),
                )
                candidates[(candidate["path"], candidate["target"], candidate["port"])] = candidate

            query = str(finding.get("cve", "") or str(finding.get("name", "")).split(":", 1)[0]).strip()
            for module in self._search_candidate_modules(query, limit=4):
                path = f"{module[0]}/{module[1]}"
                key = (path, host, port)
                if key in candidates:
                    continue
                candidate = self._build_module_candidate(
                    path,
                    source="search_result",
                    reason=f"{reason_prefix}; MSF search matched '{query}'.",
                    target=host,
                    port=port,
                    severity=severity,
                    cve=str(finding.get("cve", "")),
                    workspace_status=workspace_context.get(matched_host, {}).get("status", ""),
                    workspace_role=workspace_context.get(matched_host, {}).get("role", ""),
                    rank_hint=str(module[3] or "normal"),
                    description_hint=str(module[2] or ""),
                )
                candidates[key] = candidate

        selected_path = str(self._selected_detail.get("path", "")).strip()
        if selected_path:
            selected_target = next(iter(targets), "")
            matched_target = find_matching_host(selected_target, workspace_context.keys()) or selected_target
            selected = self._build_module_candidate(
                selected_path,
                source="selected_module",
                reason="Currently highlighted in the Modules explorer.",
                target=selected_target,
                workspace_status=workspace_context.get(matched_target, {}).get("status", ""),
                workspace_role=workspace_context.get(matched_target, {}).get("role", ""),
                rank_hint=str(self._selected_detail.get("rank", "normal")),
                description_hint=str(self._selected_detail.get("info", {}).get("description", "")),
            )
            candidates[(selected["path"], selected["target"], selected["port"])] = selected

        candidate_list = sorted(
            candidates.values(),
            key=lambda item: (-int(item["score"]), str(item["path"]), str(item["target"])),
        )

        enriched_findings: list[dict[str, Any]] = []
        for finding in priority_findings:
            host = str(finding.get("host", "")).strip()
            matched_host = find_matching_host(host, workspace_context.keys()) or host
            host_scan = scan_context.get(matched_host, [])
            enriched_findings.append(
                {
                    "id": str(finding.get("id", "")),
                    "host": host,
                    "port": str(finding.get("port", "")),
                    "name": str(finding.get("name", "")),
                    "severity": str(finding.get("severity", "info")).lower(),
                    "cve": str(finding.get("cve", "")),
                    "matched_exploits": list(finding.get("matched_exploits", []))[:3],
                    "workspace_status": workspace_context.get(matched_host, {}).get("status", ""),
                    "workspace_role": workspace_context.get(matched_host, {}).get("role", ""),
                    "cred_count": int(cred_context.get(matched_host, {}).get("creds", 0)),
                    "scan_services": [str(item.get("service", "")) for item in host_scan[:5]],
                }
            )
        workspace_targets = [
            {
                "target": host,
                "status": info.get("status", ""),
                "role": info.get("role", ""),
                "note": info.get("note", ""),
            }
            for host, info in workspace_context.items()
        ]
        return candidate_list[:10], enriched_findings[:6], workspace_targets[:6], recent_services

    def _candidate_setup_commands(self, candidate: dict[str, Any]) -> list[str]:
        commands = [f"use {candidate.get('path', '')}"]
        if candidate.get("target"):
            commands.append(f"set RHOSTS {candidate.get('target', '')}")
        port = str(candidate.get("port", ""))
        port_number = port.split("/", 1)[0].strip() if "/" in port else port.strip()
        if port_number:
            commands.append(f"set RPORT {port_number}")
        payload = str(candidate.get("payload_hint", "")).strip()
        if payload and candidate.get("type") == "exploit":
            commands.append(f"set PAYLOAD {payload}")
        return commands

    def _collect_ai_module_context(self) -> tuple[dict[str, Any], dict[str, Any]]:
        search_query = self.query_one("#msearch", Input).value.strip()
        selected_path = str(self._selected_detail.get("path", "")).strip()
        selected_info = self._selected_detail.get("info", {}) if isinstance(self._selected_detail.get("info", {}), dict) else {}
        candidates, findings, workspace_targets, services = self._build_module_candidates()

        selection = {
            "selected_module": selected_path,
            "search_query": search_query,
            "module_count": len(self._all),
            "analysis_mode": "selected_module" if selected_path else "recommendation",
        }
        if selected_path:
            selection["selected_module_type"] = str(self._selected_detail.get("type", ""))
            selection["selected_module_rank"] = str(self._selected_detail.get("rank", ""))

        extra = {
            "selected_module_info": {
                "path": selected_path,
                "rank": str(selected_info.get("rank", self._selected_detail.get("rank", ""))),
                "platform": selected_info.get("platform", []),
                "arch": selected_info.get("arch", []),
                "description": str(selected_info.get("description", ""))[:220],
                "required_options": _required_option_names(selected_info),
            } if selected_path else {},
            "candidate_modules": candidates,
            "priority_findings": findings,
            "workspace_targets": workspace_targets,
            "recent_services": services,
            "priority_module": candidates[0] if candidates else {},
        }
        return selection, extra

    def _build_local_sections(self, extra: dict[str, Any]) -> list[tuple[str, list[str]]]:
        sections: list[tuple[str, list[str]]] = []
        candidates = extra.get("candidate_modules", [])
        if candidates:
            lines: list[str] = []
            for idx, candidate in enumerate(candidates[:5], start=1):
                lines.append(
                    f"[cyan]{idx}. {candidate.get('path', '')}[/cyan]  "
                    f"[dim]{candidate.get('target', 'no target')} {candidate.get('port', '')} "
                    f"score {candidate.get('score', 0)} rank {candidate.get('rank', 'normal')}[/dim]"
                )
                if candidate.get("reason"):
                    lines.append(f"  {candidate.get('reason')}")
                required = candidate.get("required_options", [])
                if required:
                    lines.append(f"  [dim]Required:[/dim] {', '.join(required[:5])}")
                if candidate.get("payload_hint"):
                    lines.append(f"  [dim]Payload:[/dim] {candidate.get('payload_hint')}")
            sections.append(("Priority Modules", lines))

        findings = extra.get("priority_findings", [])
        if findings:
            sections.append(
                (
                    "Finding Signals",
                    [
                        f"{item.get('severity', 'info').upper()} {item.get('host', '')}:{item.get('port', '')} - {item.get('name', '')}"
                        + (f" ({item.get('cve', '')})" if item.get("cve") else "")
                        for item in findings[:5]
                    ],
                )
            )

        workspace_targets = extra.get("workspace_targets", [])
        if workspace_targets:
            sections.append(
                (
                    "Workspace Targets",
                    [
                        f"{item.get('target', '')}: {item.get('status', 'Unknown')} / {item.get('role', '—')}"
                        for item in workspace_targets[:5]
                    ],
                )
            )

        recent_services = extra.get("recent_services", [])
        if recent_services:
            sections.append(
                (
                    "Recent Services",
                    [f"{item.get('service', '')}: {item.get('count', 0)} host(s)" for item in recent_services[:6]],
                )
            )
        return sections

    def _render_ai_fallback(self, extra: dict[str, Any]) -> None:
        log = self.query_one("#mod_ai_log", RichLog)
        for title, lines in self._build_local_sections(extra):
            if not lines:
                continue
            log.write(f"\n[bold white]{title}[/bold white]")
            for line in lines:
                log.write(f"  {line}")

    def _extract_ai_top_module(self, response, extra: dict[str, Any]) -> str:
        for recommendation in getattr(response, "recommendations", []):
            if recommendation.metadata:
                module_path = recommendation.metadata.get("module") or recommendation.metadata.get("module_path")
                if module_path:
                    return str(module_path)
        priority = extra.get("priority_module", {})
        return str(priority.get("path", "")) if isinstance(priority, dict) else ""

    def _collect_ai_commands(self, response, extra: dict[str, Any]) -> list[str]:
        commands: list[str] = []
        for command in getattr(response, "commands", []):
            if command.command and command.command not in commands:
                commands.append(command.command)
        for recommendation in getattr(response, "recommendations", []):
            for command in recommendation.commands:
                if command.command and command.command not in commands:
                    commands.append(command.command)
        if not commands:
            priority = extra.get("priority_module", {})
            if isinstance(priority, dict) and priority.get("path"):
                commands.extend(self._candidate_setup_commands(priority))
        return commands[:8]

    def _build_ai_note_content(self, extra: dict[str, Any]) -> str:
        lines = [
            f"# {self._last_ai_note_name or 'AI Module Recommendations'}",
            "",
            f"Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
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
            lines.extend(["## Suggested Setup", ""])
            for command in self._last_ai_commands:
                lines.append(f"- `{command}`")
            lines.append("")
        return "\n".join(lines)

    def _prepare_ai_recommendation(self) -> None:
        self._last_ai_module_path = ""
        self._last_ai_summary = ""
        self._last_ai_note_name = ""
        self._last_ai_note_content = ""
        self._last_ai_commands = []
        self._set_ai_actions_enabled(False)
        log = self.query_one("#mod_ai_log", RichLog)
        log.clear()
        log.write("[dim]Building module recommendations...[/dim]")
        self._set_ai_status("Building AI recommendations", "info")
        self.query_one("#mod_right_tabs", TabbedContent).active = "mod_tab_ai"

    def _render_ai_response(self, response, extra: dict[str, Any]) -> None:
        log = self.query_one("#mod_ai_log", RichLog)
        log.clear()
        self.query_one("#mod_right_tabs", TabbedContent).active = "mod_tab_ai"

        if not response.ok:
            log.write("[bold red]AI recommendation failed[/bold red]\n")
            if response.error:
                log.write(f"[dim]{response.error}[/dim]")
            self._render_ai_fallback(extra)
            self._set_ai_status("AI recommendation failed", "error")
            self._set_ai_actions_enabled(False)
            self.app.notify(
                response.error or "Modules AI recommendation failed.",
                title="Modules AI",
                severity="warning",
            )
            return

        summary = (response.summary or "").strip()
        top_module = self._extract_ai_top_module(response, extra)
        self._last_ai_module_path = top_module
        self._last_ai_summary = summary
        self._last_ai_commands = self._collect_ai_commands(response, extra)
        self._last_ai_note_name = f"AI Modules - {(top_module or 'Recommendations').split('/')[-1]}"

        log.write("[bold white]Summary[/bold white]")
        log.write(summary or "[dim]The AI returned no summary text. Showing local recommendations instead.[/dim]")

        if top_module:
            log.write(f"\n[bold yellow]Top Module[/bold yellow]\n  [white]{top_module}[/white]")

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
                for key, value in metadata.items():
                    if value in ("", None, [], {}):
                        continue
                    if isinstance(value, list):
                        value = ", ".join(str(item) for item in value[:5])
                    log.write(f"  [dim]{key}:[/dim] {value}")

        self._render_ai_fallback(extra)

        if self._last_ai_commands:
            log.write("\n[bold green]Suggested Setup[/bold green]")
            for command in self._last_ai_commands:
                log.write(f"  [green]$ {command}[/green]")

        self._last_ai_note_content = self._build_ai_note_content(extra)
        self._set_ai_actions_enabled(bool(self._last_ai_module_path or self._last_ai_commands or self._last_ai_summary))
        self._set_ai_status(
            f"Recommendation ready for {len(extra.get('candidate_modules', []))} candidate module(s)",
            "success",
        )
        self.app.notify(
            f"Modules AI recommendation ready for {len(extra.get('candidate_modules', []))} candidate module(s).",
            title="Modules AI",
        )

    @work(thread=True)
    def analyze_modules_ai(self) -> None:
        selection, extra = self._collect_ai_module_context()
        if not extra.get("candidate_modules") and not selection.get("selected_module"):
            self.app.call_from_thread(self._set_ai_status, "No module context available", "warning")
            self.app.call_from_thread(
                self.app.notify,
                "Load module data or gather vuln context before using Modules AI.",
                title="Modules AI",
                severity="warning",
            )
            return

        self.app.call_from_thread(self._prepare_ai_recommendation)
        response = self.app.ai.run(
            feature="Modules AI Recommender",
            tab_name="Modules",
            goal=(
                "Recommend the best Metasploit modules for the current findings, targets, and selected module context. "
                "Rank the strongest primary module, include fallbacks, payload ideas, key required options, and short pre-checks."
            ),
            selection=selection,
            extra=extra,
            constraints=[
                "Prioritize operator-ready module choices over generic exploitation theory.",
                "Prefer modules that align with the observed host, port, service, CVE, and matched exploit evidence.",
                "Recommend payloads only when they fit the module family.",
                "Include required options or pre-checks in recommendation metadata when possible.",
                "Only suggest staged setup commands, not automatic exploit execution.",
            ],
        )
        self.app.call_from_thread(self._render_ai_response, response, extra)

    def _send_ai_top_module_to_console(self) -> None:
        if not self._last_ai_commands and not self._last_ai_module_path:
            self._set_ai_status("No AI module recommendation available", "warning")
            return

        commands = self._last_ai_commands or [f"use {self._last_ai_module_path}"]
        preview = "\n".join(f"- {command}" for command in commands[:6])

        def _confirm_send() -> None:
            self.app.send_to_console("\n".join(commands))
            self._set_ai_status("Sent AI module setup to Console", "success")
            self.app.notify(
                "Sent AI-recommended module setup to the Console tab.",
                title="Modules AI",
            )

        self.app.confirm(
            "Send AI Module Setup",
            "Review the recommended module setup before injection:\n\n" + preview,
            _confirm_send,
            confirm_label="Send",
        )

    def _create_ai_module_note(self) -> None:
        if not (self._last_ai_summary or self._last_ai_module_path or self._last_ai_note_content):
            self._set_ai_status("No AI recommendation available for notes", "warning")
            return

        try:
            from metashell.tabs.notes import NotesTab

            notes_tab = self.app.query_one(NotesTab)
            notes_tab.programmatic_create(
                self._last_ai_note_name or "AI Module Recommendations",
                self._last_ai_note_content or "",
            )
            self._set_ai_status("AI module note created", "success")
            self.app.notify(
                "Created a note from the latest Modules AI recommendation.",
                title="Modules AI",
            )
        except Exception as exc:
            self._set_ai_status("Failed to create AI module note", "error")
            self.app.notify(
                f"Could not create AI module note: {exc}",
                title="Modules AI",
                severity="error",
            )

    # ── button / search ───────────────────────────────────────────────────

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "msrch":
            self._do_search()
        elif bid == "mreset":
            self.query_one("#msearch", Input).value = ""
            self._expanded.clear()
            self._refresh_tree()
        elif bid == "btn_use":
            if self._selected:
                m = self._lookup(self._selected)
                if m:
                    self.app.send_to_console(f"use {m[0]}/{m[1]}")
            else:
                self.query_one("#mdetlog", RichLog).write("\n[red]  Select a module first.[/red]\n")
        elif bid == "btn_mod_ai":
            self.analyze_modules_ai()
        elif bid == "btn_mod_ai_use":
            self._send_ai_top_module_to_console()
        elif bid == "btn_mod_ai_note":
            self._create_ai_module_note()

    def on_input_submitted(self, ev: Input.Submitted) -> None:
        if ev.input.id == "msearch":
            self._do_search()

    def _do_search(self) -> None:
        query = self.query_one("#msearch", Input).value.strip().lower()
        if not query:
            self._refresh_tree()
            return
        tbl = self.query_one("#tree_tbl", DataTable)
        tbl.clear()
        results = [m for m in self._all if query in m[1].lower() or query in (m[2] or "").lower()]
        for m in results:
            rs = self.RANK_STYLE.get(m[3], "white")
            tbl.add_row(Text(f"  📄  {m[0]}/{m[1]}", style=rs), key=f"M::{m[1]}")
        self.query_one("#tree_stat", Static).update(f"  [dim]{len(results)} results for '{query}'[/dim]")
