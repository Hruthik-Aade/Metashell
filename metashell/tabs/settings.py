"""Application settings tab for RPC and external tool configuration."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Input, Label, RichLog, Select, Static

from metashell.config import (
    AI_AUDIT_FILE,
    ENV_FILE_CANDIDATES,
    SETTINGS_FILE,
    SQLITE_STORAGE_FILE,
    apply_runtime_settings,
    get_loaded_env_files,
    is_env_password_override_active,
    load_settings,
    reset_settings,
    resolve_ai_api_key,
    reload_env_files,
    save_settings,
)
from metashell.health import build_health_snapshot
from metashell.validation import validate_port
from metashell.ui import SectionHeader, StatusBanner


class SettingsTab(Horizontal):
    DEFAULT_CSS = (
        "SettingsTab { height: 1fr; width: 1fr; } "
        "SettingsTab #set_left { width: 52%; height: 1fr; border-right: solid #1e1e1e; } "
        "SettingsTab #set_right { width: 48%; height: 1fr; } "
        "SettingsTab VerticalScroll { scrollbar-gutter: stable; } "
        "SettingsTab .set-row { height: auto; padding: 0 1 1 1; } "
        "SettingsTab .set-field { width: 1fr; } "
        "SettingsTab #set_status { min-height: 3; } "
        "SettingsTab #set_hint { margin-top: 1; } "
        "SettingsTab #set_log { height: 1fr; background: #050505; border: solid #1a1a1a; padding: 0 1; } "
    )

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="set_left"):
            yield SectionHeader(
                "Settings",
                Button("Save & Apply", id="set_save", variant="success"),
                Button("Reload", id="set_reload", variant="primary"),
                Button("Test AI", id="set_ai_test", variant="primary"),
                Button("Reset", id="set_reset", variant="warning"),
                Button("Reconnect MSF", id="set_reconnect", variant="error"),
                subtitle="Adjust RPC connectivity and binary paths without leaving the TUI.",
            )
            yield StatusBanner("", id="set_status")
            yield Horizontal(
                Label(" RPC Host:", classes="flbl"),
                Input(id="set_host", classes="set-field", placeholder="127.0.0.1"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" RPC Port:", classes="flbl"),
                Input(id="set_port", classes="set-field", placeholder="55553"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" Password:", classes="flbl"),
                Input(id="set_password", classes="set-field", placeholder="MSF RPC password", password=True),
                classes="set-row",
            )
            yield Horizontal(
                Label(" SSL:     ", classes="flbl"),
                Select(
                    [("Enabled", "true"), ("Disabled", "false")],
                    value="true",
                    id="set_ssl",
                    allow_blank=False,
                ),
                classes="set-row",
            )
            yield Horizontal(
                Label(" Nmap:    ", classes="flbl"),
                Input(id="set_nmap", classes="set-field", placeholder="leave blank for auto-detect"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" msfrpcd: ", classes="flbl"),
                Input(id="set_msfrpcd", classes="set-field", placeholder="leave blank for auto-detect"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" msfvenom:", classes="flbl"),
                Input(id="set_msfvenom", classes="set-field", placeholder="leave blank for auto-detect"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" Nuclei:  ", classes="flbl"),
                Input(id="set_nuclei", classes="set-field", placeholder="leave blank for auto-detect"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" SQLMap:  ", classes="flbl"),
                Input(id="set_sqlmap", classes="set-field", placeholder="leave blank for auto-detect"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" AI Prov: ", classes="flbl"),
                Select(
                    [
                        ("Disabled", "disabled"),
                        ("Mock", "mock"),
                        ("OpenAI", "openai"),
                        ("Gemini", "gemini"),
                    ],
                    value="disabled",
                    id="set_ai_provider",
                    allow_blank=False,
                ),
                classes="set-row",
            )
            yield Horizontal(
                Label(" AI Model:", classes="flbl"),
                Input(id="set_ai_model", classes="set-field", placeholder="gpt-5.4-mini or gemini-2.5-flash"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" AI Key:  ", classes="flbl"),
                Input(id="set_ai_key_env", classes="set-field", placeholder="OPENAI_API_KEY or GEMINI_API_KEY"),
                classes="set-row",
            )
            yield Horizontal(
                Label(" Approval:", classes="flbl"),
                Select(
                    [("Always", "always"), ("High Risk", "high_risk"), ("Never", "never")],
                    value="always",
                    id="set_ai_approval",
                    allow_blank=False,
                ),
                classes="set-row",
            )
            yield Horizontal(
                Label(" AI Mode: ", classes="flbl"),
                Select(
                    [
                        ("Suggest Only", "suggest_only"),
                        ("Approved Actions", "approved_actions"),
                        ("Controlled Automation", "controlled_automation"),
                    ],
                    value="suggest_only",
                    id="set_ai_mode",
                    allow_blank=False,
                ),
                classes="set-row",
            )
            yield Horizontal(
                Label(" Store:   ", classes="flbl"),
                Select(
                    [("JSON Files", "json"), ("SQLite", "sqlite")],
                    value="json",
                    id="set_storage_backend",
                    allow_blank=False,
                ),
                classes="set-row",
            )
            yield Horizontal(
                Label(" DB Path: ", classes="flbl"),
                Input(id="set_storage_path", classes="set-field", placeholder=SQLITE_STORAGE_FILE),
                classes="set-row",
            )
            yield Static(
                f"  [dim]Settings file:[/dim] {SETTINGS_FILE}\n"
                f"  [dim]AI audit file:[/dim] {AI_AUDIT_FILE}\n"
                f"  [dim]SQLite file:[/dim] {SQLITE_STORAGE_FILE}\n"
                f"  [dim]Env files:[/dim] {', '.join(ENV_FILE_CANDIDATES)}\n"
                "  [dim]Leave tool paths blank to use Homebrew paths or PATH.[/dim]",
                id="set_hint",
                classes="dbox",
            )
        with Vertical(id="set_right"):
            yield SectionHeader(
                "Runtime Notes",
                subtitle="Current configuration behavior, overrides, and workflow hints.",
            )
            yield RichLog(id="set_log", highlight=True, markup=True, wrap=True)

    def on_mount(self) -> None:
        self.call_after_refresh(self._finish_mount)

    def _finish_mount(self) -> None:
        self._load_into_form()
        self._render_notes()

    def _load_into_form(self) -> None:
        reload_env_files()
        settings = load_settings()
        self.query_one("#set_host", Input).value = str(settings["msf_host"])
        self.query_one("#set_port", Input).value = str(settings["msf_port"])
        self.query_one("#set_password", Input).value = str(settings["msf_password"])
        self.query_one("#set_ssl", Select).value = "true" if settings["msf_ssl"] else "false"
        self.query_one("#set_nmap", Input).value = str(settings.get("nmap_path", ""))
        self.query_one("#set_msfrpcd", Input).value = str(settings.get("msfrpcd_path", ""))
        self.query_one("#set_msfvenom", Input).value = str(settings.get("msfvenom_path", ""))
        self.query_one("#set_nuclei", Input).value = str(settings.get("nuclei_path", ""))
        self.query_one("#set_sqlmap", Input).value = str(settings.get("sqlmap_path", ""))
        self.query_one("#set_ai_provider", Select).value = str(settings.get("ai_provider", "disabled"))
        self.query_one("#set_ai_model", Input).value = str(settings.get("ai_model", "gpt-5.4-mini"))
        self.query_one("#set_ai_key_env", Input).value = str(settings.get("ai_api_key_env", "OPENAI_API_KEY"))
        self.query_one("#set_ai_approval", Select).value = str(settings.get("ai_approval_mode", "always"))
        self.query_one("#set_ai_mode", Select).value = str(settings.get("ai_execution_mode", "suggest_only"))
        self.query_one("#set_storage_backend", Select).value = str(settings.get("storage_backend", "json"))
        self.query_one("#set_storage_path", Input).value = str(settings.get("storage_path", SQLITE_STORAGE_FILE))
        self._set_status("Loaded settings")

    def _render_notes(self) -> None:
        reload_env_files()
        settings = load_settings()
        log = self.query_one("#set_log", RichLog)
        log.clear()
        log.write("\n [bold magenta]Runtime[/bold magenta]\n")
        log.write(f" [cyan]Settings file:[/cyan]  {SETTINGS_FILE}")
        loaded_env = get_loaded_env_files()
        if loaded_env:
            log.write(f" [cyan]Env files:[/cyan]   {', '.join(loaded_env)}")
        else:
            log.write(" [cyan]Env files:[/cyan]   [dim]none loaded[/dim]")
        log.write(
            f" [cyan]Password source:[/cyan]  "
            f"{'MSF_PASS' if is_env_password_override_active() else 'saved settings'}"
        )
        if is_env_password_override_active():
            log.write(" [yellow]Environment override active[/yellow]")
        try:
            ai_status = self.app.ai.status()
            log.write("\n [bold magenta]AI Foundation[/bold magenta]\n")
            log.write(f" [cyan]Provider:[/cyan]  {ai_status['provider']}")
            log.write(f" [cyan]Model:[/cyan]     {ai_status['model']}")
            log.write(f" [cyan]Approval:[/cyan]  {ai_status['approval_mode']}")
            log.write(f" [cyan]Mode:[/cyan]      {ai_status['execution_mode']}")
            log.write(f" [cyan]Key env:[/cyan]   {ai_status['api_key_env']}")
            log.write(
                f" [cyan]Key status:[/cyan] "
                f"{'[green]present[/green]' if ai_status['api_key_present'] else '[yellow]missing[/yellow]'}"
            )
            if resolve_ai_api_key():
                log.write(
                    f" [cyan]Key source:[/cyan]  "
                    f"{'[green].env loaded[/green]' if loaded_env else '[green]shell environment[/green]'}"
                )
            log.write(f" [cyan]Audit:[/cyan]     {AI_AUDIT_FILE}")
            log.write(f" [cyan]Storage:[/cyan]   {settings.get('storage_backend', 'json')}")
            log.write(f" [cyan]DB Path:[/cyan]   {settings.get('storage_path', SQLITE_STORAGE_FILE)}")
        except Exception:
            pass
        try:
            health = build_health_snapshot(settings=settings, msf=getattr(self.app, "msf", None), ai_engine=getattr(self.app, "ai", None))
            log.write("\n [bold magenta]Health Snapshot[/bold magenta]\n")
            rpc = health["rpc"]
            ai = health["ai"]
            storage = health["storage"]
            log.write(
                f" [cyan]RPC:[/cyan]       "
                f"[{'green' if rpc['level'] == 'success' else 'yellow'}]{rpc['status']}[/{'green' if rpc['level'] == 'success' else 'yellow'}]  "
                f"[dim]{rpc['detail']}[/dim]"
            )
            log.write(
                f" [cyan]AI:[/cyan]        "
                f"[{'green' if ai['level'] == 'success' else 'yellow'}]{ai['provider']}[/{'green' if ai['level'] == 'success' else 'yellow'}]  "
                f"[dim]{ai['detail']}[/dim]"
            )
            log.write(
                f" [cyan]Storage:[/cyan]   "
                f"[{'green' if storage['level'] == 'success' else 'yellow'}]{storage['backend']}[/{'green' if storage['level'] == 'success' else 'yellow'}]  "
                f"[dim]{storage['detail']}[/dim]"
            )
            log.write(" [cyan]Binaries:[/cyan]")
            for name, item in health["binaries"].items():
                colour = "green" if item["present"] else "yellow"
                status = "ok" if item["present"] else "missing"
                log.write(f"   [dim]-[/dim] {name}: [{colour}]{status}[/{colour}] [dim]{item['path']}[/dim]")
        except Exception:
            pass

    def _set_status(self, text: str, level: str = "info") -> None:
        self.query_one("#set_status", StatusBanner).set_status(text, level)

    def _read_form(self) -> dict | None:
        host = self.query_one("#set_host", Input).value.strip()
        port = self.query_one("#set_port", Input).value.strip()
        password = self.query_one("#set_password", Input).value
        ssl_value = self.query_one("#set_ssl", Select).value

        if not host:
            self._set_status("RPC host is required", "error")
            return None
        port_err = validate_port(port)
        if port_err:
            self._set_status(port_err, "error")
            return None

        return {
            "msf_host": host,
            "msf_port": int(port),
            "msf_password": password,
            "msf_ssl": ssl_value == "true",
            "nmap_path": self.query_one("#set_nmap", Input).value.strip(),
            "msfrpcd_path": self.query_one("#set_msfrpcd", Input).value.strip(),
            "msfvenom_path": self.query_one("#set_msfvenom", Input).value.strip(),
            "nuclei_path": self.query_one("#set_nuclei", Input).value.strip(),
            "sqlmap_path": self.query_one("#set_sqlmap", Input).value.strip(),
            "ai_provider": str(self.query_one("#set_ai_provider", Select).value),
            "ai_model": self.query_one("#set_ai_model", Input).value.strip(),
            "ai_api_key_env": self.query_one("#set_ai_key_env", Input).value.strip(),
            "ai_approval_mode": str(self.query_one("#set_ai_approval", Select).value),
            "ai_execution_mode": str(self.query_one("#set_ai_mode", Select).value),
            "storage_backend": str(self.query_one("#set_storage_backend", Select).value),
            "storage_path": self.query_one("#set_storage_path", Input).value.strip(),
        }

    def _save_and_apply(self) -> None:
        settings = self._read_form()
        if settings is None:
            return
        reload_env_files()
        active = save_settings(settings)
        apply_runtime_settings(active)
        self.app.apply_settings()
        self._render_notes()
        self._set_status("Settings applied", "success")
        self.app.notify("Settings saved and applied.", title="Settings")

    def _reset_defaults(self) -> None:
        active = reset_settings()
        apply_runtime_settings(active)
        self._load_into_form()
        self.app.apply_settings()
        self._render_notes()
        self._set_status("Defaults restored", "success")
        self.app.notify("Settings reset to defaults.", title="Settings", severity="warning")

    @work(thread=True)
    def _run_ai_test(self) -> None:
        self.app.call_from_thread(self._set_status, "Testing AI connection...", "info")
        reload_env_files()
        ok, message = self.app.test_ai_configuration()
        self.app.call_from_thread(
            self._set_status,
            message,
            "success" if ok else "warning",
        )
        self.app.call_from_thread(self._render_notes)

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        bid = ev.button.id
        if bid == "set_save":
            self._save_and_apply()
        elif bid == "set_reload":
            reload_env_files()
            self._load_into_form()
            self._render_notes()
        elif bid == "set_ai_test":
            self._run_ai_test()
        elif bid == "set_reset":
            self._reset_defaults()
        elif bid == "set_reconnect":
            self.app.restart_msf_connection()
            self._set_status("Restarting RPC connection", "warning")
