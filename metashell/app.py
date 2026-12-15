"""MetaShell v2.7 — Main application class."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import (
    Button, Footer, Header, Input, RichLog, TabbedContent, TabPane,
)
from textual import work

from metashell.ai import AIEngine
from metashell.boot_overlay import BootOverlay
from metashell.msf_client import MsfClient
from metashell.ui import (
    ConfirmDialog,
    KeyboardHelpScreen,
    MetaShellCommandProvider,
    PaletteCommand,
)
from metashell.tabs.status_bar import StatusBar
from metashell.tabs.dashboard import DashboardTab
from metashell.tabs.console import ConsoleTab
from metashell.tabs.sessions import SessionsTab
from metashell.tabs.modules import ModulesTab
from metashell.tabs.history import HistoryTab
from metashell.tabs.workspace import WorkspaceTab
from metashell.tabs.notes import NotesTab
from metashell.tabs.scanner import ScannerTab
from metashell.tabs.credentials import CredentialsTab
from metashell.tabs.payloads import PayloadsTab
from metashell.tabs.listeners import ListenersTab
from metashell.tabs.vulns import VulnScannerTab
from metashell.tabs.autoexploit import AutoExploitTab
from metashell.tabs.settings import SettingsTab

CSS_PATH = Path(__file__).parent / "metashell.tcss"


class MetaShell(App):
    CSS_PATH = "metashell.tcss"
    COMMANDS = App.COMMANDS | {MetaShellCommandProvider}

    BINDINGS = [
        Binding("ctrl+q", "quit", "Quit"),
        Binding("ctrl+l", "clear", "Clear"),
        Binding("ctrl+d", "tab_dashboard", "Dashboard", show=False),
        Binding("ctrl+k", "command_palette", "Palette", show=False),
        Binding("alt+h", "keyboard_help", "Help", show=False),
        Binding("f1", "tab_console", "Console"),
        Binding("f2", "tab_sessions", "Sessions"),
        Binding("f3", "tab_modules", "Modules"),
        Binding("f4", "tab_history", "History"),
        Binding("f5", "tab_workspace", "Workspace"),
        Binding("f6", "tab_notes", "Notes"),
        Binding("f7", "tab_scanner", "Scanner"),
        Binding("f8", "tab_creds", "Creds"),
        Binding("f9", "tab_payloads", "Payloads"),
        Binding("f10", "tab_listeners", "Listeners"),
        Binding("f11", "tab_vulns", "Vulns"),
        Binding("f12", "tab_autoexploit", "AutoExp"),
        Binding("ctrl+comma", "tab_settings", "Settings"),
        # Alt+number shortcuts (alternative to F-keys)
        Binding("alt+1", "tab_console", "Console", show=False),
        Binding("alt+2", "tab_sessions", "Sessions", show=False),
        Binding("alt+3", "tab_modules", "Modules", show=False),
        Binding("alt+4", "tab_history", "History", show=False),
        Binding("alt+5", "tab_workspace", "Workspace", show=False),
        Binding("alt+6", "tab_notes", "Notes", show=False),
        Binding("alt+7", "tab_scanner", "Scanner", show=False),
        Binding("alt+8", "tab_creds", "Creds", show=False),
        Binding("alt+9", "tab_payloads", "Payloads", show=False),
        Binding("alt+0", "tab_listeners", "Listeners", show=False),
        Binding("alt+-", "tab_vulns", "Vulns", show=False),
        Binding("alt+=", "tab_autoexploit", "AutoExp", show=False),
        Binding("alt+left_square_bracket", "tab_settings", "Settings", show=False),
        # Utility shortcuts
        Binding("ctrl+r", "reload_sessions", "Refresh Sessions", show=False),
        Binding("ctrl+e", "export_notes", "Export Notes", show=False),
    ]

    TITLE = "MetaShell"
    SUB_TITLE = ""

    def __init__(self) -> None:
        super().__init__()
        self.ai = AIEngine()
        self.msf = MsfClient()
        self._boot_overlay: BootOverlay | None = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Horizontal(
            StatusBar(self.msf, id="status_bar"),
            Button("⚙", id="open_settings", variant="default"),
            id="status_row",
        )
        with TabbedContent(initial="tab_dashboard", id="tabs"):
            with TabPane("📊 Dashboard", id="tab_dashboard"):
                yield DashboardTab(self.msf)
            with TabPane("💻 Console", id="tab_console"):
                yield ConsoleTab(self.msf)
            with TabPane("🔌 Sessions", id="tab_sessions"):
                yield SessionsTab(self.msf)
            with TabPane("🧩 Modules", id="tab_modules"):
                yield ModulesTab(self.msf)
            with TabPane("🕘 History", id="tab_history"):
                yield HistoryTab(self.msf)
            with TabPane("🗂 Workspace", id="tab_workspace"):
                yield WorkspaceTab(self.msf)
            with TabPane("📝 Notes", id="tab_notes"):
                yield NotesTab(self.msf)
            with TabPane("📡 Scanner", id="tab_scanner"):
                yield ScannerTab()
            with TabPane("🔑 Creds", id="tab_creds"):
                yield CredentialsTab(self.msf)
            with TabPane("💣 Payloads", id="tab_payloads"):
                yield PayloadsTab(self.msf)
            with TabPane("📻 Listeners", id="tab_listeners"):
                yield ListenersTab(self.msf)
            with TabPane("⚠ Vulns", id="tab_vulns"):
                yield VulnScannerTab(self.msf)
            with TabPane("🎯 AutoExp", id="tab_autoexploit"):
                yield AutoExploitTab(self.msf)
            with TabPane("⚙ Settings", id="tab_settings"):
                yield SettingsTab()
        yield Footer()

    def on_mount(self) -> None:
        try:
            self.query_one("#tabs", TabbedContent).hide_tab("tab_settings")
        except Exception:
            pass
        self._present_boot_overlay()
        self.call_after_refresh(self._start_msf_background)

    def _present_boot_overlay(self) -> None:
        self._boot_overlay = BootOverlay()
        self.push_screen(self._boot_overlay)

    def on_button_pressed(self, ev: Button.Pressed) -> None:
        if ev.button.id == "open_settings":
            self.action_tab_settings()

    @work(thread=True)
    def _start_msf_background(self) -> None:
        def ui_ready() -> None:
            try:
                self.call_from_thread(self._on_msf_ready)
            except Exception:
                pass

        def ui_fail() -> None:
            try:
                self.call_from_thread(self._on_msf_fail)
            except Exception:
                pass

        def ui_progress(attempt: int, total: int, msg: str) -> None:
            try:
                overlay = self._boot_overlay
                if overlay is not None:
                    self.call_from_thread(overlay.update_boot_progress, attempt, total, msg)
            except Exception:
                pass

        self.msf.auto_connect_or_start(
            ready_cb=ui_ready, fail_cb=ui_fail, progress_cb=ui_progress,
        )

    def _on_msf_ready(self) -> None:
        try:
            console = self.query_one(ConsoleTab)
            console.show_ready()
            if self._boot_overlay is not None:
                self._boot_overlay.finish(True)
            self.msf._reconnect_cb = self._on_reconnect_event
            mtab = self.query_one(ModulesTab)
            mtab.query_one("#tree_tbl").display = False
            mtab.query_one("#mod_loader").display = True
            mtab.load_modules_async()
            self.query_one(SessionsTab).load_sessions_async()
            self.query_one(DashboardTab).refresh_dashboard()
        except Exception:
            pass

    def _on_msf_fail(self) -> None:
        try:
            console = self.query_one(ConsoleTab)
            console.show_fail()
            if self._boot_overlay is not None:
                self._boot_overlay.finish(False)
            self.query_one(ModulesTab).load_modules_async()
            self.query_one(DashboardTab).refresh_dashboard()
        except Exception:
            pass

    def _on_reconnect_event(self, state: str) -> None:
        """Called from the reconnect thread — push status to console."""
        msgs = {
            "reconnecting": "[bold yellow]⟳ Connection lost — attempting to reconnect…[/bold yellow]",
            "reconnected": "[bold green]✓ Reconnected to MSF RPC.[/bold green]",
            "failed": "[bold red]✗ Reconnect failed after 30 attempts.[/bold red]",
        }
        msg = msgs.get(state)
        if msg:
            try:
                self.call_from_thread(self.query_one(ConsoleTab).write_to_log, msg)
            except Exception:
                pass

    def on_unmount(self) -> None:
        self.msf.shutdown()

    def action_quit(self) -> None:
        self.msf.shutdown()
        self.exit()

    def action_clear(self) -> None:
        try:
            self.query_one("#clog", RichLog).clear()
        except Exception:
            pass

    def action_command_palette(self) -> None:
        super().action_command_palette()

    def action_keyboard_help(self) -> None:
        self.push_screen(KeyboardHelpScreen(self._keyboard_help_sections()))

    def action_open_dashboard_focus(self) -> None:
        self.action_tab_dashboard()
        self.action_focus_primary_action()

    def action_focus_primary_action(self) -> None:
        try:
            tabs = self.query_one("#tabs", TabbedContent)
            pane = self.query_one(f"#{tabs.active}", TabPane)
        except Exception:
            return

        candidates = []
        for selector in (".hero-action", ".primary-action", "Button"):
            try:
                candidates = list(pane.query(selector))
            except Exception:
                candidates = []
            if candidates:
                break

        for button in candidates:
            if not isinstance(button, Button):
                continue
            if not button.display or button.disabled:
                continue
            try:
                button.focus()
                return
            except Exception:
                continue

    def action_tab_console(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_console"
        try:
            self.query_one("#cinput", Input).focus()
        except Exception:
            pass

    def action_tab_dashboard(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_dashboard"
        try:
            self.query_one(DashboardTab).refresh_dashboard()
        except Exception:
            pass

    def action_tab_sessions(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_sessions"

    def action_tab_modules(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_modules"

    def action_tab_history(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_history"

    def action_tab_workspace(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_workspace"
        try:
            self.query_one(WorkspaceTab).load_targets()
        except Exception:
            pass

    def action_tab_notes(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_notes"

    def action_tab_scanner(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_scanner"

    def action_tab_creds(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_creds"

    def action_tab_payloads(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_payloads"

    def action_tab_listeners(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_listeners"

    def action_tab_vulns(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_vulns"

    def action_tab_autoexploit(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_autoexploit"

    def action_tab_settings(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_settings"
        self.action_focus_primary_action()

    def action_reload_sessions(self) -> None:
        try:
            self.query_one(SessionsTab).load_sessions_async()
        except Exception:
            pass

    def action_export_notes(self) -> None:
        try:
            self.query_one(NotesTab)._export_all()
        except Exception:
            pass

    def send_to_console(self, cmd: str) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab_console"
        try:
            console = self.query_one(ConsoleTab)
            parts = [part.strip() for part in cmd.splitlines() if part.strip()]
            if not parts:
                return
            self.query_one("#cinput", Input).value = ""
            console.inject_commands(parts)
            self.query_one("#cinput", Input).focus()
        except Exception:
            pass

    def apply_settings(self) -> None:
        try:
            self.ai.reload()
        except Exception:
            pass
        try:
            self.query_one(ConsoleTab).refresh_runtime_config()
        except Exception:
            pass
        try:
            self.query_one(ScannerTab).refresh_binaries()
        except Exception:
            pass
        try:
            self.query_one(PayloadsTab).refresh_binaries()
        except Exception:
            pass
        try:
            self.query_one(VulnScannerTab).refresh_binaries()
        except Exception:
            pass
        try:
            self.query_one(StatusBar).refresh_now()
        except Exception:
            pass
        try:
            self.query_one(DashboardTab).refresh_dashboard()
        except Exception:
            pass

    def test_ai_configuration(self) -> tuple[bool, str]:
        ok, message = self.ai.test_connection()
        self.notify(
            message,
            title="AI Foundation",
            severity="information" if ok else "warning",
        )
        return ok, message

    def confirm(
        self,
        title: str,
        body: str,
        on_confirm: Callable[[], None],
        *,
        confirm_label: str = "Confirm",
    ) -> None:
        def _after(result: bool | None) -> None:
            if result:
                on_confirm()

        self.push_screen(
            ConfirmDialog(title, body, confirm_label=confirm_label),
            callback=_after,
        )

    def restart_msf_connection(self) -> None:
        try:
            self.query_one(ConsoleTab).write_to_log(
                "[bold yellow]⟳ Applying updated Metasploit RPC settings...[/bold yellow]"
            )
        except Exception:
            pass
        self.notify(
            "Restarting Metasploit RPC connection with the current settings.",
            title="MetaShell",
        )
        self.msf.shutdown()
        self.msf.client = None
        self.msf.console = None
        self.msf.connected = False
        self.msf.starting = False
        self.msf.reconnecting = False
        self._present_boot_overlay()
        self.call_after_refresh(self._start_msf_background)

    def set_active_session(self, sid: str) -> None:
        console = self.query_one(ConsoleTab)
        console.active_session = sid
        console.query_one("#clog", RichLog).write(
            f"\n[bold magenta]► Interacting with Session {sid}[/bold magenta]\n"
            "[dim]Type 'background' to return to general console.[/dim]\n"
        )
        self.query_one("#tabs", TabbedContent).active = "tab_console"
        console.query_one("#cinput", Input).focus()

    def generate_target_note(self, ip: str) -> None:
        template = (
            f"# Target: {ip}\n\n"
            f"## 🔍 Reconnaissance\n"
            f"- **OS:** \n"
            f"- **Open Ports:**\n  - \n"
            f"- **Services:**\n  - \n\n"
            f"## 💥 Vulnerabilities\n"
            f"- \n\n"
            f"## 🔑 Loot & Credentials\n"
            f"- \n"
        )
        try:
            notes_tab = self.query_one(NotesTab)
            notes_tab.programmatic_create(ip, template)
            self.query_one("#tabs", TabbedContent).active = "tab_notes"
        except Exception:
            pass

    def iter_palette_commands(self) -> Iterable[PaletteCommand]:
        return [
            PaletteCommand("Open Dashboard", "Jump to the operations cockpit home screen", self.action_open_dashboard_focus),
            PaletteCommand("Open Console", "Jump to the live Metasploit console", self.action_tab_console),
            PaletteCommand("Open Sessions", "Review or interact with active sessions", self.action_tab_sessions),
            PaletteCommand("Open Modules", "Browse and search Metasploit modules", self.action_tab_modules),
            PaletteCommand("Open History", "Review and replay command history", self.action_tab_history),
            PaletteCommand("Open Workspace", "Review engagement targets and host posture", self.action_tab_workspace),
            PaletteCommand("Open Notes", "Open field notes and markdown workspace", self.action_tab_notes),
            PaletteCommand("Open Scanner", "Start or review recon scans", self.action_tab_scanner),
            PaletteCommand("Open Creds", "Review stored credentials", self.action_tab_creds),
            PaletteCommand("Open Payloads", "Generate payloads and launch handlers", self.action_tab_payloads),
            PaletteCommand("Open Listeners", "Review active handlers and jobs", self.action_tab_listeners),
            PaletteCommand("Open Vulns", "Review findings and exploit hints", self.action_tab_vulns),
            PaletteCommand("Open AutoExp", "Jump to exploit correlation and planning", self.action_tab_autoexploit),
            PaletteCommand("Open Settings", "Review RPC and tool configuration", self.action_tab_settings),
            PaletteCommand("Reload Sessions", "Refresh active Metasploit session data", self.action_reload_sessions),
            PaletteCommand("Export Notes", "Export all notes to markdown", self.action_export_notes),
            PaletteCommand("Reconnect MSF", "Restart the RPC connection using current settings", self.restart_msf_connection),
            PaletteCommand("Test AI", "Validate the configured AI foundation provider", self.test_ai_configuration),
            PaletteCommand("Keyboard Help", "Show keyboard shortcuts and shell actions", self.action_keyboard_help),
            PaletteCommand("Focus Primary Action", "Focus the main action in the current tab", self.action_focus_primary_action),
        ]

    def _keyboard_help_sections(self) -> list[tuple[str, list[tuple[str, str]]]]:
        return [
            (
                "Shell",
                [
                    ("Ctrl+K", "Open the command palette"),
                    ("Alt+H", "Open the keyboard help overlay"),
                    ("Ctrl+D", "Return to the Dashboard"),
                    ("Ctrl+,", "Open Settings"),
                    ("Ctrl+Q", "Quit MetaShell"),
                ],
            ),
            (
                "Navigation",
                [
                    ("F1 - F12", "Switch between primary tabs"),
                    ("Alt+1 - Alt+=", "Alternative quick tab switching"),
                    ("Ctrl+R", "Refresh sessions"),
                    ("Ctrl+E", "Export notes"),
                    ("Primary Action", "Use the palette entry to focus the main button in the active tab"),
                ],
            ),
            (
                "Console + Workflow",
                [
                    ("Enter", "Run the current console or shell command"),
                    ("Up / Down", "Cycle command history where supported"),
                    ("Dashboard", "Use it as the launch point for recon, findings, and session work"),
                    ("Palette", "Jump to tabs, reconnect MSF, and run app-level actions"),
                ],
            ),
        ]
