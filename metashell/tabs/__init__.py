"""Tab widget re-exports for convenient importing."""

from metashell.tabs.status_bar import StatusBar
from metashell.tabs.scanner import ScannerTab
from metashell.tabs.console import ConsoleTab
from metashell.tabs.sessions import SessionsTab
from metashell.tabs.modules import ModulesTab
from metashell.tabs.history import HistoryTab
from metashell.tabs.workspace import WorkspaceTab
from metashell.tabs.notes import NotesTab
from metashell.tabs.credentials import CredentialsTab
from metashell.tabs.payloads import PayloadsTab
from metashell.tabs.listeners import ListenersTab
from metashell.tabs.vulns import VulnScannerTab
from metashell.tabs.autoexploit import AutoExploitTab

__all__ = [
    "StatusBar",
    "ScannerTab",
    "ConsoleTab",
    "SessionsTab",
    "ModulesTab",
    "HistoryTab",
    "WorkspaceTab",
    "NotesTab",
    "CredentialsTab",
    "PayloadsTab",
    "ListenersTab",
    "VulnScannerTab",
    "AutoExploitTab",
]
