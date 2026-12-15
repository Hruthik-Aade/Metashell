from __future__ import annotations

import unittest


class SmokeImportTests(unittest.TestCase):
    def test_app_boot_overlay_and_major_tabs_import(self) -> None:
        from metashell.app import MetaShell
        from metashell.boot_overlay import BootOverlay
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

        app = MetaShell()
        overlay = BootOverlay()

        self.assertEqual(app.TITLE, "MetaShell")
        self.assertIsInstance(overlay, BootOverlay)
        self.assertIsNotNone(DashboardTab)
        self.assertIsNotNone(ConsoleTab)
        self.assertIsNotNone(SessionsTab)
        self.assertIsNotNone(ModulesTab)
        self.assertIsNotNone(HistoryTab)
        self.assertIsNotNone(WorkspaceTab)
        self.assertIsNotNone(NotesTab)
        self.assertIsNotNone(ScannerTab)
        self.assertIsNotNone(CredentialsTab)
        self.assertIsNotNone(PayloadsTab)
        self.assertIsNotNone(ListenersTab)
        self.assertIsNotNone(VulnScannerTab)
        self.assertIsNotNone(AutoExploitTab)
        self.assertIsNotNone(SettingsTab)


if __name__ == "__main__":
    unittest.main()
