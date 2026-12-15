from __future__ import annotations

import unittest
from unittest.mock import patch

from metashell.tabs.workspace import WorkspaceTab


class WorkspaceTabTests(unittest.TestCase):
    @patch("metashell.tabs.workspace.load_credentials")
    @patch("metashell.tabs.workspace.load_vuln_history")
    @patch("metashell.tabs.workspace.load_vulns")
    @patch("metashell.tabs.workspace.load_scans")
    def test_collect_target_intel_matches_url_variants_and_aggregates_context(
        self,
        mock_load_scans,
        mock_load_vulns,
        mock_load_vuln_history,
        mock_load_credentials,
    ) -> None:
        mock_load_scans.return_value = [
            {
                "time": "2026-04-14 10:00:00",
                "target": "https://portal.example.com/",
                "ports": "-sV",
                "results": [
                    ("portal.example.com", "443/tcp", "open", "https", "nginx", "Linux"),
                    ("portal.example.com", "443/tcp", "open", "https", "nginx", "Linux"),
                    ("10.0.0.8", "22/tcp", "open", "ssh", "OpenSSH", "Linux"),
                ],
            },
            {
                "time": "2026-04-14 12:00:00",
                "target": "portal.example.com",
                "ports": "-Pn",
                "results": [
                    ("https://portal.example.com/", "8443/tcp", "open", "https", "apache", "Linux"),
                ],
            },
        ]
        mock_load_vulns.return_value = [
            {"host": "portal.example.com", "severity": "low", "name": "Weak TLS"},
            {"host": "https://portal.example.com/", "severity": "critical", "name": "Admin Exposure"},
        ]
        mock_load_vuln_history.return_value = [
            {
                "time": "2026-04-14 13:00:00",
                "engine": "nuclei",
                "profile": "full_audit",
                "findings": [
                    {"host": "https://portal.example.com/", "name": "Admin Exposure"},
                    {"host": "other.example.com", "name": "Other"},
                ],
            }
        ]
        mock_load_credentials.return_value = [
            {"host": "portal.example.com", "user": "admin", "secret": "Sup3rSecret!"},
        ]

        tab = WorkspaceTab(msf=object())
        intel = tab._collect_target_intel("https://portal.example.com/")

        self.assertEqual(len(intel["scan_runs"]), 2)
        self.assertEqual(len(intel["ports"]), 2)
        self.assertEqual(intel["ports"][0]["port"], "443/tcp")
        self.assertEqual(intel["ports"][1]["port"], "8443/tcp")
        self.assertEqual(intel["services"], ["https"])
        self.assertEqual(intel["os_hints"], ["Linux"])
        self.assertEqual(intel["current_vulns"][0]["name"], "Admin Exposure")
        self.assertEqual(intel["vuln_runs"][0]["count"], 1)
        self.assertEqual(intel["creds"][0]["user"], "admin")


if __name__ == "__main__":
    unittest.main()
