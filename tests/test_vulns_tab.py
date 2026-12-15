from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from metashell.tabs.vulns import VulnScannerTab


class VulnScannerTabTests(unittest.TestCase):
    @patch("metashell.tabs.vulns.load_scans")
    @patch("metashell.tabs.vulns.load_credentials")
    @patch("metashell.tabs.vulns.load_workspace")
    def test_context_helpers_match_hosts_across_url_and_plain_forms(
        self,
        mock_load_workspace,
        mock_load_credentials,
        mock_load_scans,
    ) -> None:
        mock_load_scans.return_value = [
            {
                "results": [
                    ("portal.example.com", "443/tcp", "open", "https", "nginx"),
                    ("portal.example.com", "8443/tcp", "open", "https", "apache"),
                    ("other.example.com", "80/tcp", "open", "http", "nginx"),
                ]
            }
        ]
        mock_load_credentials.return_value = [
            {"host": "https://portal.example.com/", "user": "admin"},
            {"host": "portal.example.com", "user": "operator"},
            {"host": "portal.example.com", "user": "admin"},
        ]
        mock_load_workspace.return_value = {
            "targets": [
                {
                    "ip": "https://portal.example.com/",
                    "status": "Vulnerable",
                    "role": "Web",
                    "note": "x" * 220,
                }
            ]
        }

        tab = VulnScannerTab(msf=object())
        hosts = {"portal.example.com"}

        scan_context = tab._scan_context_for_hosts(hosts)
        cred_context = tab._cred_context_for_hosts(hosts)
        workspace_context = tab._workspace_context_for_hosts(hosts)

        self.assertEqual(len(scan_context["portal.example.com"]), 2)
        self.assertEqual(cred_context["portal.example.com"]["creds"], 3)
        self.assertEqual(cred_context["portal.example.com"]["users"], 2)
        self.assertEqual(workspace_context["portal.example.com"]["status"], "Vulnerable")
        self.assertEqual(workspace_context["portal.example.com"]["role"], "Web")
        self.assertEqual(len(workspace_context["portal.example.com"]["note"]), 180)

    @patch("metashell.tabs.vulns.load_scans")
    @patch("metashell.tabs.vulns.load_credentials")
    @patch("metashell.tabs.vulns.load_workspace")
    def test_collect_ai_vuln_context_ranks_highest_exploitability_finding_first(
        self,
        mock_load_workspace,
        mock_load_credentials,
        mock_load_scans,
    ) -> None:
        mock_load_scans.return_value = [
            {
                "results": [
                    ("portal.example.com", "443/tcp", "open", "https", "nginx"),
                    ("portal.example.com", "445/tcp", "open", "microsoft-ds", "Samba"),
                ]
            }
        ]
        mock_load_credentials.return_value = [
            {"host": "portal.example.com", "user": "admin"},
            {"host": "https://portal.example.com/", "user": "analyst"},
        ]
        mock_load_workspace.return_value = {
            "targets": [
                {
                    "ip": "https://portal.example.com/",
                    "status": "Vulnerable",
                    "role": "Web",
                    "note": "Important target",
                }
            ]
        }

        findings = [
            {
                "id": "finding-low",
                "host": "https://portal.example.com/",
                "port": "443/tcp",
                "name": "Weak TLS",
                "severity": "low",
                "cve": "",
                "engine": "nuclei",
                "confidence": "confirmed",
                "description": "Weak transport configuration.",
                "matched_exploits": [],
            },
            {
                "id": "finding-top",
                "host": "portal.example.com",
                "port": "445/tcp",
                "name": "SMB RCE Candidate",
                "severity": "high",
                "cve": "CVE-2020-1234",
                "engine": "msf",
                "confidence": "confirmed",
                "description": "Potential remote code execution path.",
                "matched_exploits": ["exploit/linux/samba/is_known_pipename"],
            },
        ]

        tab = VulnScannerTab(msf=object())
        tab._visible_findings = lambda: findings
        tab._highlighted_finding_id = "finding-top"
        tab._filter_sev = "all"

        def _query_one(selector: str, _cls: object) -> SimpleNamespace:
            values = {
                "#vs_target": "https://portal.example.com/",
                "#vs_engine": "all",
                "#vs_profile": "full_audit",
            }
            return SimpleNamespace(value=values[selector])

        tab.query_one = _query_one  # type: ignore[method-assign]

        selection, extra = tab._collect_ai_vuln_context()
        focus_selection, focus_extra = tab._collect_ai_vuln_context(focus_selected=True)

        self.assertEqual(selection["target"], "https://portal.example.com/")
        self.assertEqual(extra["finding_count"], 2)
        self.assertEqual(extra["priority_finding"]["id"], "finding-top")
        self.assertEqual(extra["priority_finding"]["workspace_role"], "Web")
        self.assertEqual(extra["priority_finding"]["cred_count"], 2)
        self.assertTrue(extra["priority_finding"]["suggested_commands"])
        self.assertEqual(focus_selection["analysis_mode"], "selected_finding")
        self.assertEqual(focus_selection["focus_finding"], "finding-top")
        self.assertEqual(focus_extra["finding_count"], 1)
        self.assertEqual(focus_extra["priority_finding"]["id"], "finding-top")


if __name__ == "__main__":
    unittest.main()
