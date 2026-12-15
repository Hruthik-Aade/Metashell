from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from metashell.tabs.modules import ModulesTab


class _FakeMsf:
    def __init__(self) -> None:
        self.connected = True

    def search_modules(self, query: str) -> list[tuple]:
        q = query.lower()
        if "cve-2020-1234" in q or "smb" in q:
            return [
                ("exploit", "linux/samba/is_known_pipename", "SMB exploit", "great"),
                ("auxiliary", "scanner/smb/smb_ms17_010", "SMB checker", "normal"),
            ]
        if "drupal" in q:
            return [
                ("exploit", "unix/webapp/drupal_drupalgeddon2", "Drupal exploit", "excellent"),
            ]
        return []

    def get_module_info(self, mtype: str, mname: str) -> dict:
        info_map = {
            ("exploit", "linux/samba/is_known_pipename"): {
                "rank": "great",
                "description": "Remote code execution against Samba.",
                "options": {
                    "RHOSTS": {"required": True, "advanced": False},
                    "RPORT": {"required": True, "advanced": False},
                    "SMBUser": {"required": False, "advanced": False},
                },
                "platform": ["linux"],
                "arch": ["x64"],
            },
            ("exploit", "unix/webapp/drupal_drupalgeddon2"): {
                "rank": "excellent",
                "description": "Drupal RCE exploit.",
                "options": {
                    "RHOSTS": {"required": True, "advanced": False},
                    "TARGETURI": {"required": True, "advanced": False},
                },
                "platform": ["unix"],
                "arch": ["cmd"],
            },
            ("auxiliary", "scanner/smb/smb_ms17_010"): {
                "rank": "normal",
                "description": "SMB vulnerability scanner.",
                "options": {
                    "RHOSTS": {"required": True, "advanced": False},
                },
                "platform": ["windows"],
                "arch": [],
            },
        }
        return info_map.get((mtype, mname), {"rank": "normal", "description": "", "options": {}})


class ModulesTabTests(unittest.TestCase):
    @patch("metashell.tabs.modules.load_credentials")
    @patch("metashell.tabs.modules.load_scans")
    @patch("metashell.tabs.modules.load_workspace")
    @patch("metashell.tabs.modules.load_vulns")
    def test_collect_ai_module_context_prioritizes_matched_exploit_candidates(
        self,
        mock_load_vulns,
        mock_load_workspace,
        mock_load_scans,
        mock_load_credentials,
    ) -> None:
        mock_load_vulns.return_value = [
            {
                "id": "finding-1",
                "host": "portal.example.com",
                "port": "445/tcp",
                "name": "SMB RCE Candidate",
                "severity": "high",
                "cve": "CVE-2020-1234",
                "matched_exploits": ["exploit/linux/samba/is_known_pipename"],
                "timestamp": "2026-04-14 11:00:00",
            },
            {
                "id": "finding-2",
                "host": "https://portal.example.com/",
                "port": "443/tcp",
                "name": "Drupal Detect",
                "severity": "medium",
                "cve": "",
                "matched_exploits": [],
                "timestamp": "2026-04-14 12:00:00",
            },
        ]
        mock_load_workspace.return_value = {
            "targets": [
                {"ip": "https://portal.example.com/", "status": "Vulnerable", "role": "Web", "note": "Primary target"}
            ]
        }
        mock_load_scans.return_value = [
            {
                "results": [
                    ("portal.example.com", "445/tcp", "open", "smb", "Samba"),
                    ("portal.example.com", "443/tcp", "open", "https", "Apache"),
                ]
            }
        ]
        mock_load_credentials.return_value = [
            {"host": "portal.example.com", "user": "admin"},
        ]

        tab = ModulesTab(msf=_FakeMsf())
        tab._all = [
            ("exploit", "linux/samba/is_known_pipename", "SMB exploit", "great"),
            ("auxiliary", "scanner/smb/smb_ms17_010", "SMB checker", "normal"),
        ]
        tab.query_one = lambda selector, _cls=None: SimpleNamespace(value="")  # type: ignore[method-assign]

        selection, extra = tab._collect_ai_module_context()

        self.assertEqual(selection["analysis_mode"], "recommendation")
        self.assertTrue(extra["candidate_modules"])
        self.assertEqual(extra["priority_module"]["path"], "exploit/linux/samba/is_known_pipename")
        self.assertEqual(extra["priority_module"]["target"], "portal.example.com")
        self.assertIn("RHOSTS", extra["priority_module"]["required_options"])
        self.assertEqual(extra["priority_findings"][0]["cred_count"], 1)
        self.assertEqual(extra["workspace_targets"][0]["status"], "Vulnerable")


if __name__ == "__main__":
    unittest.main()
