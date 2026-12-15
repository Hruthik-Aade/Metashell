from __future__ import annotations

import os
import tempfile
import unittest
from unittest.mock import patch

from metashell.tabs.scanner import ScannerTab


_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.10.10.10" addrtype="ipv4"/>
    <os>
      <osmatch name="Linux 5.x" accuracy="98"/>
    </os>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24.0"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class ScannerParsingTests(unittest.TestCase):
    def test_parse_nmap_xml_returns_rows_host_counts_and_os(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = os.path.join(tmp, "scan.xml")
            with open(xml_path, "w", encoding="utf-8") as handle:
                handle.write(_NMAP_XML)

            scanner = ScannerTab()
            results, hosts_up, hosts_down, os_info = scanner._parse_nmap_xml(xml_path)

        self.assertEqual(hosts_up, 1)
        self.assertEqual(hosts_down, 0)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0][0], "10.10.10.10")
        self.assertEqual(results[0][1], "22/tcp")
        self.assertEqual(os_info["10.10.10.10"], "Linux 5.x (98%)")

    def test_rows_for_host_matches_plain_host_and_url_variant(self) -> None:
        scanner = ScannerTab()
        rows = [
            ("www.example.com", "80/tcp", "open", "http", "nginx", ""),
            ("10.10.10.10", "22/tcp", "open", "ssh", "OpenSSH", ""),
        ]

        matches = scanner._rows_for_host("https://www.example.com/", rows)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][0], "www.example.com")

    @patch("metashell.tabs.scanner.load_scans")
    def test_previous_scan_delta_matches_host_like_target_variants(self, mock_load_scans) -> None:
        mock_load_scans.return_value = [
            {
                "time": "2026-04-14 12:00:00",
                "target": "https://www.example.com/",
                "results": [
                    ["www.example.com", "80/tcp", "open", "http", "nginx", ""],
                ],
            }
        ]
        scanner = ScannerTab()
        current_results = [
            ("104.26.14.74", "443/tcp", "open", "https", "cloudflare", ""),
        ]

        delta = scanner._build_previous_scan_delta(current_results, "www.example.com")

        self.assertEqual(delta["target"], "https://www.example.com/")
        self.assertEqual(delta["new_hosts"], ["104.26.14.74"])
        self.assertEqual(delta["missing_hosts"], ["www.example.com"])


if __name__ == "__main__":
    unittest.main()
