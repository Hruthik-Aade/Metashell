from __future__ import annotations

import unittest

from metashell.host_identity import (
    find_matching_host,
    host_aliases,
    host_matches,
    normalize_host,
    split_target_endpoint,
)


class HostIdentityTests(unittest.TestCase):
    def test_normalize_host_handles_urls_and_host_ports(self) -> None:
        self.assertEqual(normalize_host("https://Example.com:8443/path"), "example.com")
        self.assertEqual(normalize_host("10.0.0.5:443"), "10.0.0.5")

    def test_host_aliases_include_raw_and_normalized_forms(self) -> None:
        aliases = host_aliases("https://example.com/")
        self.assertIn("https://example.com/", aliases)
        self.assertIn("https://example.com", aliases)
        self.assertIn("example.com", aliases)

    def test_host_matches_across_different_forms(self) -> None:
        self.assertTrue(host_matches("https://example.com/", "example.com"))
        self.assertTrue(host_matches("10.0.0.5:443", "https://10.0.0.5/"))
        self.assertFalse(host_matches("example.com", "example.org"))

    def test_find_matching_host_returns_first_equivalent_candidate(self) -> None:
        match = find_matching_host("https://portal.example.com/", ["10.0.0.1", "portal.example.com", "portal"])
        self.assertEqual(match, "portal.example.com")

    def test_split_target_endpoint_handles_url_host_port_and_plain_host(self) -> None:
        self.assertEqual(
            split_target_endpoint("https://example.com:8443/path"),
            ("example.com", "8443", "https://example.com:8443/path"),
        )
        self.assertEqual(split_target_endpoint("10.0.0.5:8080"), ("10.0.0.5", "8080", "10.0.0.5:8080"))
        self.assertEqual(split_target_endpoint("intranet.local"), ("intranet.local", "", "intranet.local"))


if __name__ == "__main__":
    unittest.main()
