from __future__ import annotations

import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from metashell.health import build_health_snapshot


class HealthSnapshotTests(unittest.TestCase):
    @patch("metashell.health.resolve_binary")
    @patch("metashell.health.binary_exists")
    def test_health_snapshot_flags_missing_ai_key_and_missing_binary(
        self,
        mock_binary_exists,
        mock_resolve_binary,
    ) -> None:
        mock_resolve_binary.side_effect = lambda setting_key, binary_name, candidates=(): f"/mock/{binary_name}"
        mock_binary_exists.side_effect = lambda path: not str(path).endswith("/nuclei")
        settings = {
            "msf_host": "127.0.0.1",
            "msf_port": 55553,
            "msf_ssl": True,
            "ai_provider": "gemini",
            "ai_model": "gemini-2.5-flash",
            "ai_api_key_env": "MISSING_GEMINI_KEY",
            "storage_backend": "json",
            "storage_path": "/tmp/metashell.db",
        }

        snapshot = build_health_snapshot(settings=settings)

        self.assertEqual(snapshot["rpc"]["status"], "CONFIGURED")
        self.assertEqual(snapshot["ai"]["level"], "warning")
        self.assertFalse(snapshot["ai"]["api_key_present"])
        self.assertFalse(snapshot["binaries"]["nuclei"]["present"])
        self.assertIn("sqlmap", snapshot["binaries"])
        self.assertIn(snapshot["overall"], {"warning", "error"})

    @patch("metashell.health.resolve_binary")
    @patch("metashell.health.binary_exists")
    def test_health_snapshot_reports_successful_sqlite_and_live_runtime(
        self,
        mock_binary_exists,
        mock_resolve_binary,
    ) -> None:
        mock_resolve_binary.side_effect = lambda setting_key, binary_name, candidates=(): f"/mock/{binary_name}"
        mock_binary_exists.return_value = True
        with tempfile.TemporaryDirectory() as tmp:
            settings = {
                "msf_host": "127.0.0.1",
                "msf_port": 55553,
                "msf_ssl": True,
                "ai_provider": "mock",
                "ai_model": "mock-model",
                "ai_api_key_env": "",
                "storage_backend": "sqlite",
                "storage_path": f"{tmp}/metashell.db",
            }
            msf = SimpleNamespace(status=lambda: "LIVE", connected=True)
            ai_engine = SimpleNamespace(status=lambda: {
                "provider": "mock",
                "model": "mock-model",
                "configured": True,
                "api_key_present": False,
            })

            snapshot = build_health_snapshot(settings=settings, msf=msf, ai_engine=ai_engine)

        self.assertEqual(snapshot["rpc"]["level"], "success")
        self.assertEqual(snapshot["ai"]["level"], "success")
        self.assertEqual(snapshot["storage"]["level"], "success")
        self.assertTrue(snapshot["binaries"]["sqlmap"]["present"])
        self.assertEqual(snapshot["overall"], "success")


if __name__ == "__main__":
    unittest.main()
