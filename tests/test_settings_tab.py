from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import PropertyMock, patch

from metashell.tabs.settings import SettingsTab


class _FakeInput:
    def __init__(self, value: str = "") -> None:
        self.value = value


class _FakeSelect:
    def __init__(self, value: str) -> None:
        self.value = value


class _FakeStatusBanner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def set_status(self, text: str, level: str = "info") -> None:
        self.calls.append((text, level))


class SettingsTabTests(unittest.TestCase):
    def _build_tab(self, values: dict[str, object]) -> tuple[SettingsTab, _FakeStatusBanner]:
        tab = SettingsTab()
        status = _FakeStatusBanner()
        widgets = {
            "#set_status": status,
            "#set_host": _FakeInput(str(values.get("host", ""))),
            "#set_port": _FakeInput(str(values.get("port", ""))),
            "#set_password": _FakeInput(str(values.get("password", ""))),
            "#set_ssl": _FakeSelect(str(values.get("ssl", "true"))),
            "#set_nmap": _FakeInput(str(values.get("nmap", ""))),
            "#set_msfrpcd": _FakeInput(str(values.get("msfrpcd", ""))),
            "#set_msfvenom": _FakeInput(str(values.get("msfvenom", ""))),
            "#set_nuclei": _FakeInput(str(values.get("nuclei", ""))),
            "#set_sqlmap": _FakeInput(str(values.get("sqlmap", ""))),
            "#set_ai_provider": _FakeSelect(str(values.get("ai_provider", "mock"))),
            "#set_ai_model": _FakeInput(str(values.get("ai_model", "gpt-5.4-mini"))),
            "#set_ai_key_env": _FakeInput(str(values.get("ai_key_env", "OPENAI_API_KEY"))),
            "#set_ai_approval": _FakeSelect(str(values.get("ai_approval", "always"))),
            "#set_ai_mode": _FakeSelect(str(values.get("ai_mode", "suggest_only"))),
            "#set_storage_backend": _FakeSelect(str(values.get("storage_backend", "json"))),
            "#set_storage_path": _FakeInput(str(values.get("storage_path", "/tmp/metashell.db"))),
        }
        tab.query_one = lambda selector, _cls=None: widgets[selector]  # type: ignore[method-assign]
        return tab, status

    def test_read_form_rejects_invalid_port(self) -> None:
        tab, status = self._build_tab({"host": "127.0.0.1", "port": "70000"})

        result = tab._read_form()

        self.assertIsNone(result)
        self.assertTrue(status.calls)
        self.assertEqual(status.calls[-1][1], "error")

    def test_read_form_returns_normalized_settings_payload(self) -> None:
        tab, _status = self._build_tab(
            {
                "host": "127.0.0.1",
                "port": "55553",
                "password": "msfpass",
                "ssl": "false",
                "nmap": "/opt/homebrew/bin/nmap",
                "sqlmap": "/opt/homebrew/bin/sqlmap",
                "ai_provider": "gemini",
                "ai_model": "gemini-2.5-flash",
                "ai_key_env": "GEMINI_API_KEY",
                "ai_approval": "high_risk",
                "ai_mode": "approved_actions",
                "storage_backend": "sqlite",
                "storage_path": "/tmp/metashell.sqlite3",
            }
        )

        result = tab._read_form()

        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result["msf_port"], 55553)
        self.assertFalse(result["msf_ssl"])
        self.assertEqual(result["ai_provider"], "gemini")
        self.assertEqual(result["sqlmap_path"], "/opt/homebrew/bin/sqlmap")
        self.assertEqual(result["storage_backend"], "sqlite")
        self.assertEqual(result["storage_path"], "/tmp/metashell.sqlite3")

    @patch("metashell.tabs.settings.reload_env_files")
    @patch("metashell.tabs.settings.apply_runtime_settings")
    @patch("metashell.tabs.settings.save_settings")
    def test_save_and_apply_persists_settings_and_refreshes_app(
        self,
        mock_save_settings,
        mock_apply_runtime_settings,
        mock_reload_env_files,
    ) -> None:
        values = {
            "host": "127.0.0.1",
            "port": "55553",
            "password": "msfpass",
            "ssl": "true",
            "ai_provider": "mock",
            "ai_model": "mock-model",
            "ai_key_env": "METASHELL_TEST_AI_KEY",
            "ai_approval": "always",
            "ai_mode": "suggest_only",
            "storage_backend": "json",
            "storage_path": "/tmp/metashell.sqlite3",
        }
        tab, status = self._build_tab(values)
        applied: list[str] = []
        notifications: list[tuple[str, str]] = []
        fake_app = SimpleNamespace(
            apply_settings=lambda: applied.append("apply"),
            notify=lambda message, title="": notifications.append((message, title)),
        )
        tab._render_notes = lambda: applied.append("render")  # type: ignore[method-assign]
        mock_save_settings.return_value = {"saved": True}

        with patch.object(SettingsTab, "app", new_callable=PropertyMock, return_value=fake_app):
            tab._save_and_apply()

        mock_reload_env_files.assert_called_once()
        mock_save_settings.assert_called_once()
        mock_apply_runtime_settings.assert_called_once_with({"saved": True})
        self.assertEqual(applied, ["apply", "render"])
        self.assertEqual(status.calls[-1], ("Settings applied", "success"))
        self.assertEqual(notifications[-1], ("Settings saved and applied.", "Settings"))


if __name__ == "__main__":
    unittest.main()
