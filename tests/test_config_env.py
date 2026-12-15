from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import patch

import metashell.config as config


class ConfigEnvTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env_backup = os.environ.copy()

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._env_backup)
        config._LOADED_ENV_FILES = []
        config._LOADED_ENV_KEYS = set()
        config._LOADED_ENV_VALUES = {}

    def test_parse_env_assignment_supports_export_and_quotes(self) -> None:
        self.assertEqual(config._parse_env_assignment("export OPENAI_API_KEY='sk-test'"), ("OPENAI_API_KEY", "sk-test"))
        self.assertEqual(config._parse_env_assignment("GEMINI_API_KEY=value # comment"), ("GEMINI_API_KEY", "value"))
        self.assertIsNone(config._parse_env_assignment("# comment"))
        self.assertIsNone(config._parse_env_assignment("not-an-assignment"))

    def test_reload_env_files_respects_shell_precedence_and_env_local_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = os.path.join(tmp, ".env")
            env_local_path = os.path.join(tmp, ".env.local")
            with open(env_path, "w", encoding="utf-8") as handle:
                handle.write("GEMINI_API_KEY=from_env\nCUSTOM_KEY=from_env\n")
            with open(env_local_path, "w", encoding="utf-8") as handle:
                handle.write("CUSTOM_KEY=from_env_local\n")

            os.environ["GEMINI_API_KEY"] = "shell_value"
            with patch.object(config, "ENV_FILE_CANDIDATES", (env_path, env_local_path)):
                loaded = config.reload_env_files()

            self.assertEqual(loaded, [env_path, env_local_path])
            self.assertEqual(os.environ["GEMINI_API_KEY"], "shell_value")
            self.assertEqual(os.environ["CUSTOM_KEY"], "from_env_local")

    def test_load_settings_normalizes_invalid_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings_path = os.path.join(tmp, "settings.json")
            with open(settings_path, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "msf_host": " 192.168.56.10 ",
                        "msf_port": "bad",
                        "ai_timeout_sec": 999,
                        "sqlmap_path": "~/bin/sqlmap",
                        "storage_backend": "unsupported",
                        "storage_path": "~/custom-metashell.db",
                    },
                    handle,
                )

            with patch.object(config, "SETTINGS_FILE", settings_path), patch.object(config, "ENV_FILE_CANDIDATES", ()):
                settings = config.load_settings()

            self.assertEqual(settings["msf_host"], "192.168.56.10")
            self.assertEqual(settings["msf_port"], config.DEFAULT_RPC_CONFIG["port"])
            self.assertEqual(settings["ai_timeout_sec"], 300)
            self.assertTrue(settings["sqlmap_path"].endswith("bin/sqlmap"))
            self.assertEqual(settings["storage_backend"], "json")
            self.assertTrue(settings["storage_path"].endswith("custom-metashell.db"))

    def test_resolve_ai_api_key_uses_selected_env_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = os.path.join(tmp, ".env")
            with open(env_path, "w", encoding="utf-8") as handle:
                handle.write("METASHELL_TEST_AI_KEY=gem-test-key\n")

            with patch.object(config, "ENV_FILE_CANDIDATES", (env_path,)):
                config.reload_env_files()
                value = config.resolve_ai_api_key({"ai_api_key_env": "METASHELL_TEST_AI_KEY"})

            self.assertEqual(value, "gem-test-key")


if __name__ == "__main__":
    unittest.main()
