from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import install


class InstallerTests(unittest.TestCase):
    def test_macos_install_command_maps_tools_to_homebrew_packages(self) -> None:
        info = install.PlatformInfo("macos", "brew", True, "macOS")

        metasploit_cmd = install.install_command_for(install.TOOL_SPECS[0], info)
        sqlmap_spec = next(spec for spec in install.TOOL_SPECS if spec.binary == "sqlmap")
        sqlmap_cmd = install.install_command_for(sqlmap_spec, info)

        self.assertEqual(metasploit_cmd, ["brew", "install", "--cask", "metasploit"])
        self.assertEqual(sqlmap_cmd, ["brew", "install", "sqlmap"])

    def test_linux_install_command_maps_tools_to_apt_packages(self) -> None:
        info = install.PlatformInfo("linux", "apt", True, "Linux with apt")

        metasploit_cmd = install.install_command_for(install.TOOL_SPECS[0], info)
        sqlmap_spec = next(spec for spec in install.TOOL_SPECS if spec.binary == "sqlmap")
        sqlmap_cmd = install.install_command_for(sqlmap_spec, info)

        self.assertEqual(metasploit_cmd, ["sudo", "apt-get", "install", "-y", "metasploit-framework"])
        self.assertEqual(sqlmap_cmd, ["sudo", "apt-get", "install", "-y", "sqlmap"])

    def test_ensure_env_generates_msf_pass_without_overwriting_existing_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / ".env"
            env_path.write_text("OPENAI_API_KEY=keep-me\n", encoding="utf-8")

            password, changed = install.ensure_env(root, env={})

            data = env_path.read_text(encoding="utf-8")
            self.assertTrue(changed)
            self.assertTrue(password)
            self.assertIn("OPENAI_API_KEY=keep-me", data)
            self.assertIn(f"MSF_PASS={password}", data)

    def test_ensure_env_preserves_existing_msf_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_path = root / ".env"
            env_path.write_text("MSF_PASS=existing-pass\n", encoding="utf-8")

            password, changed = install.ensure_env(root, env={})

            self.assertFalse(changed)
            self.assertEqual(password, "existing-pass")
            self.assertEqual(env_path.read_text(encoding="utf-8"), "MSF_PASS=existing-pass\n")

    def test_launcher_generation_uses_repo_venv_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            venv_python = root / ".venv" / "bin" / "python"
            bin_dir = root / "bin"

            launchers = install.create_launchers(venv_python, bin_dir=bin_dir, root=root)

            self.assertEqual({path.name for path in launchers}, {"metashell", "metashell-install", "metashell-doctor"})
            metashell_launcher = (bin_dir / "metashell").read_text(encoding="utf-8")
            install_launcher = (bin_dir / "metashell-install").read_text(encoding="utf-8")
            self.assertIn(str(venv_python), metashell_launcher)
            self.assertIn("-m metashell", metashell_launcher)
            self.assertIn(str(root / "scripts" / "install.py"), install_launcher)

    @patch("scripts.install.platform.system")
    @patch("scripts.install.shutil.which")
    def test_detect_platform_supports_macos_brew_and_linux_apt(self, mock_which, mock_system) -> None:
        mock_system.return_value = "Darwin"
        mock_which.side_effect = lambda binary: "/opt/homebrew/bin/brew" if binary == "brew" else None
        self.assertEqual(install.detect_platform().package_manager, "brew")

        mock_system.return_value = "Linux"
        mock_which.side_effect = lambda binary: "/usr/bin/apt-get" if binary == "apt-get" else None
        self.assertEqual(install.detect_platform().package_manager, "apt")


if __name__ == "__main__":
    unittest.main()
