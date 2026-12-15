#!/usr/bin/env python3
"""MetaShell source-repo installer.

This installer is intentionally conservative: it creates the Python runtime,
checks external tools, asks before package-manager installs, and writes only the
configuration needed for the local operator account.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

ROOT = Path(__file__).resolve().parents[1]
VENV_DIR = ROOT / ".venv"
BIN_DIR = Path.home() / ".local" / "bin"
SETTINGS_PATH = Path.home() / ".metashell_settings.json"


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    binary: str
    setting_key: str
    required: bool
    brew_package: str
    apt_package: str
    brew_cask: bool = False
    candidates: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolStatus:
    spec: ToolSpec
    path: str | None

    @property
    def present(self) -> bool:
        return bool(self.path)


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    system: str
    package_manager: str | None
    supported_installs: bool
    detail: str


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "Metasploit RPC daemon",
        "msfrpcd",
        "msfrpcd_path",
        True,
        "metasploit",
        "metasploit-framework",
        brew_cask=True,
        candidates=(
            "/opt/homebrew/bin/msfrpcd",
            "/usr/local/bin/msfrpcd",
            "/opt/metasploit-framework/bin/msfrpcd",
            "/usr/bin/msfrpcd",
        ),
    ),
    ToolSpec(
        "Metasploit payload generator",
        "msfvenom",
        "msfvenom_path",
        True,
        "metasploit",
        "metasploit-framework",
        brew_cask=True,
        candidates=(
            "/opt/homebrew/bin/msfvenom",
            "/usr/local/bin/msfvenom",
            "/opt/metasploit-framework/bin/msfvenom",
            "/usr/bin/msfvenom",
        ),
    ),
    ToolSpec(
        "Nmap",
        "nmap",
        "nmap_path",
        False,
        "nmap",
        "nmap",
        candidates=("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap", "/usr/bin/nmap"),
    ),
    ToolSpec(
        "Nuclei",
        "nuclei",
        "nuclei_path",
        False,
        "nuclei",
        "nuclei",
        candidates=("/opt/homebrew/bin/nuclei", "/usr/local/bin/nuclei", "/usr/bin/nuclei"),
    ),
    ToolSpec(
        "SQLMap",
        "sqlmap",
        "sqlmap_path",
        False,
        "sqlmap",
        "sqlmap",
        candidates=("/opt/homebrew/bin/sqlmap", "/usr/local/bin/sqlmap", "/usr/bin/sqlmap"),
    ),
)


def _print(message: str = "") -> None:
    print(message, flush=True)


def run_command(cmd: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), check=check, text=True)


def detect_platform() -> PlatformInfo:
    system = platform.system().lower()
    if system == "darwin":
        return PlatformInfo("macos", "brew" if shutil.which("brew") else None, bool(shutil.which("brew")), "macOS")
    if system == "linux":
        if shutil.which("apt-get"):
            return PlatformInfo("linux", "apt", True, "Linux with apt")
        return PlatformInfo("linux", None, False, "Linux without supported package manager")
    return PlatformInfo(system or "unknown", None, False, f"{platform.system()} is not supported")


def resolve_binary(binary: str, candidates: Iterable[str] = ()) -> str | None:
    for candidate in candidates:
        path = Path(candidate).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    found = shutil.which(binary)
    return found if found else None


def detect_tools() -> list[ToolStatus]:
    return [ToolStatus(spec, resolve_binary(spec.binary, spec.candidates)) for spec in TOOL_SPECS]


def _unique_missing_packages(statuses: Iterable[ToolStatus], info: PlatformInfo) -> list[ToolSpec]:
    seen: set[tuple[str, bool]] = set()
    missing: list[ToolSpec] = []
    for status in statuses:
        if status.present:
            continue
        package = status.spec.brew_package if info.package_manager == "brew" else status.spec.apt_package
        key = (package, status.spec.brew_cask if info.package_manager == "brew" else False)
        if key in seen:
            continue
        seen.add(key)
        missing.append(status.spec)
    return missing


def install_command_for(spec: ToolSpec, info: PlatformInfo) -> list[str] | None:
    if info.package_manager == "brew":
        cmd = ["brew", "install"]
        if spec.brew_cask:
            cmd.append("--cask")
        cmd.append(spec.brew_package)
        return cmd
    if info.package_manager == "apt":
        return ["sudo", "apt-get", "install", "-y", spec.apt_package]
    return None


def prompt_yes_no(question: str, *, default: bool = False) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    answer = input(f"{question} {suffix} ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def create_venv(python_bin: str = sys.executable) -> Path:
    venv_python = VENV_DIR / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not venv_python.exists():
        _print(f"Creating virtual environment: {VENV_DIR}")
        run_command([python_bin, "-m", "venv", str(VENV_DIR)])
    return venv_python


def install_python_package(venv_python: Path) -> None:
    _print("Installing MetaShell Python package into .venv")
    run_command([str(venv_python), "-m", "pip", "install", "--upgrade", "pip"])
    run_command([str(venv_python), "-m", "pip", "install", "-e", str(ROOT)])


def _parse_env_assignment(line: str) -> tuple[str, str] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("export "):
        stripped = stripped[7:].strip()
    if "=" not in stripped:
        return None
    key, value = stripped.split("=", 1)
    key = key.strip()
    value = value.strip()
    if value and value[0] in {"'", '"'} and value[-1:] == value[0]:
        value = value[1:-1]
    return (key, value) if key else None


def read_env_value(paths: Iterable[Path], key: str) -> str:
    for path in paths:
        if not path.exists():
            continue
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                parsed = _parse_env_assignment(line)
                if parsed and parsed[0] == key:
                    return parsed[1]
        except OSError:
            continue
    return ""


def ensure_env(root: Path = ROOT, *, env: dict[str, str] | None = None) -> tuple[str, bool]:
    active_env = os.environ if env is None else env
    env_path = root / ".env"
    env_local_path = root / ".env.local"
    existing = active_env.get("MSF_PASS", "") or read_env_value((env_path, env_local_path), "MSF_PASS")
    password = existing or secrets.token_urlsafe(24)
    changed = False

    if not env_path.exists():
        env_path.write_text(
            "# MetaShell local environment\n\n"
            "# Metasploit RPC\n"
            f"MSF_PASS={password}\n\n"
            "# AI providers are optional. Uncomment and set one when needed.\n"
            "# OPENAI_API_KEY=\n"
            "# GEMINI_API_KEY=\n",
            encoding="utf-8",
        )
        changed = True
    elif not existing:
        with env_path.open("a", encoding="utf-8") as handle:
            handle.write("\n# Generated by metashell-install\n")
            handle.write(f"MSF_PASS={password}\n")
        changed = True

    return password, changed


def _load_settings(path: Path = SETTINGS_PATH) -> dict:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def write_settings(
    statuses: Iterable[ToolStatus],
    msf_password: str,
    *,
    path: Path = SETTINGS_PATH,
) -> dict:
    settings = _load_settings(path)
    settings.setdefault("msf_host", "127.0.0.1")
    settings.setdefault("msf_port", 55553)
    settings.setdefault("msf_ssl", True)
    settings["msf_password"] = settings.get("msf_password") or msf_password
    settings.setdefault("ai_provider", "disabled")
    settings.setdefault("ai_model", "gpt-5.4-mini")
    settings.setdefault("ai_api_key_env", "OPENAI_API_KEY")
    settings.setdefault("ai_approval_mode", "always")
    settings.setdefault("ai_execution_mode", "suggest_only")
    settings.setdefault("ai_timeout_sec", 60)
    settings.setdefault("storage_backend", "json")
    settings.setdefault("storage_path", str(Path.home() / ".metashell.db"))

    for status in statuses:
        if status.path:
            settings[status.spec.setting_key] = status.path
        else:
            settings.setdefault(status.spec.setting_key, "")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    return settings


def launcher_text(command: str, venv_python: Path, root: Path = ROOT) -> str:
    if command == "metashell":
        return f"#!/bin/sh\nexec {str(venv_python)!r} -m metashell \"$@\"\n"
    if command == "metashell-install":
        return f"#!/bin/sh\nexec {str(venv_python)!r} {str(root / 'scripts' / 'install.py')!r} \"$@\"\n"
    if command == "metashell-doctor":
        return f"#!/bin/sh\nexec {str(venv_python)!r} {str(root / 'scripts' / 'doctor.py')!r} \"$@\"\n"
    raise ValueError(f"Unknown launcher command: {command}")


def create_launchers(venv_python: Path, *, bin_dir: Path = BIN_DIR, root: Path = ROOT) -> list[Path]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for command in ("metashell", "metashell-install", "metashell-doctor"):
        path = bin_dir / command
        path.write_text(launcher_text(command, venv_python, root), encoding="utf-8")
        path.chmod(0o755)
        written.append(path)
    return written


def print_path_hint(bin_dir: Path = BIN_DIR) -> None:
    paths = os.environ.get("PATH", "").split(os.pathsep)
    if str(bin_dir) in paths:
        return
    shell = Path(os.environ.get("SHELL", "")).name
    rc_file = "~/.zshrc" if shell == "zsh" else "~/.bashrc"
    _print()
    _print(f"Add MetaShell launchers to PATH with:")
    _print(f"  echo 'export PATH=\"$HOME/.local/bin:$PATH\"' >> {rc_file}")
    _print("  exec $SHELL -l")


def install_missing_tools(statuses: list[ToolStatus], info: PlatformInfo, *, assume_yes: bool = False) -> None:
    missing = _unique_missing_packages(statuses, info)
    if not missing:
        return
    if not info.supported_installs or not info.package_manager:
        _print("Automatic external tool installation is not supported on this platform.")
        return

    for spec in missing:
        cmd = install_command_for(spec, info)
        if not cmd:
            continue
        label = spec.brew_package if info.package_manager == "brew" else spec.apt_package
        if not assume_yes and not prompt_yes_no(f"Install {label} for {spec.name}?", default=False):
            continue
        _print(f"Running: {' '.join(cmd)}")
        run_command(cmd)


def print_tool_report(statuses: Iterable[ToolStatus]) -> None:
    _print("External tools:")
    for status in statuses:
        level = "required" if status.spec.required else "recommended"
        marker = "OK" if status.present else "MISSING"
        path = status.path or status.spec.binary
        _print(f"  [{marker}] {status.spec.name} ({level}): {path}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install and configure MetaShell from source.")
    parser.add_argument("--no-tools", action="store_true", help="Do not offer external tool installation.")
    parser.add_argument("--yes", action="store_true", help="Assume yes for supported external tool installs.")
    parser.add_argument("--skip-python-install", action="store_true", help="Skip .venv package installation.")
    args = parser.parse_args(argv)

    _print("MetaShell installer")
    _print(f"Project: {ROOT}")
    info = detect_platform()
    _print(f"Platform: {info.detail}")
    if info.package_manager:
        _print(f"Package manager: {info.package_manager}")
    else:
        _print("Package manager: not supported for automatic installs")

    venv_python = create_venv()
    if not args.skip_python_install:
        install_python_package(venv_python)

    msf_password, env_changed = ensure_env(ROOT)
    _print(f".env: {'created/updated' if env_changed else 'already configured'}")

    statuses = detect_tools()
    print_tool_report(statuses)
    if not args.no_tools:
        install_missing_tools(statuses, info, assume_yes=args.yes)
        statuses = detect_tools()

    write_settings(statuses, msf_password)
    launchers = create_launchers(venv_python)
    _print("Launchers:")
    for path in launchers:
        _print(f"  {path}")
    print_path_hint()
    _print()
    _print("Done. Try: metashell-doctor")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
