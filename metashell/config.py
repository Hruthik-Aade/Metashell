"""Global configuration constants and persisted runtime settings."""

from __future__ import annotations

import json
import os
import shutil

ENV_FILE_CANDIDATES = (
    os.path.abspath(os.path.join(os.getcwd(), ".env")),
    os.path.abspath(os.path.join(os.getcwd(), ".env.local")),
)

_LOADED_ENV_FILES: list[str] = []
_LOADED_ENV_KEYS: set[str] = set()
_LOADED_ENV_VALUES: dict[str, str] = {}


def _parse_env_assignment(line: str) -> tuple[str, str] | None:
    """Parse one .env-style assignment line."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("export "):
        stripped = stripped[7:].strip()
    if "=" not in stripped:
        return None
    key, value = stripped.split("=", 1)
    key = key.strip()
    if not key or any(ch.isspace() for ch in key):
        return None

    value = value.strip()
    if value and value[0] in ("'", '"') and value[-1:] == value[0]:
        value = value[1:-1]
    elif " #" in value:
        value = value.split(" #", 1)[0].rstrip()

    return key, os.path.expandvars(value)


def reload_env_files() -> list[str]:
    """Load .env files from the workspace without overriding shell exports."""
    global _LOADED_ENV_FILES, _LOADED_ENV_KEYS, _LOADED_ENV_VALUES

    for key in list(_LOADED_ENV_KEYS):
        if os.environ.get(key) == _LOADED_ENV_VALUES.get(key):
            os.environ.pop(key, None)

    _LOADED_ENV_FILES = []
    _LOADED_ENV_KEYS = set()
    _LOADED_ENV_VALUES = {}

    for env_file in ENV_FILE_CANDIDATES:
        if not os.path.isfile(env_file):
            continue
        try:
            with open(env_file, encoding="utf-8") as handle:
                for raw_line in handle:
                    parsed = _parse_env_assignment(raw_line)
                    if not parsed:
                        continue
                    key, value = parsed
                    if key in os.environ and key not in _LOADED_ENV_KEYS:
                        continue
                    os.environ[key] = value
                    _LOADED_ENV_KEYS.add(key)
                    _LOADED_ENV_VALUES[key] = value
            _LOADED_ENV_FILES.append(env_file)
        except Exception:
            continue

    return list(_LOADED_ENV_FILES)


def get_loaded_env_files() -> list[str]:
    """Return the env files that were loaded successfully."""
    return list(_LOADED_ENV_FILES)


reload_env_files()

DEFAULT_RPC_CONFIG: dict = {
    "host": "127.0.0.1",
    "port": 55553,
    "password": "msf_password",
    "ssl": True,
}

DEFAULT_SETTINGS: dict = {
    "msf_host": DEFAULT_RPC_CONFIG["host"],
    "msf_port": DEFAULT_RPC_CONFIG["port"],
    "msf_password": os.getenv("MSF_PASS", DEFAULT_RPC_CONFIG["password"]),
    "msf_ssl": DEFAULT_RPC_CONFIG["ssl"],
    "nmap_path": "",
    "msfrpcd_path": "",
    "msfvenom_path": "",
    "nuclei_path": "",
    "sqlmap_path": "",
    "ai_provider": "disabled",
    "ai_model": "gpt-5.4-mini",
    "ai_api_key_env": "OPENAI_API_KEY",
    "ai_approval_mode": "always",
    "ai_execution_mode": "suggest_only",
    "ai_timeout_sec": 60,
    "storage_backend": os.getenv("METASHELL_STORAGE_BACKEND", "json"),
    "storage_path": os.getenv("METASHELL_STORAGE_PATH", os.path.expanduser("~/.metashell.db")),
}

HISTORY_FILE = os.path.expanduser("~/.metashell_history.json")
WORKSPACE_FILE = os.path.expanduser("~/.metashell_workspace.json")
NOTES_FILE = os.path.expanduser("~/.metashell_notes.json")
SCAN_HISTORY_FILE = os.path.expanduser("~/.metashell_scans.json")
CREDENTIALS_FILE = os.path.expanduser("~/.metashell_creds.json")
VULNS_FILE = os.path.expanduser("~/.metashell_vulns.json")
VULN_HISTORY_FILE = os.path.expanduser("~/.metashell_vuln_history.json")
EXPLOITS_FILE = os.path.expanduser("~/.metashell_exploits.json")
SETTINGS_FILE = os.path.expanduser("~/.metashell_settings.json")
AI_AUDIT_FILE = os.path.expanduser("~/.metashell_ai_audit.jsonl")
SQLITE_STORAGE_FILE = os.path.expanduser("~/.metashell.db")

MAX_HISTORY_ENTRIES = 1000
MAX_SCAN_ENTRIES = 100
MAX_VULN_ENTRIES = 500
MAX_VULN_HISTORY_ENTRIES = 100
MAX_EXPLOIT_ENTRIES = 200


def _normalize_settings(raw: dict | None) -> dict:
    """Return a normalized settings dict with safe fallback values."""
    settings = DEFAULT_SETTINGS.copy()
    if isinstance(raw, dict):
        for key in settings:
            if key in raw:
                settings[key] = raw[key]

    settings["msf_host"] = str(settings.get("msf_host") or DEFAULT_RPC_CONFIG["host"]).strip() or DEFAULT_RPC_CONFIG["host"]
    try:
        settings["msf_port"] = int(settings.get("msf_port", DEFAULT_RPC_CONFIG["port"]))
    except (TypeError, ValueError):
        settings["msf_port"] = DEFAULT_RPC_CONFIG["port"]
    settings["msf_port"] = max(1, min(65535, settings["msf_port"]))
    settings["msf_ssl"] = bool(settings.get("msf_ssl", DEFAULT_RPC_CONFIG["ssl"]))
    settings["msf_password"] = str(
        settings.get("msf_password") or os.getenv("MSF_PASS", DEFAULT_RPC_CONFIG["password"])
    )

    for key in ("nmap_path", "msfrpcd_path", "msfvenom_path", "nuclei_path", "sqlmap_path"):
        value = str(settings.get(key) or "").strip()
        settings[key] = os.path.expanduser(value) if value else ""

    settings["ai_provider"] = str(settings.get("ai_provider") or "disabled").strip().lower() or "disabled"
    settings["ai_model"] = str(settings.get("ai_model") or DEFAULT_SETTINGS["ai_model"]).strip() or DEFAULT_SETTINGS["ai_model"]
    settings["ai_api_key_env"] = (
        str(settings.get("ai_api_key_env") or DEFAULT_SETTINGS["ai_api_key_env"]).strip()
        or DEFAULT_SETTINGS["ai_api_key_env"]
    )
    settings["ai_approval_mode"] = (
        str(settings.get("ai_approval_mode") or DEFAULT_SETTINGS["ai_approval_mode"]).strip().lower()
        or DEFAULT_SETTINGS["ai_approval_mode"]
    )
    settings["ai_execution_mode"] = (
        str(settings.get("ai_execution_mode") or DEFAULT_SETTINGS["ai_execution_mode"]).strip().lower()
        or DEFAULT_SETTINGS["ai_execution_mode"]
    )
    try:
        settings["ai_timeout_sec"] = int(settings.get("ai_timeout_sec", DEFAULT_SETTINGS["ai_timeout_sec"]))
    except (TypeError, ValueError):
        settings["ai_timeout_sec"] = DEFAULT_SETTINGS["ai_timeout_sec"]
    settings["ai_timeout_sec"] = max(5, min(300, settings["ai_timeout_sec"]))

    settings["storage_backend"] = (
        str(settings.get("storage_backend") or DEFAULT_SETTINGS["storage_backend"]).strip().lower()
        or DEFAULT_SETTINGS["storage_backend"]
    )
    if settings["storage_backend"] not in {"json", "sqlite"}:
        settings["storage_backend"] = "json"
    settings["storage_path"] = os.path.expanduser(
        str(settings.get("storage_path") or DEFAULT_SETTINGS["storage_path"]).strip()
        or DEFAULT_SETTINGS["storage_path"]
    )

    env_password = os.getenv("MSF_PASS")
    if env_password:
        settings["msf_password"] = env_password
    return settings


def load_settings() -> dict:
    """Load persisted app settings."""
    reload_env_files()
    try:
        if os.path.exists(SETTINGS_FILE):
            with open(SETTINGS_FILE) as fh:
                return _normalize_settings(json.load(fh))
    except Exception:
        pass
    return _normalize_settings(None)


def _write_settings(settings: dict) -> None:
    try:
        with open(SETTINGS_FILE, "w") as fh:
            json.dump(settings, fh, indent=2)
    except Exception:
        pass


def apply_runtime_settings(settings: dict | None = None) -> dict:
    """Apply settings into the live RPC config and return the active settings."""
    active = _normalize_settings(settings if settings is not None else SETTINGS)
    SETTINGS.clear()
    SETTINGS.update(active)
    CONFIG.update({
        "host": active["msf_host"],
        "port": active["msf_port"],
        "password": active["msf_password"],
        "ssl": active["msf_ssl"],
    })
    return active


def save_settings(settings: dict) -> dict:
    """Persist settings and apply them to the current process."""
    normalized = _normalize_settings(settings)
    _write_settings(normalized)
    return apply_runtime_settings(normalized)


def reset_settings() -> dict:
    """Reset settings to defaults and persist them."""
    return save_settings(DEFAULT_SETTINGS.copy())


def is_env_password_override_active() -> bool:
    reload_env_files()
    return bool(os.getenv("MSF_PASS"))


def resolve_ai_api_key(settings: dict | None = None) -> str:
    """Resolve the configured AI API key from the selected environment variable."""
    reload_env_files()
    source = settings if settings is not None else SETTINGS
    env_name = str(source.get("ai_api_key_env") or "").strip()
    return os.getenv(env_name, "") if env_name else ""


def resolve_binary(setting_key: str, binary_name: str, candidates: tuple[str, ...] = ()) -> str:
    """Resolve a tool path from saved settings, common locations, or PATH."""
    custom = str(SETTINGS.get(setting_key, "") or "").strip()
    if custom:
        if os.path.sep in custom:
            return os.path.expanduser(custom)
        return shutil.which(custom) or custom
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which(binary_name) or binary_name


def resolve_optional_binary(
    setting_key: str, binary_name: str, candidates: tuple[str, ...] = (),
) -> str | None:
    """Resolve a binary path and return ``None`` when it isn't available."""
    path = resolve_binary(setting_key, binary_name, candidates)
    return path if binary_exists(path) else None


def binary_exists(path: str | None) -> bool:
    """Return True when *path* is executable or resolvable on PATH."""
    if not path:
        return False
    expanded = os.path.expanduser(path)
    if os.path.sep in expanded:
        return os.path.isfile(expanded) and os.access(expanded, os.X_OK)
    return shutil.which(expanded) is not None


SETTINGS: dict = load_settings()
CONFIG: dict = {}
apply_runtime_settings()

BANNER = (
    "[bold red]\n"
    "  __  __ ___ ___  _   ___ _  _ ___ _    _    \n"
    " |  \\/  | __|_ _|| | / __| || | __| |  | |   \n"
    " | |\\/| | _| | | / _ \\__ \\ __ | _|| |__| |__ \n"
    " |_|  |_|___| |_/_/ \\_\\___/_||_|___|____|____|\n"
    "[/bold red]"
    "[dim]              v2.7.0  |  by hruthik_aade[/dim]\n"
)
