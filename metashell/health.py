"""Shared runtime health snapshot helpers for MetaShell."""

from __future__ import annotations

import os
from typing import Any

from metashell.config import (
    SQLITE_STORAGE_FILE,
    binary_exists,
    load_settings,
    resolve_ai_api_key,
    resolve_binary,
)
from metashell.repository import get_repository

_LEVEL_WEIGHT = {"success": 0, "info": 0, "warning": 1, "error": 2}

_BINARY_SPECS = (
    ("nmap", "nmap_path", "nmap", ("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap")),
    (
        "msfrpcd",
        "msfrpcd_path",
        "msfrpcd",
        (
            "/opt/homebrew/bin/msfrpcd",
            "/usr/local/bin/msfrpcd",
            "/opt/metasploit-framework/bin/msfrpcd",
            "/usr/bin/msfrpcd",
        ),
    ),
    (
        "msfvenom",
        "msfvenom_path",
        "msfvenom",
        (
            "/opt/homebrew/bin/msfvenom",
            "/usr/local/bin/msfvenom",
            "/opt/metasploit-framework/bin/msfvenom",
            "/usr/bin/msfvenom",
        ),
    ),
    ("nuclei", "nuclei_path", "nuclei", ("/opt/homebrew/bin/nuclei", "/usr/local/bin/nuclei")),
    ("sqlmap", "sqlmap_path", "sqlmap", ("/opt/homebrew/bin/sqlmap", "/usr/local/bin/sqlmap")),
)


def _worse_level(left: str, right: str) -> str:
    return left if _LEVEL_WEIGHT.get(left, 1) >= _LEVEL_WEIGHT.get(right, 1) else right


def _storage_health(settings: dict[str, Any]) -> dict[str, Any]:
    backend = str(settings.get("storage_backend", "json")).strip().lower() or "json"
    path = os.path.expanduser(str(settings.get("storage_path") or SQLITE_STORAGE_FILE).strip() or SQLITE_STORAGE_FILE)
    directory = os.path.dirname(path) or "."
    writable = os.path.isdir(directory) and os.access(directory, os.W_OK)
    try:
        repository = get_repository(settings)
        repository.snapshot(["workspace"])
        readable = True
    except Exception:
        readable = False
    level = "success" if readable and (backend != "sqlite" or writable) else "warning"
    detail_parts = [backend]
    if backend == "sqlite":
        detail_parts.append("writable" if writable else "not writable")
        detail_parts.append(path)
    else:
        detail_parts.append("json datasets active")
    return {
        "level": level,
        "backend": backend,
        "path": path,
        "readable": readable,
        "writable": writable,
        "detail": " · ".join(detail_parts),
    }


def _binary_health() -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for name, setting_key, binary_name, candidates in _BINARY_SPECS:
        resolved = resolve_binary(setting_key, binary_name, candidates)
        present = binary_exists(resolved)
        result[name] = {
            "level": "success" if present else "warning",
            "path": resolved,
            "present": present,
            "detail": resolved if present else f"{resolved} (not found)",
        }
    return result


def _ai_health(settings: dict[str, Any], ai_engine: Any | None = None) -> dict[str, Any]:
    provider = str(settings.get("ai_provider", "disabled")).strip().lower() or "disabled"
    if ai_engine is not None:
        try:
            status = ai_engine.status()
            configured = bool(status.get("configured"))
            key_present = bool(status.get("api_key_present"))
            provider_name = str(status.get("provider", provider))
            model = str(status.get("model", ""))
        except Exception:
            configured = provider == "mock"
            key_present = bool(resolve_ai_api_key(settings))
            provider_name = provider
            model = str(settings.get("ai_model", ""))
    else:
        configured = provider in {"disabled", "mock"} or bool(resolve_ai_api_key(settings))
        key_present = bool(resolve_ai_api_key(settings))
        provider_name = provider
        model = str(settings.get("ai_model", ""))

    if provider == "disabled":
        level = "info"
        detail = "AI disabled"
    elif provider == "mock":
        level = "success"
        detail = f"{provider_name} · mock responses"
    elif configured and key_present:
        level = "success"
        detail = f"{provider_name} · key detected"
    else:
        level = "warning"
        detail = f"{provider_name} · API key missing"

    return {
        "level": level,
        "provider": provider_name,
        "model": model,
        "configured": configured,
        "api_key_present": key_present,
        "detail": detail,
    }


def _rpc_health(settings: dict[str, Any], msf: Any | None = None) -> dict[str, Any]:
    host = str(settings.get("msf_host", "127.0.0.1"))
    port = int(settings.get("msf_port", 55553))
    ssl = bool(settings.get("msf_ssl", True))
    status = "CONFIGURED"
    connected = False
    if msf is not None:
        try:
            status = str(msf.status())
            connected = bool(getattr(msf, "connected", False))
        except Exception:
            status = "ERROR"
    level = "success" if connected or status == "LIVE" else "warning"
    if status in {"OFFLINE", "ERROR"}:
        level = "warning"
    return {
        "level": level,
        "status": status,
        "connected": connected or status == "LIVE",
        "detail": f"{host}:{port} · {'ssl' if ssl else 'plain'}",
    }


def build_health_snapshot(
    *,
    settings: dict[str, Any] | None = None,
    msf: Any | None = None,
    ai_engine: Any | None = None,
) -> dict[str, Any]:
    """Build a shared health snapshot for Settings, Dashboard, and QA flows."""
    active_settings = load_settings() if settings is None else settings
    rpc = _rpc_health(active_settings, msf)
    ai = _ai_health(active_settings, ai_engine)
    storage = _storage_health(active_settings)
    binaries = _binary_health()

    overall = "success"
    for item in (rpc, ai, storage, *binaries.values()):
        overall = _worse_level(item.get("level", "info"), overall)

    return {
        "overall": overall,
        "rpc": rpc,
        "ai": ai,
        "storage": storage,
        "binaries": binaries,
    }
