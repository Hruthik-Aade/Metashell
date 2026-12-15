"""Shared host normalization and matching helpers."""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urlparse


def normalize_host(value: str) -> str:
    """Return a normalized hostname/IP from a raw host-like value."""
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    candidate = raw.rstrip("/")
    if "://" in candidate:
        parsed = urlparse(candidate)
        return str(parsed.hostname or "").strip().lower()
    if ":" in candidate and "/" not in candidate and not candidate.startswith("["):
        host, port = candidate.rsplit(":", 1)
        if host and port.isdigit():
            return host.strip().lower()
    return candidate


def host_aliases(value: str) -> set[str]:
    """Return useful aliases for plain hosts, URLs, and host:port values."""
    raw = str(value or "").strip().lower()
    if not raw:
        return set()
    aliases = {raw, raw.rstrip("/")}
    normalized = normalize_host(raw)
    if normalized:
        aliases.add(normalized)
    return {alias for alias in aliases if alias}


def host_matches(left: str, right: str) -> bool:
    """Return ``True`` when two host-like values refer to the same host."""
    return bool(host_aliases(left) & host_aliases(right))


def find_matching_host(target: str, candidates: Iterable[str]) -> str | None:
    """Return the first candidate that matches *target*."""
    for candidate in candidates:
        if host_matches(target, str(candidate)):
            return str(candidate)
    return None


def split_target_endpoint(target: str) -> tuple[str, str, str]:
    """Extract ``(host, port, original)`` from a plain host, URL, or host:port value."""
    raw = str(target or "").strip()
    if not raw:
        return "", "", ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or raw
        port = str(parsed.port) if parsed.port else ""
        return host, port, raw
    if ":" in raw and not raw.startswith("[") and "/" not in raw:
        host, port = raw.rsplit(":", 1)
        if port.isdigit() and host:
            return host, port, raw
    return raw, "", raw
