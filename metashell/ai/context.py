"""Context builders for MetaShell AI features."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

_MAX_DEPTH = 4
_MAX_ITEMS = 16
_MAX_STRING = 700


def _truncate(value: Any, limit: int = _MAX_STRING) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _compact(value: Any, *, depth: int = 0) -> Any:
    """Compact nested values while preserving AI-friendly structure."""
    if depth >= _MAX_DEPTH:
        return _truncate(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _truncate(value)
    if isinstance(value, Mapping):
        return {
            str(key): _compact(item, depth=depth + 1)
            for key, item in list(value.items())[:_MAX_ITEMS]
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [
            _compact(item, depth=depth + 1)
            for item in list(value)[:_MAX_ITEMS]
        ]
    if isinstance(value, set):
        return [
            _compact(item, depth=depth + 1)
            for item in list(value)[:_MAX_ITEMS]
        ]
    return _truncate(value)


def build_context_snapshot(
    tab_name: str,
    *,
    selection: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a compact context payload safe to hand to the AI layer."""
    payload: dict[str, Any] = {"tab": tab_name}
    if selection:
        payload["selection"] = _compact(selection)
    if extra:
        payload["extra"] = _compact(extra)
    return payload
