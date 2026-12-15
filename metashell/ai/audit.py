"""Audit logging for MetaShell AI actions."""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

from metashell.config import AI_AUDIT_FILE


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class AIAuditLogger:
    """Append-only JSONL audit log for AI activity."""

    def __init__(self, path: str = AI_AUDIT_FILE) -> None:
        self.path = os.path.expanduser(path)

    def log(self, event_type: str, payload: dict[str, Any]) -> None:
        record = {
            "time": _timestamp(),
            "event": event_type,
            "payload": payload,
        }
        try:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=True) + "\n")
        except Exception:
            pass

    def log_request(self, payload: dict[str, Any]) -> None:
        self.log("request", payload)

    def log_response(self, payload: dict[str, Any]) -> None:
        self.log("response", payload)

    def log_execution(self, payload: dict[str, Any]) -> None:
        self.log("execution", payload)
