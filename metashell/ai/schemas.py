"""Structured schemas for MetaShell AI requests and responses."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass(slots=True)
class AICommand:
    """One AI-suggested command or action."""

    command: str
    reason: str = ""
    risk: str = "medium"
    needs_approval: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AIRecommendation:
    """One AI recommendation block."""

    title: str
    reason: str = ""
    confidence: str = "medium"
    commands: list[AICommand] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["commands"] = [command.to_dict() for command in self.commands]
        return data


@dataclass(slots=True)
class AIRequest:
    """A normalized AI request."""

    feature: str
    tab_name: str
    system_prompt: str
    user_prompt: str
    context: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AIResponse:
    """A normalized AI response."""

    ok: bool
    feature: str
    provider: str
    model: str
    summary: str = ""
    recommendations: list[AIRecommendation] = field(default_factory=list)
    commands: list[AICommand] = field(default_factory=list)
    raw_text: str = ""
    raw_payload: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    created_at: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "feature": self.feature,
            "provider": self.provider,
            "model": self.model,
            "summary": self.summary,
            "recommendations": [recommendation.to_dict() for recommendation in self.recommendations],
            "commands": [command.to_dict() for command in self.commands],
            "raw_text": self.raw_text,
            "raw_payload": self.raw_payload,
            "error": self.error,
            "created_at": self.created_at,
        }
