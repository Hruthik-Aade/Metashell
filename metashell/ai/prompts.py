"""Prompt builders for MetaShell AI features."""

from __future__ import annotations

import json

BASE_SYSTEM_PROMPT = (
    "You are MetaShell AI, an operator assistant for authorized penetration testing. "
    "Prefer concise, high-signal guidance. Suggest before executing. "
    "Return structured output that can be reviewed in a terminal UI."
)


def build_feature_prompt(
    feature: str,
    goal: str,
    context: dict,
    constraints: list[str] | None = None,
) -> str:
    """Build a reusable feature prompt from goal and context."""
    rules = constraints or [
        "Be concise and operator-focused.",
        "Prefer next actions over generic explanations.",
        "Return safe, reviewable suggestions.",
    ]
    return (
        f"Feature: {feature}\n"
        f"Goal: {goal}\n"
        f"Constraints:\n- " + "\n- ".join(rules) + "\n"
        f"Context:\n{json.dumps(context, indent=2, sort_keys=True)}\n"
        "Return JSON only with this shape:\n"
        "{\n"
        '  "summary": "short operator summary",\n'
        '  "recommendations": [\n'
        "    {\n"
        '      "title": "recommendation title",\n'
        '      "reason": "why it matters",\n'
        '      "confidence": "low|medium|high",\n'
        '      "metadata": {"optional": "scanner-specific details"},\n'
        '      "commands": [\n'
        "        {\n"
        '          "command": "only when clearly justified",\n'
        '          "reason": "why to run it",\n'
        '          "risk": "low|medium|high",\n'
        '          "needs_approval": true\n'
        "        }\n"
        "      ]\n"
        "    }\n"
        "  ],\n"
        '  "commands": []\n'
        "}\n"
        "Do not wrap the JSON in markdown fences.\n"
    )
