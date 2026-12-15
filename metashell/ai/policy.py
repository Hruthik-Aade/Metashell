"""Approval and execution policy for MetaShell AI actions."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from metashell.ai.schemas import AICommand
from metashell.host_identity import host_matches

_DANGEROUS_PATTERNS = (
    re.compile(r"\bexploit\b"),
    re.compile(r"\brun\b"),
    re.compile(r"\bsessions?\s+-k\b"),
    re.compile(r"\bkill\b"),
    re.compile(r"\breboot\b"),
    re.compile(r"\bshutdown\b"),
    re.compile(r"\brm\s"),
    re.compile(r"\bdel\s"),
    re.compile(r"\bpersistence\b"),
    re.compile(r"\bautoroute\b"),
    re.compile(r"\bgetsystem\b"),
    re.compile(r"\bhashdump\b"),
    re.compile(r"\bmigrate\b"),
    re.compile(r"\bshell\b"),
    re.compile(r"\bexecute\b"),
)

_HOST_TOKEN_PATTERNS = (
    re.compile(r"https?://[^\s]+", re.IGNORECASE),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:/\d{1,2})?\b"),
    re.compile(r"\b[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d{1,5})?\b", re.IGNORECASE),
)

_SCOPE_IGNORE_PREFIXES = (
    "use ",
    "set lhost ",
    "setg lhost ",
    "set srvhost ",
    "set lport ",
    "setg lport ",
    "set srvport ",
    "set payload ",
    "setg payload ",
)


def _extract_host_tokens(command: str) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    for pattern in _HOST_TOKEN_PATTERNS:
        for match in pattern.findall(command):
            token = str(match).strip("()[]{}<>,;\"'")
            lowered = token.lower()
            if token and lowered not in seen:
                tokens.append(token)
                seen.add(lowered)
    return tokens


@dataclass(slots=True)
class ApprovalDecision:
    """Result of policy evaluation for one batch of commands."""

    requires_approval: bool
    reasons: list[str] = field(default_factory=list)
    risk_level: str = "low"
    dangerous_commands: list[str] = field(default_factory=list)
    scope_violations: list[str] = field(default_factory=list)


class AIPolicy:
    """Central AI safety policy."""

    def __init__(self, approval_mode: str = "always", execution_mode: str = "suggest_only") -> None:
        self.approval_mode = approval_mode
        self.execution_mode = execution_mode

    def assess_commands(
        self,
        commands: list[AICommand],
        *,
        allowed_targets: list[str] | None = None,
    ) -> ApprovalDecision:
        reasons: list[str] = []
        dangerous_commands: list[str] = []
        scope_violations: list[str] = []
        risk_level = "low"
        allowed = [str(target).strip() for target in (allowed_targets or []) if str(target).strip()]

        for command in commands:
            lowered = command.command.lower()
            if command.risk in ("high", "critical"):
                risk_level = "high"
            elif command.risk == "medium" and risk_level == "low":
                risk_level = "medium"
            if any(pattern.search(lowered) for pattern in _DANGEROUS_PATTERNS):
                dangerous_commands.append(command.command)
                risk_level = "high"
            if allowed and not lowered.startswith(_SCOPE_IGNORE_PREFIXES):
                tokens = _extract_host_tokens(command.command)
                if tokens and any(not any(host_matches(token, target) for target in allowed) for token in tokens):
                    scope_violations.append(command.command)
                    risk_level = "high"

        if dangerous_commands:
            reasons.append("Dangerous command patterns were detected.")
        if scope_violations:
            reasons.append("One or more commands appear to target hosts outside the allowed scope.")

        if self.execution_mode == "suggest_only":
            reasons.append("Execution mode is suggest-only.")
            return ApprovalDecision(
                True,
                reasons,
                risk_level=risk_level,
                dangerous_commands=dangerous_commands,
                scope_violations=scope_violations,
            )

        if scope_violations:
            return ApprovalDecision(
                True,
                reasons,
                risk_level=risk_level,
                dangerous_commands=dangerous_commands,
                scope_violations=scope_violations,
            )

        if self.approval_mode == "never":
            return ApprovalDecision(
                False,
                reasons,
                risk_level=risk_level,
                dangerous_commands=dangerous_commands,
                scope_violations=scope_violations,
            )

        if self.approval_mode == "always":
            reasons.append("Approval mode requires review for every AI action.")
            return ApprovalDecision(
                True,
                reasons,
                risk_level=risk_level,
                dangerous_commands=dangerous_commands,
                scope_violations=scope_violations,
            )

        if any(command.needs_approval for command in commands):
            reasons.append("At least one command explicitly requires approval.")
            return ApprovalDecision(
                True,
                reasons,
                risk_level=risk_level,
                dangerous_commands=dangerous_commands,
                scope_violations=scope_violations,
            )

        if self.approval_mode == "high_risk":
            if risk_level == "high":
                reasons.append("High-risk command detected.")
                return ApprovalDecision(
                    True,
                    reasons,
                    risk_level=risk_level,
                    dangerous_commands=dangerous_commands,
                    scope_violations=scope_violations,
                )

        return ApprovalDecision(
            False,
            reasons,
            risk_level=risk_level,
            dangerous_commands=dangerous_commands,
            scope_violations=scope_violations,
        )
