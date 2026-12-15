"""Main AI service orchestration for MetaShell."""

from __future__ import annotations

from typing import Any

from metashell.ai.audit import AIAuditLogger
from metashell.ai.context import build_context_snapshot
from metashell.ai.policy import AIPolicy, ApprovalDecision
from metashell.ai.prompts import BASE_SYSTEM_PROMPT, build_feature_prompt
from metashell.ai.provider import AIProvider, build_provider
from metashell.ai.schemas import AIRequest, AIResponse
from metashell.config import SETTINGS, load_settings, resolve_ai_api_key


class AIEngine:
    """Shared entry point for all future MetaShell AI features."""

    def __init__(self, settings: dict | None = None) -> None:
        self.settings = load_settings() if settings is None else settings.copy()
        self.audit = AIAuditLogger()
        self.provider: AIProvider = build_provider(self.settings)
        self.policy = AIPolicy(
            approval_mode=str(self.settings.get("ai_approval_mode", "always")),
            execution_mode=str(self.settings.get("ai_execution_mode", "suggest_only")),
        )

    def reload(self, settings: dict | None = None) -> None:
        """Reload runtime settings and rebuild the provider/policy stack."""
        self.settings = (load_settings() if settings is None else settings.copy())
        self.provider = build_provider(self.settings)
        self.policy = AIPolicy(
            approval_mode=str(self.settings.get("ai_approval_mode", "always")),
            execution_mode=str(self.settings.get("ai_execution_mode", "suggest_only")),
        )

    def status(self) -> dict[str, Any]:
        """Return a compact runtime status for Settings and later dashboards."""
        env_name = str(self.settings.get("ai_api_key_env", "OPENAI_API_KEY"))
        return {
            "provider": self.provider.name,
            "model": str(self.settings.get("ai_model", "")),
            "approval_mode": str(self.settings.get("ai_approval_mode", "always")),
            "execution_mode": str(self.settings.get("ai_execution_mode", "suggest_only")),
            "api_key_env": env_name,
            "api_key_present": bool(resolve_ai_api_key(self.settings)),
            "configured": self.provider.is_configured(),
        }

    def ping(self) -> tuple[bool, str]:
        """Quick configuration check without running a full module workflow."""
        return self.provider.ping()

    def test_connection(self) -> tuple[bool, str]:
        """Run a lightweight real request to confirm the configured provider works."""
        ok, message = self.ping()
        if not ok:
            return ok, message

        response = self.run(
            feature="AI Connection Test",
            tab_name="Settings",
            goal=(
                "Verify that the MetaShell AI connection is working and greet the operator. "
                "The summary should be a short, friendly confirmation like "
                "'Hi, I am your MetaShell AI agent, ready for your command.'"
            ),
            selection={"request": "connection_test"},
            extra={
                "tone": "brief and operator-friendly",
                "max_words": 16,
            },
            constraints=[
                "Return a very short greeting in the summary field.",
                "Do not suggest commands for this test.",
                "Do not mention JSON or schema details in the greeting.",
            ],
        )
        if response.ok:
            summary = response.summary.strip()
            if summary:
                return True, summary
            return True, f"{self.provider.name.title()} connection verified."
        return False, response.error or "AI connection test failed."

    def build_request(
        self,
        *,
        feature: str,
        tab_name: str,
        goal: str,
        selection: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        constraints: list[str] | None = None,
    ) -> AIRequest:
        context = build_context_snapshot(tab_name, selection=selection, extra=extra)
        prompt = build_feature_prompt(feature, goal, context, constraints=constraints)
        return AIRequest(
            feature=feature,
            tab_name=tab_name,
            system_prompt=BASE_SYSTEM_PROMPT,
            user_prompt=prompt,
            context=context,
            metadata={"provider": self.provider.name},
        )

    def run(
        self,
        *,
        feature: str,
        tab_name: str,
        goal: str,
        selection: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        constraints: list[str] | None = None,
    ) -> AIResponse:
        """Run one AI request through the configured provider."""
        request = self.build_request(
            feature=feature,
            tab_name=tab_name,
            goal=goal,
            selection=selection,
            extra=extra,
            constraints=constraints,
        )
        self.audit.log_request(request.to_dict())
        response = self.provider.complete(request)
        self.audit.log_response(response.to_dict())
        return response

    def _allowed_targets_from_context(
        self,
        *,
        selection: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        allowed_targets: list[str] | None = None,
    ) -> list[str]:
        candidates: list[str] = []
        for value in allowed_targets or []:
            text = str(value).strip()
            if text:
                candidates.append(text)

        for mapping in (selection or {}, extra or {}):
            if not isinstance(mapping, dict):
                continue
            for key in ("target", "manual_target", "focus_host", "highlighted_host"):
                value = str(mapping.get(key, "")).strip()
                if value:
                    candidates.append(value)

        extra_map = extra or {}
        if isinstance(extra_map.get("review_match"), dict):
            target = str(extra_map["review_match"].get("target", "")).strip()
            if target:
                candidates.append(target)
        if isinstance(extra_map.get("priority_chain"), dict):
            target = str(extra_map["priority_chain"].get("target", "")).strip()
            if target:
                candidates.append(target)

        for key in ("targets", "chains", "hosts"):
            values = extra_map.get(key, [])
            if not isinstance(values, list):
                continue
            for item in values:
                if isinstance(item, str):
                    text = item.strip()
                    if text:
                        candidates.append(text)
                    continue
                if not isinstance(item, dict):
                    continue
                for field in ("target", "host", "ip"):
                    text = str(item.get(field, "")).strip()
                    if text:
                        candidates.append(text)
                        break

        unique: list[str] = []
        seen: set[str] = set()
        for candidate in candidates:
            lowered = candidate.lower()
            if lowered not in seen:
                unique.append(candidate)
                seen.add(lowered)
        return unique

    def assess_response(
        self,
        response: AIResponse,
        *,
        selection: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
        allowed_targets: list[str] | None = None,
    ) -> ApprovalDecision:
        """Assess whether the AI response can execute without approval."""
        targets = self._allowed_targets_from_context(
            selection=selection,
            extra=extra,
            allowed_targets=allowed_targets,
        )
        return self.policy.assess_commands(response.commands, allowed_targets=targets or None)

    def log_execution(
        self,
        feature: str,
        commands: list[str],
        approved: bool,
        *,
        approval_verdict: str = "",
        override: bool = False,
        execution_outcome: str = "",
    ) -> None:
        """Record approved or rejected execution attempts."""
        self.audit.log_execution(
            {
                "feature": feature,
                "commands": commands,
                "approved": approved,
                "approval_verdict": approval_verdict,
                "override": override,
                "execution_outcome": execution_outcome or ("approved" if approved else "rejected"),
                "provider": self.provider.name,
                "model": self.settings.get("ai_model", ""),
            }
        )
