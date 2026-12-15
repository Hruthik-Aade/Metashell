"""Provider implementations for MetaShell AI."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from typing import Protocol

from metashell.ai.schemas import AICommand, AIRecommendation, AIRequest, AIResponse
from metashell.config import resolve_ai_api_key


class AIProvider(Protocol):
    """Common AI provider interface."""

    name: str

    def is_configured(self) -> bool:
        ...

    def ping(self) -> tuple[bool, str]:
        ...

    def complete(self, request: AIRequest) -> AIResponse:
        ...


def _extract_json_payload(text: str) -> dict[str, Any] | None:
    """Extract a JSON object from raw model text when possible."""
    candidate = text.strip()
    if not candidate:
        return None
    if candidate.startswith("```"):
        lines = candidate.splitlines()
        if lines:
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        candidate = "\n".join(lines).strip()
    try:
        parsed = json.loads(candidate)
    except Exception:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end <= start:
            return None
        try:
            parsed = json.loads(candidate[start:end + 1])
        except Exception:
            return None
    return parsed if isinstance(parsed, dict) else None


def _build_command(item: Any) -> AICommand | None:
    if isinstance(item, str) and item.strip():
        return AICommand(command=item.strip())
    if not isinstance(item, dict):
        return None
    command = str(item.get("command", "")).strip()
    if not command:
        return None
    return AICommand(
        command=command,
        reason=str(item.get("reason", "")).strip(),
        risk=str(item.get("risk", "medium")).strip() or "medium",
        needs_approval=bool(item.get("needs_approval", True)),
    )


def _build_recommendation(item: Any) -> AIRecommendation | None:
    if isinstance(item, str) and item.strip():
        return AIRecommendation(title=item.strip())
    if not isinstance(item, dict):
        return None
    title = str(item.get("title", "")).strip() or "Recommendation"
    commands = [
        command
        for command in (_build_command(raw) for raw in item.get("commands", []))
        if command is not None
    ]
    metadata = item.get("metadata", {})
    if not isinstance(metadata, dict):
        metadata = {}
    return AIRecommendation(
        title=title,
        reason=str(item.get("reason", "")).strip(),
        confidence=str(item.get("confidence", "medium")).strip() or "medium",
        commands=commands,
        metadata=metadata,
    )


def _response_from_text(
    *,
    feature: str,
    provider: str,
    model: str,
    output_text: str,
    raw_payload: dict[str, Any],
) -> AIResponse:
    payload = _extract_json_payload(output_text)
    if not payload:
        return AIResponse(
            ok=True,
            feature=feature,
            provider=provider,
            model=model,
            summary=output_text.strip(),
            raw_text=output_text.strip(),
            raw_payload=raw_payload,
        )

    recommendations = [
        recommendation
        for recommendation in (_build_recommendation(item) for item in payload.get("recommendations", []))
        if recommendation is not None
    ]
    commands = [
        command
        for command in (_build_command(item) for item in payload.get("commands", []))
        if command is not None
    ]
    summary = str(payload.get("summary", "")).strip()
    if not summary:
        summary = output_text.strip()

    return AIResponse(
        ok=True,
        feature=feature,
        provider=provider,
        model=model,
        summary=summary,
        recommendations=recommendations,
        commands=commands,
        raw_text=output_text.strip(),
        raw_payload=raw_payload or payload,
    )


def _format_openai_http_error(exc: urllib.error.HTTPError) -> tuple[str, dict[str, Any]]:
    """Return a cleaner operator-facing message for OpenAI HTTP failures."""
    detail = exc.read().decode("utf-8", errors="replace")
    payload = _extract_json_payload(detail) or {}
    error_block = payload.get("error", {}) if isinstance(payload, dict) else {}
    if not isinstance(error_block, dict):
        error_block = {}

    message = str(error_block.get("message", "")).strip()
    error_type = str(error_block.get("type", "")).strip().lower()
    error_code = str(error_block.get("code", "")).strip().lower()

    if exc.code == 429 and (error_code == "insufficient_quota" or error_type == "insufficient_quota"):
        return (
            "OpenAI quota exceeded. Check billing for the configured API key or switch the AI provider to Mock.",
            payload,
        )
    if exc.code == 401:
        return (
            "OpenAI authentication failed. Check the configured API key or the selected env var name.",
            payload,
        )
    if exc.code == 403:
        return (
            "OpenAI rejected the request. Verify project access, model permissions, and billing state.",
            payload,
        )
    if exc.code == 429:
        return (
            "OpenAI rate limit hit. Wait a bit and retry, or reduce repeated AI requests.",
            payload,
        )

    short_message = message or f"OpenAI request failed with HTTP {exc.code}."
    return (short_message, payload or {"http_status": exc.code, "detail": detail})


def _format_gemini_http_error(exc: urllib.error.HTTPError) -> tuple[str, dict[str, Any]]:
    """Return a cleaner operator-facing message for Gemini HTTP failures."""
    detail = exc.read().decode("utf-8", errors="replace")
    payload = _extract_json_payload(detail) or {}
    error_block = payload.get("error", {}) if isinstance(payload, dict) else {}
    if not isinstance(error_block, dict):
        error_block = {}

    message = str(error_block.get("message", "")).strip()
    status = str(error_block.get("status", "")).strip().upper()

    if exc.code == 400:
        return (
            message or "Gemini rejected the request. Check the selected model name and request payload.",
            payload or {"http_status": exc.code, "detail": detail},
        )
    if exc.code == 401:
        return (
            "Gemini authentication failed. Check the configured API key or env var name.",
            payload or {"http_status": exc.code, "detail": detail},
        )
    if exc.code == 403:
        return (
            message or "Gemini access was denied. Verify API enablement, project permissions, and billing if required.",
            payload or {"http_status": exc.code, "detail": detail},
        )
    if exc.code == 429 or status == "RESOURCE_EXHAUSTED":
        return (
            "Gemini rate or quota limit hit. Wait and retry, or check your Google AI Studio quota.",
            payload or {"http_status": exc.code, "detail": detail},
        )

    short_message = message or f"Gemini request failed with HTTP {exc.code}."
    return (short_message, payload or {"http_status": exc.code, "detail": detail})


class DisabledProvider:
    """Disabled AI provider."""

    name = "disabled"

    def __init__(self, settings: dict) -> None:
        self.settings = settings

    def is_configured(self) -> bool:
        return False

    def ping(self) -> tuple[bool, str]:
        return False, "AI provider is disabled."

    def complete(self, request: AIRequest) -> AIResponse:
        return AIResponse(
            ok=False,
            feature=request.feature,
            provider=self.name,
            model="disabled",
            error="AI provider is disabled.",
        )


class MockProvider:
    """Offline mock provider for local AI workflow development."""

    name = "mock"

    def __init__(self, settings: dict) -> None:
        self.settings = settings

    def is_configured(self) -> bool:
        return True

    def ping(self) -> tuple[bool, str]:
        return True, "Mock AI provider is ready."

    def complete(self, request: AIRequest) -> AIResponse:
        if request.feature == "AI Connection Test":
            summary = "Hi, I am your MetaShell AI agent, ready for your command."
            return AIResponse(
                ok=True,
                feature=request.feature,
                provider=self.name,
                model=self.settings.get("ai_model", "mock"),
                summary=summary,
                recommendations=[],
                commands=[],
                raw_text=summary,
                raw_payload={"mock": True, "feature": "connection_test"},
            )

        if request.feature == "Scanner AI Recon Analyzer":
            extra = request.context.get("extra", {})
            hosts = extra.get("hosts", []) if isinstance(extra, dict) else []
            top_services = extra.get("top_services", []) if isinstance(extra, dict) else []
            host_count = extra.get("host_count", 0) if isinstance(extra, dict) else 0
            port_count = extra.get("result_count", 0) if isinstance(extra, dict) else 0
            top_host = hosts[0] if hosts else {}
            focus_host = str(top_host.get("host", "")) if isinstance(top_host, dict) else ""
            focus_ports = int(top_host.get("open_ports", 0)) if isinstance(top_host, dict) else 0
            summary = (
                f"Mock recon summary: {host_count} host(s) with {port_count} open port(s) in view. "
                f"{focus_host or 'The busiest host'} should be reviewed first."
            )
            recommendations = [
                AIRecommendation(
                    title=f"Prioritize {focus_host or 'the busiest host'}",
                    reason=(
                        f"It currently exposes {focus_ports} open port(s), which makes it the best candidate "
                        "for immediate vuln triage."
                    ),
                    confidence="medium",
                    metadata={"host": focus_host, "open_ports": focus_ports},
                ),
            ]
            if top_services:
                first = top_services[0]
                if isinstance(first, dict):
                    recommendations.append(
                        AIRecommendation(
                            title=f"Review {first.get('service', 'top')} exposure",
                            reason=(
                                f"{first.get('service', 'Service')} appears {first.get('count', 0)} time(s) "
                                "in the current result set. Validate versions and management surfaces next."
                            ),
                            confidence="low",
                            metadata=first,
                        )
                    )
            return AIResponse(
                ok=True,
                feature=request.feature,
                provider=self.name,
                model=self.settings.get("ai_model", "mock"),
                summary=summary,
                recommendations=recommendations,
                commands=[],
                raw_text=summary,
                raw_payload={"mock": True, "feature": "scanner"},
            )

        if request.feature == "Vulns AI Exploitability Triage":
            extra = request.context.get("extra", {})
            findings = extra.get("ranked_findings", []) if isinstance(extra, dict) else []
            finding_count = extra.get("finding_count", 0) if isinstance(extra, dict) else 0
            top = findings[0] if findings else {}
            top_name = str(top.get("name", "")) if isinstance(top, dict) else ""
            top_host = str(top.get("host", "")) if isinstance(top, dict) else ""
            top_score = int(top.get("exploitability_score", 0)) if isinstance(top, dict) else 0
            summary = (
                f"Mock triage summary: {finding_count} finding(s) reviewed. "
                f"{top_name or 'The top finding'} on {top_host or 'the priority host'} should be validated first."
            )
            recommendations = [
                AIRecommendation(
                    title=f"Triage {top_name or 'the top finding'} first",
                    reason=(
                        f"It currently leads the queue with an exploitability score of {top_score}. "
                        "Validate the pre-checks, then move into module or console prep."
                    ),
                    confidence="medium",
                    metadata={
                        "finding_id": top.get("id", ""),
                        "host": top_host,
                        "severity": top.get("severity", ""),
                        "matched_exploits": top.get("matched_exploits", []),
                    },
                ),
            ]
            commands = []
            if isinstance(top, dict):
                for command in top.get("suggested_commands", [])[:2]:
                    commands.append(
                        AICommand(
                            command=str(command),
                            reason="Mock provider surfaced the top local triage command.",
                            risk="medium",
                            needs_approval=True,
                        )
                    )
            return AIResponse(
                ok=True,
                feature=request.feature,
                provider=self.name,
                model=self.settings.get("ai_model", "mock"),
                summary=summary,
                recommendations=recommendations,
                commands=commands,
                raw_text=summary,
                raw_payload={"mock": True, "feature": "vulns"},
            )

        if request.feature == "Modules AI Recommender":
            extra = request.context.get("extra", {})
            candidates = extra.get("candidate_modules", []) if isinstance(extra, dict) else []
            findings = extra.get("priority_findings", []) if isinstance(extra, dict) else []
            selected_info = extra.get("selected_module_info", {}) if isinstance(extra, dict) else {}
            top = candidates[0] if candidates else {}
            module_path = str(top.get("path", "")) if isinstance(top, dict) else ""
            target = str(top.get("target", "")) if isinstance(top, dict) else ""
            payload = str(top.get("payload_hint", "")) if isinstance(top, dict) else ""
            summary = (
                f"Mock modules summary: {len(candidates)} candidate module(s) reviewed. "
                f"{module_path or selected_info.get('path', 'The top module')} is the best next operator path."
            )
            recommendations = [
                AIRecommendation(
                    title=f"Lead with {module_path or selected_info.get('path', 'the top module')}",
                    reason=(
                        "It best matches the current vuln evidence, target exposure, and staged setup context."
                    ),
                    confidence="medium",
                    metadata={
                        "module": module_path or selected_info.get("path", ""),
                        "target": target,
                        "payload": payload,
                        "required_options": top.get("required_options", [])[:5] if isinstance(top, dict) else [],
                        "finding_signal": findings[0].get("name", "") if findings else "",
                    },
                    commands=[
                        AICommand(
                            command=f"use {module_path}",
                            reason="Mock recommender selected the strongest module path.",
                            risk="medium",
                            needs_approval=True,
                        ),
                        AICommand(
                            command=f"set RHOSTS {target}",
                            reason="Mock recommender attached the best target.",
                            risk="medium",
                            needs_approval=True,
                        ) if target else None,
                    ],
                ),
            ]
            recommendations[0].commands = [item for item in recommendations[0].commands if item is not None]
            return AIResponse(
                ok=True,
                feature=request.feature,
                provider=self.name,
                model=self.settings.get("ai_model", "mock"),
                summary=summary,
                recommendations=recommendations,
                commands=[],
                raw_text=summary,
                raw_payload={"mock": True, "feature": "modules"},
            )

        if request.feature == "AutoExp AI Attack Chain Orchestrator":
            extra = request.context.get("extra", {})
            chains = extra.get("chains", []) if isinstance(extra, dict) else []
            chain_count = extra.get("chain_count", 0) if isinstance(extra, dict) else 0
            top_chain = chains[0] if chains else {}
            primary = top_chain.get("primary", {}) if isinstance(top_chain, dict) else {}
            target = str(top_chain.get("target", "")) if isinstance(top_chain, dict) else ""
            exploit = str(primary.get("exploit", "")) if isinstance(primary, dict) else ""
            exploit_short = exploit.split("/")[-1] if exploit else "the best exploit path"
            summary = (
                f"Mock attack-chain summary: {chain_count} target plan(s) reviewed. "
                f"{target or 'The top target'} should lead with {exploit_short} and keep one fallback ready."
            )
            recommendations = [
                AIRecommendation(
                    title=f"Lead with {exploit_short}",
                    reason=(
                        "The current chain has the strongest local combination of exploit rank, confidence, "
                        "and supporting target evidence."
                    ),
                    confidence="medium",
                    metadata={
                        "match_id": primary.get("match_id", ""),
                        "target": target,
                        "exploit": exploit,
                        "fallbacks": [
                            item.get("exploit", "").split("/")[-1]
                            for item in top_chain.get("fallbacks", [])[:2]
                        ] if isinstance(top_chain, dict) else [],
                    },
                    commands=[
                        AICommand(
                            command=str(command),
                            reason="Mock AutoExp planner surfaced the staged setup command.",
                            risk="medium",
                            needs_approval=True,
                        )
                        for command in top_chain.get("setup_commands", [])[:5]
                    ] if isinstance(top_chain, dict) else [],
                ),
            ]
            return AIResponse(
                ok=True,
                feature=request.feature,
                provider=self.name,
                model=self.settings.get("ai_model", "mock"),
                summary=summary,
                recommendations=recommendations,
                commands=[],
                raw_text=summary,
                raw_payload={"mock": True, "feature": "autoexp"},
            )

        if request.feature == "AutoExp AI Approval Copilot":
            extra = request.context.get("extra", {})
            review_chain = extra.get("review_chain", {}) if isinstance(extra, dict) else {}
            review_match = extra.get("review_match", {}) if isinstance(extra, dict) else {}
            verdict = str(extra.get("review_verdict", "hold")) if isinstance(extra, dict) else "hold"
            blockers = extra.get("review_blockers", []) if isinstance(extra, dict) else []
            overrides = extra.get("review_override_conditions", []) if isinstance(extra, dict) else []
            target = str(review_match.get("target", "")) if isinstance(review_match, dict) else ""
            exploit = str(review_match.get("exploit", "")) if isinstance(review_match, dict) else ""
            exploit_short = exploit.split("/")[-1] if exploit else "current exploit path"
            verdict_text = verdict.upper() if verdict else "HOLD"
            summary = (
                f"Mock approval review: {verdict_text} for {target or 'the current target'} using "
                f"{exploit_short}. Review blockers and pre-checks before launch."
            )
            recommendations = [
                AIRecommendation(
                    title=f"{verdict_text}: {exploit_short}",
                    reason=(
                        "The review weighed exploit confidence, local findings, workspace posture, "
                        "and the quality of the current evidence."
                    ),
                    confidence="medium",
                    metadata={
                        "verdict": verdict,
                        "match_id": review_match.get("id", ""),
                        "target": target,
                        "exploit": exploit,
                        "blockers": blockers[:4] if isinstance(blockers, list) else [],
                        "override_conditions": overrides[:3] if isinstance(overrides, list) else [],
                        "prechecks": review_chain.get("prechecks", [])[:4] if isinstance(review_chain, dict) else [],
                        "stop_conditions": review_chain.get("stop_conditions", [])[:4] if isinstance(review_chain, dict) else [],
                    },
                    commands=[
                        AICommand(
                            command=str(command),
                            reason="Mock approval review surfaced the staged setup command.",
                            risk="medium",
                            needs_approval=True,
                        )
                        for command in extra.get("review_setup_commands", [])[:5]
                    ] if isinstance(extra, dict) else [],
                ),
            ]
            return AIResponse(
                ok=True,
                feature=request.feature,
                provider=self.name,
                model=self.settings.get("ai_model", "mock"),
                summary=summary,
                recommendations=recommendations,
                commands=[],
                raw_text=summary,
                raw_payload={"mock": True, "feature": "autoexp_approval"},
            )

        summary = (
            f"Mock response for {request.feature} in {request.tab_name}. "
            f"Context keys: {', '.join(sorted(request.context.keys())) or 'none'}."
        )
        recommendations = [
            AIRecommendation(
                title="Review context",
                reason="Mock provider is active, so results are synthetic.",
                confidence="low",
            )
        ]
        commands = [
            AICommand(
                command="# mock suggestion only",
                reason="Mock provider does not issue live commands.",
                risk="low",
                needs_approval=True,
            )
        ]
        return AIResponse(
            ok=True,
            feature=request.feature,
            provider=self.name,
            model=self.settings.get("ai_model", "mock"),
            summary=summary,
            recommendations=recommendations,
            commands=commands,
            raw_text=summary,
            raw_payload={"mock": True},
        )


class OpenAIResponsesProvider:
    """Minimal OpenAI-compatible Responses API provider using urllib."""

    name = "openai"

    def __init__(self, settings: dict) -> None:
        self.settings = settings
        self.model = str(settings.get("ai_model") or "gpt-5.4-mini")
        if self.model.lower().startswith("gemini"):
            self.model = "gpt-5.4-mini"
        self.api_key = resolve_ai_api_key(settings)
        self.timeout = int(settings.get("ai_timeout_sec", 60))
        self.base_url = "https://api.openai.com/v1/responses"

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def ping(self) -> tuple[bool, str]:
        if not self.api_key:
            env_name = self.settings.get("ai_api_key_env", "OPENAI_API_KEY")
            return False, f"Missing API key in {env_name}."
        return True, f"OpenAI provider configured for {self.model}."

    def complete(self, request: AIRequest) -> AIResponse:
        if not self.api_key:
            return AIResponse(
                ok=False,
                feature=request.feature,
                provider=self.name,
                model=self.model,
                error="Missing AI API key.",
            )

        payload = {
            "model": self.model,
            "input": [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.user_prompt},
            ],
        }
        req = urllib.request.Request(
            self.base_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            message, raw_payload = _format_openai_http_error(exc)
            return AIResponse(
                ok=False,
                feature=request.feature,
                provider=self.name,
                model=self.model,
                error=message,
                raw_payload=raw_payload,
            )
        except Exception as exc:
            return AIResponse(
                ok=False,
                feature=request.feature,
                provider=self.name,
                model=self.model,
                error=str(exc),
            )

        output_text = ""
        for item in raw.get("output", []):
            if item.get("type") != "message":
                continue
            for content in item.get("content", []):
                if content.get("type") == "output_text":
                    output_text += content.get("text", "")
        return _response_from_text(
            feature=request.feature,
            provider=self.name,
            model=self.model,
            output_text=output_text,
            raw_payload=raw,
        )


class GeminiGenerateContentProvider:
    """Minimal Gemini REST provider using generateContent."""

    name = "gemini"

    def __init__(self, settings: dict) -> None:
        self.settings = settings
        self.model = str(settings.get("ai_model") or "gemini-2.5-flash")
        if self.model.lower().startswith("gpt-"):
            self.model = "gemini-2.5-flash"
        self.api_key = resolve_ai_api_key(settings)
        self.timeout = int(settings.get("ai_timeout_sec", 60))

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def ping(self) -> tuple[bool, str]:
        if not self.api_key:
            env_name = self.settings.get("ai_api_key_env", "GEMINI_API_KEY")
            return False, f"Missing Gemini API key in {env_name}."
        return True, f"Gemini provider configured for {self.model}."

    def complete(self, request: AIRequest) -> AIResponse:
        if not self.api_key:
            return AIResponse(
                ok=False,
                feature=request.feature,
                provider=self.name,
                model=self.model,
                error="Missing Gemini API key.",
            )

        payload = {
            "system_instruction": {
                "parts": [
                    {"text": request.system_prompt},
                ]
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {"text": request.user_prompt},
                    ],
                }
            ],
            "generationConfig": {
                "responseMimeType": "application/json",
            },
        }
        endpoint = (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent"
        )
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "x-goog-api-key": str(self.api_key),
                "Content-Type": "application/json",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            message, raw_payload = _format_gemini_http_error(exc)
            return AIResponse(
                ok=False,
                feature=request.feature,
                provider=self.name,
                model=self.model,
                error=message,
                raw_payload=raw_payload,
            )
        except Exception as exc:
            return AIResponse(
                ok=False,
                feature=request.feature,
                provider=self.name,
                model=self.model,
                error=str(exc),
            )

        output_parts: list[str] = []
        for candidate in raw.get("candidates", []):
            content = candidate.get("content", {})
            if not isinstance(content, dict):
                continue
            for part in content.get("parts", []):
                if isinstance(part, dict) and part.get("text"):
                    output_parts.append(str(part.get("text")))
        output_text = "\n".join(part for part in output_parts if part).strip()

        return _response_from_text(
            feature=request.feature,
            provider=self.name,
            model=self.model,
            output_text=output_text,
            raw_payload=raw,
        )


def build_provider(settings: dict) -> AIProvider:
    """Factory for the configured provider."""
    provider_name = str(settings.get("ai_provider") or "disabled").lower()
    if provider_name == "mock":
        return MockProvider(settings)
    if provider_name == "gemini":
        return GeminiGenerateContentProvider(settings)
    if provider_name == "openai":
        return OpenAIResponsesProvider(settings)
    return DisabledProvider(settings)
