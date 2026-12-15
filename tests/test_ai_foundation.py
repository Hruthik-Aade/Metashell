from __future__ import annotations

import json
import os
import tempfile
import unittest

from metashell.ai.audit import AIAuditLogger
from metashell.ai.policy import AIPolicy
from metashell.ai.provider import MockProvider, _extract_json_payload, _response_from_text
from metashell.ai.schemas import AICommand, AIRequest, AIResponse
from metashell.ai.service import AIEngine


def _mock_settings(**overrides: object) -> dict:
    settings = {
        "ai_provider": "mock",
        "ai_model": "mock-model",
        "ai_api_key_env": "",
        "ai_approval_mode": "always",
        "ai_execution_mode": "suggest_only",
    }
    settings.update(overrides)
    return settings


class AIFoundationTests(unittest.TestCase):
    def test_extract_json_payload_handles_markdown_fences(self) -> None:
        payload = _extract_json_payload(
            "```json\n{\"summary\": \"ready\", \"commands\": []}\n```"
        )
        self.assertEqual(payload, {"summary": "ready", "commands": []})

    def test_response_from_text_builds_structured_output(self) -> None:
        output = json.dumps(
            {
                "summary": "Scanner summary",
                "recommendations": [
                    {
                        "title": "Check host",
                        "reason": "Interesting services found.",
                        "commands": [{"command": "nmap -sV 10.0.0.5", "risk": "low", "needs_approval": True}],
                    }
                ],
                "commands": [{"command": "run", "risk": "high", "needs_approval": True}],
            }
        )
        response = _response_from_text(
            feature="Scanner AI Recon Analyzer",
            provider="mock",
            model="mock-model",
            output_text=output,
            raw_payload={},
        )

        self.assertTrue(response.ok)
        self.assertEqual(response.summary, "Scanner summary")
        self.assertEqual(response.recommendations[0].title, "Check host")
        self.assertEqual(response.commands[0].command, "run")

    def test_policy_requires_approval_for_dangerous_commands(self) -> None:
        policy = AIPolicy(approval_mode="high_risk", execution_mode="controlled")
        decision = policy.assess_commands(
            [
                AICommand(command="exploit", risk="medium", needs_approval=False),
                AICommand(command="sessions -K", risk="low", needs_approval=False),
            ]
        )

        self.assertTrue(decision.requires_approval)
        self.assertEqual(decision.risk_level, "high")
        self.assertEqual(len(decision.dangerous_commands), 2)

    def test_policy_flags_commands_outside_allowed_scope(self) -> None:
        policy = AIPolicy(approval_mode="high_risk", execution_mode="controlled")
        decision = policy.assess_commands(
            [
                AICommand(command="set RHOSTS 10.0.0.99", risk="medium", needs_approval=False),
                AICommand(command="set LHOST 192.168.56.1", risk="low", needs_approval=False),
            ],
            allowed_targets=["10.0.0.5"],
        )

        self.assertTrue(decision.requires_approval)
        self.assertEqual(decision.risk_level, "high")
        self.assertEqual(decision.scope_violations, ["set RHOSTS 10.0.0.99"])

    def test_ai_engine_assess_response_derives_allowed_targets_from_context(self) -> None:
        engine = AIEngine(settings=_mock_settings(ai_execution_mode="controlled", ai_approval_mode="high_risk"))
        response = AIResponse(
            ok=True,
            feature="AutoExp AI Approval Copilot",
            provider="mock",
            model="mock-model",
            commands=[AICommand(command="set RHOSTS 10.0.0.99", risk="medium", needs_approval=False)],
        )

        decision = engine.assess_response(response, extra={"review_match": {"target": "10.0.0.5"}})

        self.assertTrue(decision.requires_approval)
        self.assertEqual(decision.scope_violations, ["set RHOSTS 10.0.0.99"])

    def test_mock_provider_connection_response(self) -> None:
        request = AIRequest(
            feature="AI Connection Test",
            tab_name="Settings",
            system_prompt="system",
            user_prompt="user",
        )
        response = MockProvider(_mock_settings()).complete(request)

        self.assertTrue(response.ok)
        self.assertIn("MetaShell AI agent", response.summary)

    def test_ai_engine_mock_scanner_flow_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = AIEngine(settings=_mock_settings())
            engine.audit = AIAuditLogger(os.path.join(tmp, "ai_audit.jsonl"))
            response = engine.run(
                feature="Scanner AI Recon Analyzer",
                tab_name="Scanner",
                goal="Summarize recon results.",
                selection={"target": "10.0.0.5"},
                extra={
                    "hosts": [{"host": "10.0.0.5", "open_ports": 3}],
                    "top_services": [{"service": "http", "count": 2}],
                    "host_count": 1,
                    "result_count": 3,
                },
            )

        self.assertTrue(response.ok)
        self.assertIn("10.0.0.5", response.summary)
        self.assertTrue(response.recommendations)

    def test_ai_engine_mock_autoexp_review_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = AIEngine(settings=_mock_settings())
            engine.audit = AIAuditLogger(os.path.join(tmp, "ai_audit.jsonl"))
            response = engine.run(
                feature="AutoExp AI Approval Copilot",
                tab_name="AutoExp",
                goal="Review the selected exploit path.",
                selection={"target": "10.0.0.5"},
                extra={
                    "review_verdict": "hold",
                    "review_blockers": ["Verify version"],
                    "review_override_conditions": ["Override only with independent validation"],
                    "review_setup_commands": ["use exploit/windows/smb/ms17_010_eternalblue"],
                    "review_match": {
                        "id": "match-1",
                        "target": "10.0.0.5",
                        "exploit": "exploit/windows/smb/ms17_010_eternalblue",
                    },
                    "review_chain": {
                        "prechecks": ["Confirm SMB service"],
                        "stop_conditions": ["Abort on patched target"],
                    },
                },
            )

        self.assertTrue(response.ok)
        self.assertIn("HOLD", response.summary)
        self.assertEqual(response.recommendations[0].metadata.get("verdict"), "hold")

    def test_ai_engine_mock_modules_recommender_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = AIEngine(settings=_mock_settings())
            engine.audit = AIAuditLogger(os.path.join(tmp, "ai_audit.jsonl"))
            response = engine.run(
                feature="Modules AI Recommender",
                tab_name="Modules",
                goal="Recommend the best Metasploit modules for the current findings.",
                selection={"selected_module": "", "search_query": ""},
                extra={
                    "candidate_modules": [
                        {
                            "path": "exploit/linux/samba/is_known_pipename",
                            "target": "10.0.0.5",
                            "payload_hint": "linux/x64/meterpreter/reverse_tcp",
                            "required_options": ["RHOSTS", "RPORT"],
                        }
                    ],
                    "priority_findings": [{"name": "SMB RCE Candidate"}],
                },
            )

        self.assertTrue(response.ok)
        self.assertIn("candidate module", response.summary.lower())
        self.assertEqual(response.recommendations[0].metadata.get("module"), "exploit/linux/samba/is_known_pipename")


if __name__ == "__main__":
    unittest.main()
