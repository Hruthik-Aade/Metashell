# MetaShell AI Module TODO Plan

Date: 2026-04-02

## Purpose
This document is the working AI implementation plan for MetaShell.

We will build AI support module by module instead of trying to do everything at once.
Each module section below has:
- a feature name
- the target file/module
- the main objective
- the TODO checklist
- the completion criteria

## Working Rules
- Build the shared AI foundation first.
- Implement one module at a time.
- Keep AI in suggest-first mode by default.
- Require explicit approval before any command execution.
- Log every AI suggestion and every approved action.
- Prefer structured outputs over free-form text.
- Do not start autonomous exploitation until the assistant layer is stable.

## Recommended Build Order
1. Shared AI Foundation
2. Scanner AI Recon Analyzer
3. Vulns AI Exploitability Triage
4. Modules AI Module Recommender
5. Console AI Command Builder
6. Notes AI Note Writer
7. Dashboard AI Mission Brief
8. Workspace AI Target Prioritizer
9. Sessions AI Post-Exploitation Copilot
10. Credentials AI Credential Reasoner
11. Payloads AI Payload Selector
12. Listeners AI Handler Builder
13. History AI Workflow Extractor
14. Settings AI Control Center
15. AutoExp AI Attack Chain Orchestrator

## Phase 0: Shared AI Foundation
Target area:
- metashell/
- metashell/config.py
- metashell/app.py
- metashell/ui.py
- metashell/tabs/settings.py

Main goal:
Create the reusable AI layer that every module can call safely.

TODO:
- [ ] Add an `ai/` package inside `metashell/`
- [ ] Add `provider.py` for model/provider integration
- [ ] Add `context.py` for shared context builders
- [ ] Add `prompts.py` for reusable prompt templates
- [ ] Add `schemas.py` for structured AI response shapes
- [ ] Add `policy.py` for approval and safety rules
- [ ] Add `audit.py` for AI action logging
- [ ] Add `service.py` for the main `AIEngine` orchestration layer
- [ ] Add support for provider/model/api-key settings
- [ ] Add timeout, error, and retry handling
- [ ] Add structured JSON response parsing and validation
- [ ] Add a generic approval flow before command execution
- [ ] Add a common AI result panel or modal UI pattern
- [ ] Add persistence for AI history/audit data
- [ ] Add tests for provider mocking, schema validation, and approval flow

Definition of done:
- [ ] One shared AI service can be called from any tab
- [ ] One structured response format is working
- [ ] One approval dialog is working
- [ ] One audit log is saved successfully

## Dashboard Module
Target file:
- metashell/tabs/dashboard.py

AI feature:
- AI Mission Brief

Main goal:
Give the operator a concise summary of the current engagement state and the next best actions.

TODO:
- [ ] Collect dashboard context from workspace, scans, vulns, notes, creds, sessions, and jobs
- [ ] Add an `AI Brief` action on the dashboard
- [ ] Generate a short mission summary
- [ ] Generate top priority targets
- [ ] Generate top risks
- [ ] Generate next 3 recommended actions
- [ ] Render results in a dedicated dashboard AI panel
- [ ] Add a `send to tab` action for recommended next steps
- [ ] Handle empty/offline state cleanly

Definition of done:
- [ ] Dashboard can produce a useful engagement summary
- [ ] Recommended next actions can be followed from the UI

## Console Module
Target file:
- metashell/tabs/console.py

AI feature:
- AI Command Builder

Main goal:
Turn plain-English operator intent into safe, reviewable commands.

TODO:
- [ ] Add an AI prompt input or quick action in Console
- [ ] Pass active tab, active session, selected target, and recent console context into AI
- [ ] Generate command suggestions for Metasploit console usage
- [ ] Generate session-specific command suggestions when in session mode
- [ ] Show command preview before execution
- [ ] Add risk labels like low, medium, high
- [ ] Require approval before sending commands
- [ ] Log approved AI-generated commands in history and AI audit

Definition of done:
- [ ] User can ask for a command in plain English
- [ ] AI returns exact commands with explanation
- [ ] No command executes without approval

## Sessions Module
Target file:
- metashell/tabs/sessions.py

AI feature:
- AI Post-Exploitation Copilot

Main goal:
Help the operator understand session context and choose the next post-exploitation step.

TODO:
- [ ] Collect session metadata, user, platform, type, and recent shell output
- [ ] Add an `AI Suggest` action in the session detail view
- [ ] Generate enumeration suggestions
- [ ] Generate privilege escalation suggestions
- [ ] Generate lateral movement and pivot suggestions
- [ ] Generate loot collection suggestions
- [ ] Support shell and meterpreter sessions separately
- [ ] Add approval flow for sending suggested commands

Definition of done:
- [ ] AI can recommend useful next steps for the selected session
- [ ] Operator can approve and send commands from the suggestion list

## Modules Module
Target file:
- metashell/tabs/modules.py

AI feature:
- AI Module Recommender

Main goal:
Recommend the best Metasploit modules for the currently selected service, host, or finding.

TODO:
- [ ] Use selected module, target service, banner, OS, and vuln context
- [ ] Add an `AI Recommend` action
- [ ] Rank likely modules by fit and confidence
- [ ] Explain why each module matches
- [ ] Suggest required options for each module
- [ ] Suggest compatible payloads where relevant
- [ ] Add one-click `send to console` after approval

Definition of done:
- [ ] AI can recommend modules for real host/service context
- [ ] Recommendations include rationale and setup hints

## History Module
Target file:
- metashell/tabs/history.py

AI feature:
- AI Workflow Extractor

Main goal:
Find repeated operator patterns and convert them into reusable playbooks.

TODO:
- [ ] Feed recent command history into AI
- [ ] Identify common successful command sequences
- [ ] Identify failed or noisy workflows
- [ ] Add `AI Review History` action
- [ ] Generate reusable playbook suggestions
- [ ] Add option to save useful sequences into notes or a playbook store

Definition of done:
- [ ] AI can summarize what workflows worked and which should be reused

## Workspace Module
Target file:
- metashell/tabs/workspace.py

AI feature:
- AI Target Prioritizer

Main goal:
Tell the operator which host should be worked first and why.

TODO:
- [ ] Combine target status, ports, findings, creds, notes, and sessions
- [ ] Add `AI Prioritize` action
- [ ] Rank targets by exploitability and value
- [ ] Explain the ranking
- [ ] Suggest the best next action for the top target
- [ ] Allow pushing the recommended target to Scanner, Vulns, or Console

Definition of done:
- [ ] Workspace can produce a prioritized target list with reasoning

## Notes Module
Target file:
- metashell/tabs/notes.py

AI feature:
- AI Note Writer

Main goal:
Automatically generate clean pentest notes from live MetaShell data.

TODO:
- [ ] Add `AI Write` action in the editor toolbar
- [ ] Support note generation from target, vuln, creds, recon, or methodology context
- [ ] Generate a title, tags, folder suggestion, and note body
- [ ] Support append-to-note and replace-note modes
- [ ] Support note summaries for long notes
- [ ] Log the AI generation source in note metadata if needed

Definition of done:
- [ ] AI can generate usable notes from current engagement context

## Scanner Module
Target file:
- metashell/tabs/scanner.py

AI feature:
- AI Recon Analyzer

Main goal:
Turn scan output into attack surface insight and next-step guidance.

TODO:
- [ ] Collect scan rows, OS guesses, banners, and open services
- [ ] Add `AI Analyze` action
- [ ] Generate host-by-host summaries
- [ ] Flag unusual or high-value ports
- [ ] Infer likely technologies or attack paths
- [ ] Suggest the next recon steps
- [ ] Suggest which host should move to vuln analysis first

Definition of done:
- [ ] AI can summarize a scan and recommend immediate follow-up actions

## Credentials Module
Target file:
- metashell/tabs/credentials.py

AI feature:
- AI Credential Reasoner

Main goal:
Find the most promising credential reuse paths and testing order.

TODO:
- [ ] Collect creds plus workspace target/service context
- [ ] Add `AI Analyze Creds` action
- [ ] Suggest likely reuse paths
- [ ] Suggest service-to-credential matches
- [ ] Rank high-value credentials
- [ ] Suggest what to try next without executing automatically

Definition of done:
- [ ] AI can identify likely credential reuse opportunities with reasons

## Payloads Module
Target file:
- metashell/tabs/payloads.py

AI feature:
- AI Payload Selector

Main goal:
Recommend the most suitable payload, format, and encoder for the target context.

TODO:
- [ ] Use target OS, architecture, egress assumptions, and desired delivery style
- [ ] Add `AI Recommend Payload` action
- [ ] Suggest payload type
- [ ] Suggest output format
- [ ] Suggest encoder if appropriate
- [ ] Suggest handler requirements
- [ ] Explain tradeoffs between stealth, reliability, and compatibility

Definition of done:
- [ ] AI can recommend a payload and explain why it fits

## Listeners Module
Target file:
- metashell/tabs/listeners.py

AI feature:
- AI Handler Builder

Main goal:
Generate the correct listener configuration for the chosen payload and delivery plan.

TODO:
- [ ] Read payload selection and transport info
- [ ] Add `AI Build Handler` action
- [ ] Suggest exploit/multi/handler configuration
- [ ] Suggest options like ExitOnSession, LHOST, LPORT, transport choice
- [ ] Preview handler commands before sending to console
- [ ] Require approval before command injection

Definition of done:
- [ ] AI can build correct handler commands from payload context

## Vulns Module
Target file:
- metashell/tabs/vulns.py

AI feature:
- AI Exploitability Triage

Main goal:
Rank findings by real exploitation value rather than scanner severity alone.

TODO:
- [ ] Collect finding data, evidence, version data, matched exploits, and target posture
- [ ] Add `AI Triage` action
- [ ] Generate exploitability score
- [ ] Explain why a finding matters
- [ ] Suggest pre-checks before exploitation
- [ ] Suggest best next action per finding
- [ ] Support AI-generated triage notes

Definition of done:
- [ ] AI can re-rank findings into an operator-meaningful queue

## AutoExp Module
Target file:
- metashell/tabs/autoexploit.py

AI feature:
- AI Attack Chain Orchestrator

Main goal:
Use AI to build and later supervise exploit chains, while staying approval-driven.

TODO:
- [ ] Collect scan, vuln, creds, module matches, payload, and handler context
- [ ] Add `AI Plan Attack Chain` action
- [ ] Generate exploit chain proposals
- [ ] Generate fallback chain proposals
- [ ] Generate success checks and stop conditions
- [ ] Require approval at every execution stage
- [ ] Add strong audit logging
- [ ] Delay full autonomous execution until all earlier modules are stable

Definition of done:
- [ ] AI can build a structured exploit plan with operator approval checkpoints

## Settings Module
Target file:
- metashell/tabs/settings.py

AI feature:
- AI Control Center

Main goal:
Let the operator configure the AI provider and safety behavior.

TODO:
- [ ] Add AI provider selection
- [ ] Add AI model selection
- [ ] Add API key or env-var source handling
- [ ] Add temperature / reasoning policy if needed
- [ ] Add approval mode selection
- [ ] Add logging mode selection
- [ ] Add suggest-only vs controlled execution mode
- [ ] Add AI test connection action

Definition of done:
- [ ] AI configuration is manageable from within MetaShell settings

## Shared Safety Checklist
- [ ] Every AI execution path has a review step
- [ ] Every AI-generated command is visible before execution
- [ ] Every AI action is logged
- [ ] Scope checks exist for dangerous actions
- [ ] Failures degrade cleanly without crashing the TUI

## Shared Testing Checklist
- [ ] Unit tests for schema validation
- [ ] Unit tests for provider wrapper
- [ ] Unit tests for approval policy
- [ ] Unit tests for context builders
- [ ] Manual test for each module with real UI interaction
- [ ] Manual test for offline mode
- [ ] Manual test for invalid provider/API-key configuration

## Completion Strategy
For each module, use this order:
1. Build context collection
2. Build prompt
3. Build structured output schema
4. Add UI button/panel
5. Add approval path if execution is involved
6. Add audit logging
7. Test with normal data
8. Test with empty/offline/error states

## Immediate Next Step
Start with:
- Shared AI Foundation
- Scanner AI Recon Analyzer
- Vulns AI Exploitability Triage
- Modules AI Module Recommender

