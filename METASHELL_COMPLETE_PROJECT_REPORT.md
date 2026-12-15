# MetaShell Complete Project Report

Generated: 2026-04-14  
Project version: 2.7.0  
Primary package: `metashell/`

## 1. Executive Summary

MetaShell is a Textual-based terminal application for Metasploit-driven penetration testing workflows. It combines:

- a live Metasploit RPC client
- a multi-tab operator console
- scan and vulnerability ingestion
- workspace and notes management
- payload and listener tooling
- exploit planning and AI-assisted operator guidance
- local persistence with JSON compatibility and optional SQLite backing

The project is designed as a TUI-first "operations cockpit" for authorized offensive security work. The current codebase emphasizes:

- keyboard-first workflow
- resilient local persistence
- AI-assisted analysis instead of silent automation
- direct integration with Metasploit, Nmap, Nuclei, and `msfvenom`

## 2. Core Project Goals

The major goals of MetaShell are:

- provide a unified terminal workspace for day-to-day Metasploit operations
- reduce friction between recon, vuln triage, exploitation, and note taking
- persist engagement data locally across sessions
- add AI-assisted operator workflows for prioritization and planning
- keep control with the human operator through approval-aware AI behavior

## 3. Technology Stack

### Python dependencies

- `textual>=0.47.0` for the TUI framework
- `rich>=13.0.0` for rich terminal rendering
- `pymetasploit3>=1.0.3` for Metasploit RPC access
- `defusedxml>=0.7.0` for safe Nmap XML parsing

### External tools

- `msfrpcd` for Metasploit RPC daemon access
- `msfvenom` for payload generation
- `nmap` for scan and NSE-based recon/vuln workflows
- `nuclei` as an optional vulnerability engine

### Runtime model

- macOS-oriented developer experience
- Homebrew-aware binary discovery
- local file persistence in the user home directory
- `.env` and `.env.local` loading from the project root

## 4. High-Level Architecture

MetaShell is structured into six major layers:

1. `Launcher layer`
   - thin entry points for `python metashell.py` and `python -m metashell`

2. `App shell`
   - `MetaShell` in `metashell/app.py`
   - owns the Textual app lifecycle, tab composition, routing, dialogs, command palette, and MSF startup flow

3. `Metasploit integration`
   - `metashell/msf_client.py`
   - manages RPC connectivity, reconnect logic, console I/O, sessions, jobs, module info, and module execution

4. `Persistence and configuration`
   - `metashell/config.py`
   - `metashell/repository.py`
   - `metashell/persistence.py`
   - handles settings, env loading, JSON compatibility, and optional SQLite storage

5. `Shared utilities and UI primitives`
   - `metashell/ui.py`
   - `metashell/validation.py`
   - `metashell/host_identity.py`
   - `metashell/boot_overlay.py`

6. `Feature tabs and AI subsystem`
   - `metashell/tabs/*`
   - `metashell/ai/*`

## 5. Runtime Flow

The typical startup and usage flow is:

1. `metashell.py` imports `metashell.__main__.main`
2. `main()` creates `MetaShell` and runs the Textual app
3. `MetaShell` composes the full tab layout and shows the boot overlay
4. a background worker attempts to connect to or start Metasploit RPC
5. once connected, modules, sessions, dashboard metrics, and console state are refreshed
6. tabs interact with the same shared app object and the same `MsfClient`
7. persistent data is read through the repository-backed persistence layer
8. AI-enabled tabs call the shared `AIEngine`

## 6. Main Operator Workflows

### 6.1 Console-first workflow

- open Console
- send commands to Metasploit
- view output and session status
- inspect History for replay

### 6.2 Recon workflow

- run `Scanner`
- review scan results and AI analysis
- push top targets into `Workspace` or `Vulns`

### 6.3 Vulnerability workflow

- run `Vulns`
- collect findings from MSF auxiliary, Nmap NSE, Nuclei, or custom scripts
- use AI triage to prioritize findings
- route exploit suggestions into Console or AutoExp

### 6.4 Target intelligence workflow

- manage targets in `Workspace`
- track status, role, notes, vuln history, and creds
- prepare targets for AutoExp and reporting

### 6.5 Exploitation workflow

- analyze targets in `AutoExp`
- build exploit candidates
- generate AI attack plans and approval reviews
- queue or launch approved exploit paths

## 7. AI Architecture

MetaShell currently uses a shared AI foundation rather than tab-specific ad hoc integrations.

### Components

- `AIEngine`
  - central runtime service
  - builds prompts
  - delegates to a configured provider
  - logs requests, responses, and execution metadata

- `Providers`
  - `DisabledProvider`
  - `MockProvider`
  - `OpenAIResponsesProvider`
  - `GeminiGenerateContentProvider`

- `Policy`
  - risk-aware approval decisions
  - dangerous command detection
  - suggest-only and approval modes

- `Audit`
  - append-only JSONL event logging

- `Schemas`
  - structured `AIRequest`, `AIResponse`, `AIRecommendation`, and `AICommand`

### Current AI-enabled workflows

- `Scanner AI`
  - whole-scan analysis
  - selected-host analysis
  - host prioritization and recon suggestions

- `Vulns AI`
  - exploitability triage
  - selected-finding analysis
  - suggested next actions and commands

- `AutoExp AI`
  - attack chain planning
  - approval review and verdict
  - staged setup suggestions

- `Settings AI`
  - provider connection testing and runtime inspection

## 8. Storage Model

### Settings and runtime files

- `~/.metashell_settings.json`
- `~/.metashell_ai_audit.jsonl`
- `~/.metashell.db` when SQLite backend is enabled

### JSON-compatible persistent datasets

- `~/.metashell_history.json`
- `~/.metashell_workspace.json`
- `~/.metashell_notes.json`
- `~/.metashell_scans.json`
- `~/.metashell_creds.json`
- `~/.metashell_vulns.json`
- `~/.metashell_vuln_history.json`
- `~/.metashell_exploits.json`

### Storage strategy

- `config.py` defines settings and paths
- `repository.py` provides dataset specs, JSON backend, SQLite backend, and repository facade
- `persistence.py` exposes simple helper functions used by the tabs
- JSON remains compatible with prior saved data
- notes data supports migration from the older flat note format

## 9. Safety and Validation

The project includes several safeguards:

- input validation for scan targets, IPs, ports, and custom args
- AI policy enforcement and risk labeling
- dangerous command keyword detection
- environment-aware secret handling through env vars and `.env` loading
- host normalization helpers for correlating IPs, URLs, and `host:port` forms

## 10. File-by-File Inventory

This section covers the human-authored files in the current workspace. `__pycache__` files are intentionally excluded.

### 10.1 Root-level files

| File | Type | Purpose | Important content |
|---|---|---|---|
| `metashell.py` | Python launcher | Thin launcher for the package | imports `main()` from `metashell.__main__` |
| `.env.example` | env template | Example local config file | `MSF_PASS`, `OPENAI_API_KEY`, `GEMINI_API_KEY` |
| `.env` | local env file | Developer/local runtime secrets and overrides | Not for report publication with real secrets |
| `AI_MODULE_TODO_PLAN.md` | planning doc | AI feature backlog by module | module-by-module AI ideas |
| `FULL_MISSING_ROADMAP.md` | roadmap doc | missing-feature roadmap | critical, important, nice-to-have backlog |
| `full_project_report.md` | older report | earlier project report | helpful historical reference, but no longer the freshest report |
| `ppt.md` | presentation content | likely slide or talk material | project presentation support |
| `METASHELL_COMPLETE_PROJECT_REPORT.md` | report | this new comprehensive project report | current architecture and file reference |

### 10.2 Package metadata and entry files

| File | Main role | Key blocks |
|---|---|---|
| `metashell/__init__.py` | package metadata | `__version__`, `__author__` |
| `metashell/__main__.py` | module entry point | `main()` |
| `metashell/README.md` | end-user documentation | install, usage, project structure, tool requirements |
| `metashell/requirements.txt` | dependency manifest | `textual`, `rich`, `pymetasploit3`, `defusedxml` |

### 10.3 Core application files

| File | Main role | Key blocks and responsibilities |
|---|---|---|
| `metashell/app.py` | main Textual app shell | `MetaShell`, tab composition, bindings, dialogs, command palette, MSF boot lifecycle |
| `metashell/config.py` | global config and settings | env loading, settings normalization, AI key resolution, binary resolution, global file paths |
| `metashell/msf_client.py` | RPC integration layer | `MsfClient`, reconnect handling, RPC wrappers, session I/O, module execution |
| `metashell/repository.py` | storage abstraction | `DatasetSpec`, `JsonStorageBackend`, `SqliteStorageBackend`, `MetaShellRepository`, repository cache |
| `metashell/persistence.py` | compatibility helper layer | simple load/save wrappers for history, workspace, notes, scans, creds, vulns, exploit data |
| `metashell/validation.py` | validation layer | target validation, nmap arg filtering, lhost/port validation, custom command validation |
| `metashell/host_identity.py` | host correlation utility | `normalize_host`, `host_aliases`, `host_matches`, `find_matching_host`, `split_target_endpoint` |
| `metashell/boot_overlay.py` | startup screen | `BootOverlay`, boot progress animation, binary status display |
| `metashell/ui.py` | shared TUI primitives | `SectionHeader`, `MetricCard`, `StatusBanner`, `EmptyState`, `ActionStrip`, `ConfirmDialog`, command palette provider |
| `metashell/metashell.tcss` | TUI stylesheet | global look-and-feel, layout, colors, widget presentation |

### 10.4 AI subsystem files

| File | Main role | Key blocks and responsibilities |
|---|---|---|
| `metashell/ai/__init__.py` | AI exports | re-exports core AI classes |
| `metashell/ai/service.py` | AI orchestration | `AIEngine`, status, reload, test connection, request execution, audit logging |
| `metashell/ai/provider.py` | provider implementations | protocol, JSON extraction, provider parsing, disabled/mock/OpenAI/Gemini providers |
| `metashell/ai/policy.py` | AI safety rules | `ApprovalDecision`, `AIPolicy`, risk and approval logic |
| `metashell/ai/context.py` | compact context building | snapshot compaction for AI-safe payloads |
| `metashell/ai/prompts.py` | prompt generation | base system prompt and reusable feature prompt builder |
| `metashell/ai/schemas.py` | normalized data contracts | `AICommand`, `AIRecommendation`, `AIRequest`, `AIResponse` |
| `metashell/ai/audit.py` | audit logging | `AIAuditLogger` and JSONL event recording |

### 10.5 Tab files

| File | Tab purpose | Key blocks and responsibilities |
|---|---|---|
| `metashell/tabs/__init__.py` | tab re-export layer | exports tab classes for convenient imports |
| `metashell/tabs/status_bar.py` | live status widget | connection state, workspace name, sessions/jobs count, clock |
| `metashell/tabs/dashboard.py` | home dashboard | live metrics, activity views, targets, jobs, overview logging |
| `metashell/tabs/console.py` | MSF console UI | boot visuals, command entry, output colorization, log polling |
| `metashell/tabs/sessions.py` | session manager | session table, detail view, interact/upgrade/kill flow |
| `metashell/tabs/modules.py` | module explorer | module tree building, search, live detail fetching |
| `metashell/tabs/history.py` | command history | replay, export, filter, clear persisted history |
| `metashell/tabs/workspace.py` | target intelligence and engagement state | metadata editing, target management, status/role cycling, scan/vuln/cred correlation, reporting |
| `metashell/tabs/notes.py` | markdown notes system | folders, templates, note editing, tags, pinning, soft-delete, export |
| `metashell/tabs/scanner.py` | Nmap scanner and recon AI | concurrent jobs, XML parsing, history, workspace import, AI scan/host analysis |
| `metashell/tabs/credentials.py` | credential manager | add/edit creds, search, import from MSF, export CSV |
| `metashell/tabs/payloads.py` | payload generator | `msfvenom` wrapper, payload/format/encoder selection |
| `metashell/tabs/listeners.py` | handler management | exploit/multi/handler setup, job tracking, quick presets |
| `metashell/tabs/vulns.py` | vulnerability scanner and triage | multi-engine scans, finding normalization, history, report export, AI exploitability triage |
| `metashell/tabs/autoexploit.py` | exploit planning and launch orchestration | target import, exploit matching, ranking, AI planning, AI approval review, queue and launch flow |
| `metashell/tabs/settings.py` | app settings | RPC settings, binary paths, AI provider config, storage config, runtime summary, env awareness |

## 11. Tab-by-Tab Functional Breakdown

### Dashboard

- engagement snapshot
- activity timeline
- target status view
- live job/session visibility

### Console

- persistent Metasploit console I/O
- boot and reconnect visibility
- command history and output styling

### Sessions

- view live shells and meterpreter sessions
- open shell interaction pane
- kill or upgrade sessions

### Modules

- browse Metasploit module families
- inspect metadata and options
- search and navigate module tree

### History

- replay prior commands
- export operator command history
- filter and clear history

### Workspace

- manage engagement metadata
- store and classify targets
- correlate scans, vulns, creds, and notes around a selected target

### Notes

- create markdown notes with security-oriented templates
- organize notes by folder, tags, pin state, and trash
- export single or multiple notes

### Scanner

- launch Nmap with preset or custom args
- parse XML safely
- retain scan history
- export reports
- enrich recon with AI analysis

### Credentials

- store discovered usernames, passwords, tokens, or hashes
- import from MSF
- export to CSV

### Payloads

- generate `msfvenom` payloads
- select payloads, formats, encoders, output destinations

### Listeners

- create Metasploit handlers quickly
- view running jobs
- stop and manage listener jobs

### Vulns

- run vulnerability workflows across multiple engines
- normalize findings into one table
- keep vuln scan history
- export markdown reports
- use AI triage for exploitability

### AutoExp

- import workspace targets
- correlate scan data, vuln findings, and creds
- rank candidate exploits
- plan attack chains with AI
- gate launch behavior behind review and approval context

### Settings

- edit MSF connection settings
- configure paths to Nmap, `msfrpcd`, `msfvenom`, and Nuclei
- configure AI provider, model, approval mode, and storage backend
- reload, reset, reconnect, and test AI connectivity

## 12. Key Shared Data Structures

### Workspace

Typical fields include:

- `name`
- `client`
- `tester`
- `scope`
- `targets[]`

### Notes store

Typical fields include:

- `folders[]`
- `notes[]`
- `trash[]`

### AI response model

Typical fields include:

- `summary`
- `recommendations[]`
- `commands[]`
- `raw_payload`
- `error`

### Exploit match / AutoExp data

Typical fields include:

- target
- exploit module
- rank
- confidence
- state
- plan metadata

## 13. Current Strengths

- broad TUI coverage across core pentest workflows
- real Metasploit RPC integration
- persistent local workspace data
- AI architecture already shared instead of duplicated
- recon, vuln, and exploit workflows are partially AI-augmented
- storage layer is being prepared for SQLite-backed growth

## 14. Known Gaps and In-Progress Areas

The current codebase still has several roadmap-level gaps:

- automated tests are not yet present
- full live QA against a real MSF environment is still required
- Modules AI is still pending
- broader AI coverage for Dashboard, Notes, Workspace, Console, and Sessions is still pending
- some roadmap items like loot/evidence management and richer reporting are still future work

These gaps are tracked in:

- `FULL_MISSING_ROADMAP.md`
- `AI_MODULE_TODO_PLAN.md`

## 15. Suggested Use of This Report

This file is intended to serve as:

- a project handover document
- a submission/reference document
- a technical documentation baseline
- a reporting source for presentations and external summaries

It should be treated as the current canonical high-level architecture report for the codebase, superseding the older `full_project_report.md` where the two differ.
