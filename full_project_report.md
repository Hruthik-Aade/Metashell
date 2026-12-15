# MetaShell Full Project Report

Date: 2026-03-16

## 1) Project identity and purpose
MetaShell is a macOS-focused Terminal UI (TUI) for interacting with Metasploit Framework via the MSGRPC interface. It provides a multi-tab, Textual-based interface for console I/O, session management, module browsing, scanning, vulnerability correlation, payload generation, listener management, credential tracking, notes, and workspace/engagement tracking.

Primary goals:
- Provide a fast, keyboard-driven UI for Metasploit operations.
- Add workflow tooling for reconnaissance, scanning, vulnerability tracking, and exploitation planning.
- Persist engagement data locally as JSON files.

Version: 2.7.0
Author: hruthik_aade

## 2) Repository layout and entry points
Top-level:
- metashell.py: thin launcher for the package.
- metashell/README.md: end-user documentation.
- metashell/requirements.txt: Python dependencies.
- metashell/ (package): main implementation.

Entry points:
- python metashell.py
- python -m metashell (metashell/__main__.py)

## 3) Dependencies and runtime requirements
Python:
- Python 3.9+ (as documented in README)

Python packages (requirements.txt):
- textual>=0.47.0
- rich>=13.0.0
- pymetasploit3>=1.0.3
- defusedxml>=0.7.0

External tools used (detected via PATH and Homebrew locations):
- Metasploit Framework (msfrpcd, msfvenom)
- nmap (scanner and vuln scripts)
- nuclei (optional, vulnerability scanning)

Platform:
- macOS is the target environment (Homebrew paths are prioritized).

## 4) High-level architecture
### Core layers
1) UI shell (Textual App):
   - metashell/app.py defines MetaShell (App) and overall UI composition.
2) RPC client and system integration:
   - metashell/msf_client.py handles connection to Metasploit MSGRPC, daemon management, and RPC calls.
3) Persistence layer:
   - metashell/persistence.py reads/writes JSON stores with bounded history sizes.
4) Validation layer:
   - metashell/validation.py validates targets, ports, and CLI args with explicit dangerous-character filtering.
5) Tabs (features):
   - metashell/tabs/* defines individual UI tabs and tool workflows.
6) Styling:
   - metashell/metashell.tcss defines TUI color scheme and layout styles.

### Data flow summary
- UI actions call MsfClient for RPC interactions.
- Results and user data are stored via persistence helpers in JSON files under the user home directory.
- Scanners and external tools run via subprocess with stdout parsing.
- Tabs communicate via the Textual App instance (e.g., to send commands to console or to update workspace/notes).

## 5) Configuration and constants
File: metashell/config.py
- CONFIG dict:
  - host (default 127.0.0.1)
  - port (default 55553)
  - password (default from MSF_PASS env or msf_password)
  - ssl (default True)
- Data files (in user home):
  - ~/.metashell_history.json
  - ~/.metashell_workspace.json
  - ~/.metashell_notes.json
  - ~/.metashell_scans.json
  - ~/.metashell_creds.json
  - ~/.metashell_vulns.json
  - ~/.metashell_exploits.json
- Max entry limits:
  - history 1000, scans 100, vulns 500, exploits 200
- BANNER: Rich-styled ASCII banner for UI.

## 6) Persistence layer
File: metashell/persistence.py
Core responsibilities:
- _read_json and _write_json: resilient JSON read/write wrappers.
- History:
  - load_history, save_history, append_history
  - bounded to MAX_HISTORY_ENTRIES
- Workspace:
  - load_workspace, save_workspace
  - default structure: name, client, tester, scope, targets[]
- Notes:
  - load_notes_store and save_notes_store
  - migration from old dict format to richer note objects
  - backward-compat load_notes/save_notes wrapper
- Scan history:
  - load_scans, save_scans
- Credentials:
  - load_credentials, save_credentials
- Vulnerability findings:
  - load_vulns, save_vulns
- Exploit matches:
  - load_exploits, save_exploits

## 7) Validation and safety
File: metashell/validation.py
- Dangerous character blacklist to mitigate shell injection in args and targets.
- Functions:
  - validate_scan_target: accepts IP, CIDR, hostname, or URL.
  - validate_nmap_args: rejects shell metacharacters.
  - validate_ip_address: IP, CIDR, or hostname check.
  - validate_port: numeric 1-65535.
  - validate_lhost: IP or hostname.
  - validate_nuclei_args: same character safety as nmap args.
  - validate_custom_command: forbids dangerous shell metacharacters.

## 8) Main application lifecycle
File: metashell/app.py
Class: MetaShell (textual.app.App)
- BINDINGS: F1-F12 tabs, Alt number aliases, Ctrl+Q quit, Ctrl+L clear, Ctrl+R refresh sessions, Ctrl+E export notes.
- compose():
  - Header, StatusBar, TabbedContent with 12 tab panes, Footer.
- on_mount():
  - triggers MSF auto-connect in a background thread.
- _start_msf_background():
  - uses MsfClient.auto_connect_or_start, with callbacks to update UI.
- _on_msf_ready():
  - updates console state, registers reconnect callback, loads modules and sessions.
- _on_msf_fail():
  - sets console to fail mode and still loads modules.
- _on_reconnect_event():
  - sends reconnect status to console log.
- action_* handlers:
  - tab switching, clear log, reload sessions, export notes.
- send_to_console():
  - sends command(s) to ConsoleTab input or directly runs multi-line commands.
- set_active_session():
  - sets the active session in ConsoleTab with a banner.
- generate_target_note():
  - creates a template note in NotesTab for a target IP.

## 9) Metasploit RPC client
File: metashell/msf_client.py
Class: MsfClient
Responsibilities:
- Establish and manage RPC connection (SSL or non-SSL, retries).
- Start msfrpcd daemon if necessary, kill stale daemons on configured port.
- Provide RPC wrappers for modules, sessions, jobs, and console operations.

Key mechanics:
- Thread-safe state with locks: connected, starting, reconnecting.
- _try_connect_with(): connection attempt with timeout thread.
- _try_connect(): tries configured SSL and fallback.
- auto_connect_or_start():
  - attempt direct connection, kill stale daemon, attempt again, start msfrpcd if needed, retry.
- _start_reconnect() and _reconnect_loop(): background reconnect with status callbacks.
- _find_msfrpcd(): path detection.
- _kill_stale_msfrpcd(): uses lsof to kill stale listeners on port.

RPC helpers:
- get_modules(mtype): returns list of module tuples (type, name, desc, rank).
- get_module_info(mtype, mname): returns detailed info including options.
- get_sessions(): returns session rows for UI display.
- kill_session, read_session, write_session.
- execute_module(): runs module via RPC for auto-exploit.
- get_jobs(), get_session_ids(), get_sessions_full(), get_compatible_payloads().
- send_command_async(): writes to MSF console and appends history.
- search_modules(): search across types.
- status(): returns LIVE, OFFLINE, BOOTING, RECONNECTING.

Failure handling:
- Connection errors flag disconnected state and trigger reconnect loop.
- Operations generally return safe defaults (empty lists/strings) if disconnected.

## 10) Styling
File: metashell/metashell.tcss
- Defines overall theme (dark background, red accents).
- Includes styles for headers, footers, inputs, buttons, datatables, logs.
- Custom styles for boot screen, module loader, vulnerability severities, auto-exploit statuses.

## 11) Tab system overview
All tabs are in metashell/tabs/
- status_bar.py
- console.py
- sessions.py
- modules.py
- history.py
- workspace.py
- notes.py
- scanner.py
- credentials.py
- payloads.py
- listeners.py
- vulns.py
- autoexploit.py

Tabs are instantiated in app.py and share the same MsfClient instance where relevant.

## 12) Status bar
File: metashell/tabs/status_bar.py
Class: StatusBar (Static)
- Displays connection status, workspace name, session count, job count, hostname, and clock.
- Uses spinner frames when booting or reconnecting.
- Caches session/job counts for 5 seconds to reduce RPC load.

## 13) Console tab
File: metashell/tabs/console.py
Class: ConsoleTab (Vertical)
Key features:
- Boot animation with glitch-decoding banner and progress steps.
- Autodetects nmap and msfrpcd paths on mount.
- Polls MSF console output and active session output in a background thread.
- Command input with history (up/down). Supports backgrounding a session with 'background'.
- Output colorization for errors, warnings, and successes.

Boot flow:
- _animate_boot() shows banner, steps, progress bar until MSF connection succeeds or fails.
- show_ready() or show_fail() transitions to live console.

Command execution:
- _run() routes commands to active session or MSF console.
- Logs commands with prefix [Session N] or [local].
- Writes history with success/failure status.

## 14) Sessions tab
File: metashell/tabs/sessions.py
Class: SessionsTab (Horizontal)
Features:
- Lists active sessions with refresh.
- Shows session details with quick actions.
- Allows interact mode with a live shell (polls output every 0.5s).
- Command history per session, navigable with up/down keys.
- Upgrade shell to meterpreter, kill sessions.

## 15) Modules tab
File: metashell/tabs/modules.py
Class: ModulesTab (Horizontal)
Features:
- Loads modules from MSF and builds a type -> platform -> module tree.
- Expand/collapse tree and view details on highlight.
- Detail panel shows module metadata, options, description, rank.
- Search function filters modules by name/description.
- Use Module action sends 'use mtype/mname' to console.

## 16) History tab
File: metashell/tabs/history.py
Class: HistoryTab (Vertical)
Features:
- Shows command history from persistence.
- Filter input, export history to a timestamped JSON in user home.
- Replay selected command to console.
- Clear history.

## 17) Workspace tab
File: metashell/tabs/workspace.py
Class: WorkspaceTab (Horizontal)
Purpose:
- Engagement metadata and target tracking.

Key features:
- Workspace metadata: name, client, tester, scope.
- Target table with status and role fields.
- Summary counts by status.
- Target detail panel with known open ports from scan history.
- Actions:
  - Quick Scan (send module setup to console)
  - Set RHOSTS (send to console)
  - Bulk RHOSTS (alive + vulnerable)
  - Create Note (template in NotesTab)
  - Cycle status/role.
- Import targets from scan history.
- Export engagement report to Markdown in user home.

## 18) Notes tab
File: metashell/tabs/notes.py
Class: NotesTab (Horizontal)
Purpose:
- Full-featured note system with folders, tags, templates, preview, export.

Key features:
- 3-panel layout: folders, note list, editor.
- Supports pinned notes, tags, search, sort by modified/created/title.
- Markdown TextArea with preview mode.
- Templates for recon, vulnerabilities, credentials, methodology, target.
- Auto-save every 30 seconds and on note switch.
- Export single note or all notes to Markdown files.
- Trash support (soft delete and restore by moving back).

Data model (per note):
- id, title, content, folder, pinned, tags[], created, modified.

Public API:
- programmatic_create(): used by app.py and vuln scan to create notes automatically.

## 19) Scanner tab (Nmap)
File: metashell/tabs/scanner.py
Class: ScannerTab (Horizontal)
Purpose:
- Run nmap scans with profiles, show results, integrate with workspace and MSF suggestions.

Key features:
- Profiles: Quick, Default, Full, Stealth, Vuln, UDP.
- Concurrent scan jobs with progress tracking and status updates.
- Output parsing with defusedxml and OS detection.
- Results table with filter and port detail panel.
- MSF suggestions for highlighted services/banners.
- Scan history (persisted) with ability to reload past results.
- Export scan report to Markdown in user home.
- Add results to workspace (single row or all results).

Safety:
- Validate target and args; forbid dangerous characters.
- Uses --stats-every for live progress updates.

## 20) Vulnerability scanner tab
File: metashell/tabs/vulns.py
Class: VulnScannerTab (Horizontal)
Purpose:
- Multi-engine vulnerability scanning and normalization into a unified findings list.

Engines:
- MSF auxiliary modules
- Nmap vuln scripts
- Nuclei (JSONL output)
- Custom command (with {TARGET} substitution)

Profiles:
- Quick Web, SMB/RDP, Full Audit

Features:
- Findings table with severity filtering and search.
- Details panel for selected finding.
- Exploit suggestion panel (MSF search) with quick-use hints.
- Terminal output panel for scan logs.
- Report export to Markdown in user home (summary + detailed findings).
- Auto-create NotesTab report after scans.
- Add findings to workspace.
- Scheduler for periodic scans (15m, 30m, 1h, 2h, 4h).

Finding model:
- id, severity, host, port, name, cve, engine, confidence, description, remediation, references, raw_output, matched_exploits, timestamp.

## 21) Payloads tab
File: metashell/tabs/payloads.py
Class: PayloadsTab (Vertical)
Purpose:
- Provide msfvenom wrapper to generate payloads.

Features:
- Preset payloads, formats, encoders.
- Validates LHOST/LPORT.
- Generates payload and captures output.
- Generate & Listen: auto-launch handler in ListenersTab.
- Copy command via pbcopy if available (macOS).

## 22) Listeners tab
File: metashell/tabs/listeners.py
Class: ListenersTab (Horizontal)
Purpose:
- Create and manage exploit/multi/handler jobs.

Features:
- Payload presets and manual configuration.
- Validation for LHOST/LPORT.
- Launch handler via MSF console commands.
- Show active jobs and allow stop.
- Send commands to Console tab if preferred.

## 23) Credentials tab
File: metashell/tabs/credentials.py
Class: CredentialsTab (Horizontal)
Purpose:
- Store discovered credentials, import from MSF, export to CSV.

Features:
- CRUD credentials (host, port, service, user, secret, type, notes).
- Filter and detail view; secrets masked in UI.
- Import from MSF database via db.creds.
- Export to metashell_creds.csv in current directory.

## 24) Auto-Exploit tab
File: metashell/tabs/autoexploit.py
Class: AutoExploitTab (Horizontal)
Purpose:
- Correlate scan data and vulnerabilities to match exploits and launch them.

Workflow:
1) Analyze targets from workspace or manual input.
2) Correlate services from scan history and vuln findings.
3) Match to built-in service/CVE exploit maps.
4) Optionally search MSF for unmatched services.
5) Rank by MSF rank and confidence.
6) Launch selected or all exploits with auto-filled options.

Key data:
- _SERVICE_EXPLOITS and _CVE_EXPLOITS maps.
- Ranked status tracking (pending, running, success, failed).
- Attack plan view and export to Markdown.
- Auto-update workspace status to Exploited on successful session.

## 25) History, data, and report outputs
Persistence files in home directory:
- ~/.metashell_history.json
- ~/.metashell_workspace.json
- ~/.metashell_notes.json
- ~/.metashell_scans.json
- ~/.metashell_creds.json
- ~/.metashell_vulns.json
- ~/.metashell_exploits.json

Exported outputs (home directory unless noted):
- metashell_scan_report.md
- metashell_vuln_report.md
- metashell_attack_plan.md
- metashell_all_notes_*.md
- metashell_<note>.md
- metashell_<workspace>_*.md (engagement report)
- metashell_<timestamp>.json (history export)
- metashell_creds.csv (current working directory)

## 26) Application behavior and error handling
General patterns:
- Defensive try/except around UI interactions and RPC calls to avoid UI crashes.
- Graceful fallback when RPC disconnected (OFFLINE mode).
- UI updates are marshaled onto Textual UI thread via call_from_thread.
- Background tasks use @work(thread=True).

## 27) Security and safety notes
- Input validation restricts shell metacharacters in user-provided arguments.
- Custom command validation uses the same dangerous character filter.
- External tools are invoked via subprocess with argv arrays where possible.
- Persistence files store sensitive data (credentials, notes, findings). Protect file permissions and consider secure storage if needed.

## 28) How the UI starts up (end-to-end)
1) User runs python metashell.py or python -m metashell.
2) MetaShell App initializes MsfClient.
3) Console tab starts boot animation.
4) MsfClient attempts RPC connection; if unavailable, tries to start msfrpcd.
5) UI updates status bar and console based on success/failure.
6) Modules and sessions are loaded asynchronously on success.

## 29) Detailed per-file reference
### Root
- metashell.py: entry wrapper invoking metashell.__main__.main.

### Package metadata
- metashell/__init__.py: version and author constants.
- metashell/__main__.py: instantiates and runs MetaShell; ensures shutdown on exit.

### Core
- metashell/app.py: App class, UI composition, bindings, and tab coordination.
- metashell/config.py: RPC config, file paths, banners, limits.
- metashell/msf_client.py: MSF RPC client wrapper, daemon management, RPC helpers.
- metashell/persistence.py: JSON persistence, migrations, entry bounds.
- metashell/validation.py: input validation for targets, args, and ports.
- metashell/metashell.tcss: UI style rules.

### Tabs
- metashell/tabs/status_bar.py: connection status + metrics.
- metashell/tabs/console.py: console I/O and boot animation.
- metashell/tabs/sessions.py: session listing and interactive shell.
- metashell/tabs/modules.py: module browser and details.
- metashell/tabs/history.py: history viewer and exporter.
- metashell/tabs/workspace.py: engagement tracking and reports.
- metashell/tabs/notes.py: note system with templates and export.
- metashell/tabs/scanner.py: nmap integration with parsing and reports.
- metashell/tabs/credentials.py: credential storage and export.
- metashell/tabs/payloads.py: msfvenom wrapper.
- metashell/tabs/listeners.py: handler creation and job management.
- metashell/tabs/vulns.py: vulnerability scanner and report generator.
- metashell/tabs/autoexploit.py: exploit matching and launch planning.

## 30) Known limitations and operational constraints
- Requires Metasploit Framework installed and accessible; RPC needs correct password and port.
- Some features (Nuclei, Nmap) are optional but improve functionality.
- Local JSON persistence is not encrypted.
- Multi-engine scans rely on external tools and their output formats.

## 31) Suggested verification
- Run python metashell.py and verify boot screen transitions to LIVE.
- Check MSF connection status in StatusBar.
- Run a sample nmap scan (Scanner tab) and verify results persistence.
- Run a vuln scan (Vulns tab) and confirm report export.
- Create and export notes to verify persistence.

## 32) Updated architecture additions in the current codebase
The project has grown beyond the original JSON-only, non-AI architecture. The current implementation also includes:

- `metashell/repository.py`
  - adds a repository-backed persistence abstraction
  - supports both JSON and SQLite storage modes
  - keeps backward compatibility with existing JSON datasets
- `metashell/host_identity.py`
  - standardizes host normalization and matching across IPs, domains, URLs, and `host:port`
  - improves correlation between Scanner, Vulns, Workspace, and AutoExp
- `metashell/boot_overlay.py`
  - replaces simple startup feedback with a full-screen boot overlay
  - shows progress, environment details, and binary detection
- `metashell/ui.py`
  - centralizes reusable UI primitives such as `SectionHeader`, `MetricCard`, `StatusBanner`, `ActionStrip`, and modal dialogs
- `metashell/tabs/settings.py`
  - adds a full settings tab for RPC, external tools, AI configuration, and storage configuration
- `metashell/ai/`
  - introduces a shared AI foundation with providers, prompt building, safety policy, structured schemas, and audit logging

## 33) Detailed explanation of each core module and file

### Root entry files
- `metashell.py`
  - Thin launcher.
  - Purpose: keep the top-level start command simple while routing execution into the real package entry point.
  - Role in flow: user runs `python metashell.py`, which imports `metashell.__main__.main`.

- `metashell/__main__.py`
  - Module execution entry point.
  - Purpose: support `python -m metashell`.
  - Main logic:
    - create the `MetaShell` app
    - run the TUI
    - ensure the Metasploit client shuts down cleanly on exit

- `metashell/__init__.py`
  - Package metadata holder.
  - Contains:
    - project version
    - author name

### Core application files
- `metashell/app.py`
  - Main Textual application shell.
  - This is the top-level coordinator for the entire system.
  - Main responsibilities:
    - define global keyboard bindings
    - compose all tabs
    - create the shared `MsfClient`
    - create the shared `AIEngine`
    - show the boot overlay
    - start MSF connection in a background worker
    - route cross-tab actions such as sending commands to console
    - handle reconnect events and refresh key tabs
  - Important app-wide behaviors:
    - tab switching via F-keys and Alt shortcuts
    - settings tab access
    - session refresh
    - notes export
    - command palette integration

- `metashell/config.py`
  - Central configuration and settings manager.
  - Main responsibilities:
    - define default RPC settings
    - define storage file paths
    - define AI and storage settings defaults
    - load `.env` and `.env.local`
    - load and normalize settings from persisted config
    - apply runtime settings into the live `CONFIG`
    - resolve binaries such as `nmap`, `msfrpcd`, `msfvenom`, and `nuclei`
    - resolve AI API keys from env vars
  - Why it matters:
    - this file is the source of truth for runtime configuration
    - it separates persisted app settings from code defaults

- `metashell/msf_client.py`
  - Thread-safe Metasploit RPC wrapper.
  - Purpose: hide raw `pymetasploit3` complexity behind a safer application-facing client.
  - Main responsibilities:
    - connect to MSGRPC with retry and SSL fallback logic
    - start `msfrpcd` when necessary
    - reconnect when the connection drops
    - provide helper methods for:
      - console commands
      - module lists and module details
      - sessions
      - jobs
      - payload compatibility
      - exploit execution
  - Operational value:
    - this file is what makes MetaShell a real Metasploit control surface instead of just a static UI

- `metashell/repository.py`
  - Repository-backed persistence abstraction.
  - Purpose: decouple storage strategy from the rest of the application.
  - Main responsibilities:
    - define dataset metadata with `DatasetSpec`
    - provide `JsonStorageBackend`
    - provide `SqliteStorageBackend`
    - provide `MetaShellRepository` as the single facade for datasets
    - support migration-friendly loading from JSON to SQLite-backed storage
  - Why it matters:
    - this is the foundation for stronger long-term persistence
    - it lets the UI keep simple `load_*` and `save_*` calls while storage evolves underneath

- `metashell/persistence.py`
  - Convenience persistence wrapper layer.
  - Purpose: preserve the old simple persistence interface while routing all storage through the repository.
  - Main responsibilities:
    - expose small helpers such as `load_history()`, `save_workspace()`, `load_vulns()`, and `save_notes_store()`
    - provide `_write_json()` for export-style file writing
  - Design role:
    - this is a compatibility bridge between the UI tabs and the newer repository layer

- `metashell/validation.py`
  - Input validation and basic safety layer.
  - Main responsibilities:
    - validate scan targets
    - validate Nmap and Nuclei argument strings
    - validate IPs, hostnames, ports, and LHOST values
    - reject shell metacharacters and risky input forms
  - Security role:
    - reduces command injection risk when launching external tools

- `metashell/host_identity.py`
  - Shared host normalization and correlation utility.
  - Main responsibilities:
    - normalize hosts from raw strings
    - build alias sets for URLs, hostnames, and `host:port` values
    - match equivalent hosts across different formats
    - split endpoint strings into host, port, and original value
  - Why it matters:
    - essential for cross-tab data correlation
    - avoids duplicate target logic in individual tabs

- `metashell/boot_overlay.py`
  - Startup presentation and readiness feedback.
  - Main responsibilities:
    - show boot stages and system information
    - display binary availability
    - render boot progress during RPC initialization
  - UX role:
    - makes startup understandable rather than looking frozen or silent

- `metashell/ui.py`
  - Shared UI component library.
  - Main responsibilities:
    - reusable section headers
    - metric cards for dashboard-style summaries
    - status banners for contextual feedback
    - empty-state and action-strip widgets
    - confirmation dialogs
    - keyboard help screen
    - command palette provider
  - Architectural role:
    - keeps the tabs visually and behaviorally consistent

- `metashell/metashell.tcss`
  - Global UI stylesheet.
  - Purpose:
    - define the dark/red MetaShell identity
    - style tables, logs, buttons, forms, overlays, and tab layouts

- `metashell/requirements.txt`
  - Dependency manifest.
  - Purpose:
    - define the Python package requirements needed to run the application

## 34) Detailed explanation of the AI subsystem

### AI package overview
The `metashell/ai/` package provides one shared AI foundation used across multiple tabs. Instead of each tab calling a model directly, the AI layer standardizes:

- request structure
- response structure
- prompt design
- provider integration
- safety policy
- audit logging

### Files in `metashell/ai/`
- `metashell/ai/__init__.py`
  - Re-export layer for easy imports.

- `metashell/ai/service.py`
  - Defines `AIEngine`.
  - Main responsibilities:
    - load current AI settings
    - build provider and policy objects
    - expose runtime status
    - run AI features with a consistent request flow
    - test provider connectivity
    - log execution and approval metadata

- `metashell/ai/provider.py`
  - Provider implementation layer.
  - Main responsibilities:
    - define provider interface
    - parse raw model output back into MetaShell response objects
    - implement providers:
      - disabled
      - mock
      - OpenAI
      - Gemini
    - produce friendlier error messages for HTTP/provider failures

- `metashell/ai/policy.py`
  - AI command safety engine.
  - Main responsibilities:
    - inspect AI-generated commands
    - classify command risk
    - detect dangerous command keywords
    - decide whether approval is required
  - Important because:
    - MetaShell AI is designed to assist the operator, not silently execute high-risk actions

- `metashell/ai/context.py`
  - Context compaction helper.
  - Purpose:
    - shrink nested tab state into AI-friendly, bounded context
    - keep prompts structured and reasonably sized

- `metashell/ai/prompts.py`
  - Prompt construction layer.
  - Purpose:
    - define the base system prompt
    - generate consistent feature prompts that request JSON output

- `metashell/ai/schemas.py`
  - Structured schema definitions.
  - Defines:
    - `AICommand`
    - `AIRecommendation`
    - `AIRequest`
    - `AIResponse`
  - Purpose:
    - keep AI integrations predictable and strongly structured across tabs

- `metashell/ai/audit.py`
  - AI audit log layer.
  - Purpose:
    - store AI request, response, and execution events in append-only JSONL format

## 35) Detailed explanation of each tab module

### `metashell/tabs/status_bar.py`
- Class: `StatusBar`
- Purpose:
  - provide always-visible runtime status at the top of the app
- Main information shown:
  - MSF connection state
  - workspace name
  - session count
  - job count
  - hostname
  - current time
- Technical behavior:
  - caches session/job counts briefly to reduce RPC overhead

### `metashell/tabs/dashboard.py`
- Class: `DashboardTab`
- Purpose:
  - act as the project overview screen
- Main features:
  - live metrics cards
  - recent activity views
  - target and job information
  - engagement summary
- Practical role:
  - helps the operator understand the current engagement state at a glance

### `metashell/tabs/console.py`
- Class: `ConsoleTab`
- Purpose:
  - provide a live operator console for Metasploit interaction
- Main features:
  - cinematic boot sequence
  - interactive command input
  - command history navigation
  - active session command routing
  - formatted output rendering
- Operational value:
  - this is the main command-and-control surface for MSF activity

### `metashell/tabs/sessions.py`
- Class: `SessionsTab`
- Purpose:
  - manage live shell and meterpreter sessions
- Main features:
  - active session listing
  - detail panel
  - interact mode
  - shell command history
  - kill and upgrade actions
- Operator value:
  - turns live post-exploitation sessions into a structured workflow instead of raw console-only handling

### `metashell/tabs/modules.py`
- Class: `ModulesTab`
- Purpose:
  - browse and inspect Metasploit modules
- Main features:
  - tree view by module type and platform
  - search capability
  - rich module detail panel
  - quick routing into the Console with `use` commands
- Operator value:
  - supports exploit and auxiliary research directly inside the TUI

### `metashell/tabs/history.py`
- Class: `HistoryTab`
- Purpose:
  - persist and review operator command history
- Main features:
  - filtering
  - replay to console
  - export
  - clear
- Workflow value:
  - useful for reusing command sequences and maintaining operational traceability

### `metashell/tabs/workspace.py`
- Class: `WorkspaceTab`
- Purpose:
  - manage engagement metadata and target records
- Main features:
  - workspace-level metadata fields
  - target table
  - status and role cycling
  - scan import
  - report export
  - note creation
  - target intelligence view combining:
    - scans
    - vuln history
    - current findings
    - credentials
- Strategic role:
  - this is the project memory of the engagement

### `metashell/tabs/notes.py`
- Class: `NotesTab`
- Purpose:
  - provide a fully integrated note system inside MetaShell
- Main features:
  - 3-panel file-and-editor-style layout
  - templates for recon, vulns, creds, methodology, and targets
  - markdown editing and preview
  - search, sorting, pinning, tagging
  - soft-delete and restore
  - export options
- Importance:
  - keeps technical notes tied directly to the tool workflow

### `metashell/tabs/scanner.py`
- Class: `ScannerTab`
- Purpose:
  - run Nmap-based recon and enrich it with persistence and AI
- Main features:
  - scan profiles
  - concurrent scan jobs
  - progress tracking
  - Nmap XML parsing
  - history reload
  - scan report export
  - workspace import
  - MSF suggestions
  - AI features:
    - `AI Analyze`
    - `AI Host`
- Tactical role:
  - primary recon ingestion and operator prioritization surface

### `metashell/tabs/credentials.py`
- Class: `CredentialsTab`
- Purpose:
  - manage discovered credentials and secrets
- Main features:
  - add/edit/delete credentials
  - filter and detail display
  - MSF import
  - CSV export
- Importance:
  - centralizes reusable auth material discovered during the engagement

### `metashell/tabs/payloads.py`
- Class: `PayloadsTab`
- Purpose:
  - wrap `msfvenom` in a guided UI
- Main features:
  - payload presets
  - format and encoder selection
  - LHOST/LPORT validation
  - command generation and output capture
  - generate-and-listen workflow
- Importance:
  - simplifies payload creation and reduces manual command construction

### `metashell/tabs/listeners.py`
- Class: `ListenersTab`
- Purpose:
  - manage Metasploit handlers and listener jobs
- Main features:
  - quick presets
  - manual payload configuration
  - validation
  - active job listing
  - stop/manage handlers
- Importance:
  - supports payload delivery and post-exploit session capture

### `metashell/tabs/vulns.py`
- Class: `VulnScannerTab`
- Purpose:
  - provide unified vulnerability scanning and exploitability triage
- Main features:
  - multiple engines:
    - MSF auxiliary
    - Nmap vuln scripts
    - Nuclei
    - custom command
  - normalized finding table
  - severity filtering
  - history of vuln scans
  - report export
  - note creation
  - exploit suggestion integration
  - AI features:
    - `AI Triage`
    - `AI Finding`
- Importance:
  - bridges raw vulnerability output and operator decision-making

### `metashell/tabs/autoexploit.py`
- Class: `AutoExploitTab`
- Purpose:
  - correlate target intelligence and suggest or launch exploit paths
- Main features:
  - import hosts from workspace
  - selected target flow
  - exploit matching and ranking
  - queueing and launch controls
  - plan export
  - AI features:
    - `AI Plan`
    - `AI Review`
    - `Queue Best`
    - `Send Setup`
  - approval-aware launch behavior
- Importance:
  - this is the orchestration layer that connects recon, vuln evidence, and exploit execution

### `metashell/tabs/settings.py`
- Class: `SettingsTab`
- Purpose:
  - provide runtime configuration inside the app
- Main features:
  - RPC host/port/password/SSL settings
  - binary path configuration
  - AI provider, model, key env var, approval mode, execution mode
  - storage backend and DB path settings
  - AI connection test
  - reconnect action
  - runtime summary log
- Importance:
  - central operational control panel for the whole project

### `metashell/tabs/__init__.py`
- Purpose:
  - re-export all tab classes for convenient shared imports

## 36) Current AI-enabled module summary
- `Settings`
  - tests provider connectivity and displays AI runtime status
- `Scanner`
  - analyzes full scan data or a selected host
- `Vulns`
  - triages finding exploitability and suggests next actions
- `AutoExp`
  - plans attack chains and performs approval-oriented AI review

## 37) Planned final-scope modules and future completion items
For report completeness, the following modules and capabilities are part of the intended final project scope. They are documented here as planned extensions of the current architecture and will be completed in later development iterations.

### `Modules AI Recommender`
- Planned purpose:
  - recommend the best Metasploit module for a selected host, service, banner, CVE, or vuln finding
- Planned behavior:
  - rank primary and fallback modules
  - suggest payloads and required options
  - explain why the module is a good fit
  - route the recommendation into Console or the Modules tab

### `Dashboard AI Mission Brief`
- Planned purpose:
  - turn the dashboard into an operator mission summary
- Planned behavior:
  - summarize top targets
  - summarize top findings
  - summarize active sessions and queued exploit paths
  - return the top next actions for the operator

### `Notes AI Writer`
- Planned purpose:
  - generate clean notes from operational activity already captured in the tool
- Planned behavior:
  - create host notes from scan results
  - create finding notes from Vulns triage
  - create plan/review notes from AutoExp AI
  - reduce manual note-writing overhead

### `Workspace AI Prioritizer`
- Planned purpose:
  - rank targets using all cross-tab intelligence
- Planned behavior:
  - combine exposure, vuln count, creds, sessions, role, and exploitability
  - recommend which host should move next to Vulns, Modules, or AutoExp
  - improve target selection in larger engagements

### `Console AI Command Builder`
- Planned purpose:
  - help the operator create safer and faster command sequences
- Planned behavior:
  - generate staged Metasploit or recon commands
  - explain why the commands matter
  - preserve approval and review before injection

### `Sessions AI Copilot`
- Planned purpose:
  - support post-exploitation workflow inside active sessions
- Planned behavior:
  - suggest next enumeration steps
  - suggest privilege-escalation directions
  - suggest loot collection priorities
  - help the operator decide what to do next inside a shell or meterpreter session

### Additional planned project-scope items
- `Loot / Evidence Manager`
  - dedicated handling of files, screenshots, proof-of-access, hashes, and captured artifacts
- `Reporting upgrade`
  - stronger executive and technical reporting with evidence, remediation, and timelines
- `AutoExp maturity improvements`
  - better exploit ranking, retry logic, fallback chaining, and role-based target filtering
- `History comparison and replay enhancements`
  - richer compare/reload/replay workflows for scans, vuln runs, and exploit planning

### Reporting note
These features should be treated in the report as:
- included in the full project scope
- aligned with the current architecture
- planned for later completion

They should not be described as already implemented in the current runtime build.

## 38) What is still lacking and future work summary
Although MetaShell now covers a large portion of the penetration testing workflow, several important areas still remain for later completion and hardening. These gaps are not architectural blockers, but they are necessary for a stronger final version of the project.

### 38.1 Stability and quality assurance gaps
- `Automated testing`
  - the project still does not have a full `tests/` suite covering settings, persistence, scanner parsing, vuln history, workspace logic, AutoExp behavior, and AI request/response normalization
- `Regression protection`
  - current AI-enabled features such as Scanner AI, Vulns AI, and AutoExp AI still need repeatable regression tests
- `Smoke and startup verification`
  - startup, boot overlay, reconnect flow, and tab import behavior should be covered by dedicated smoke tests
- `Full live QA pass`
  - the system still needs a complete end-to-end validation pass with a real Metasploit RPC environment and real tool execution

### 38.2 Data and storage gaps
- `SQLite maturation`
  - repository-backed storage is now introduced, but it still requires stronger migration validation and broader real-world testing
- `Cross-tab host correlation completion`
  - host normalization is significantly improved, but correlation across all possible IP, domain, URL, and `host:port` paths still needs final cleanup
- `Long-term storage reliability`
  - persistence behavior across restarts, migrations, and larger datasets should be tested more thoroughly

### 38.3 AI coverage gaps
- `Modules AI Recommender`
  - still planned, not yet implemented
- `Dashboard AI Mission Brief`
  - still planned, not yet implemented
- `Notes AI Writer`
  - still planned, not yet implemented
- `Workspace AI Prioritizer`
  - still planned, not yet implemented
- `Console AI Command Builder`
  - still planned, not yet implemented
- `Sessions AI Copilot`
  - still planned, not yet implemented

### 38.4 Safety and control gaps
- `AI safety hardening`
  - the approval model exists, but it still needs stronger scope checks, richer override visibility, and more detailed audit interpretation
- `Dangerous command classification`
  - command-risk detection is present, but should be expanded and tested further
- `Execution control`
  - more polish is needed to ensure risky flows remain fully transparent and operator-approved

### 38.5 Missing product capabilities
- `Loot / Evidence Manager`
  - there is still no dedicated system for screenshots, files, proof-of-access, hashes, and captured artifacts
- `Reporting upgrade`
  - reporting exists in several tabs, but there is not yet one full engagement report flow that combines executive summary, technical findings, exploit attempts, evidence, and timeline
- `History compare/replay improvements`
  - command history exists, but richer compare/replay workflows for scans, vuln runs, and attack plans are still missing
- `AutoExp maturity improvements`
  - exploit ranking, fallback chaining, retry logic, and role-based grouping still need improvement

### 38.6 UX and operational polish gaps
- `Small-terminal behavior`
  - some dense tabs still need more compact layouts and layout polish
- `Large dataset handling`
  - bigger scan sets, finding sets, and exploit queues may still need optimization
- `Packaging and onboarding`
  - the project would benefit from stronger setup documentation, examples, screenshots, and release-style onboarding

### 38.7 Final summary of remaining work
The most important remaining work can be summarized as:

- build automated tests
- complete full live QA
- finish data-layer hardening
- complete cross-tab host correlation
- strengthen AI safety
- implement the remaining AI modules
- add loot/evidence management
- upgrade reporting
- further mature AutoExp
- continue UX and performance polish

These gaps do not reduce the importance of the work already completed, but they represent the main areas required to move MetaShell from a strong advanced prototype into a more complete and polished final product.

End of report.