# MetaShell Full Missing Roadmap

This roadmap captures the major gaps still left in MetaShell after the current TUI overhaul, AI foundation work, Scanner AI, Vulns AI, Workspace improvements, and AutoExp AI planning/review flows.

The goal is to make the next steps easy to prioritize and implement module by module.

## Current Status Snapshot

This section is the simplest answer to "what is still lacking right now?" in the current build.

### Started but not complete
- `Automated testing`
  - a first `unittest` baseline now exists for shared foundation behavior, but broader tab behavior, deeper regression coverage, and more integration-style checks are still missing
- `Repository-backed storage / SQLite direction`
  - the abstraction is now introduced, but migration coverage, larger dataset validation, and long-term behavior still need more work
- `Cross-tab host correlation`
  - shared host normalization now exists, but final cleanup across every target-data path is still pending
- `AI safety`
  - approval and audit basics exist, but stronger scope checks, override visibility, and richer command-risk handling are still needed
- `Reporting`
  - multiple tabs can export reports, but there is still no single full engagement reporting pipeline
- `AutoExp maturity`
  - planning and review are strong now, but exploit ranking, fallback chaining, queue behavior, and retry behavior still need improvement

### Still fully missing
- `Full live QA pass`
  - a complete real-world verification run with live Metasploit RPC, scans, vuln workflows, and AutoExp launch behavior is still missing
- `Modules AI Recommender`
- `Dashboard AI Mission Brief`
- `Notes AI Writer`
- `Workspace AI Prioritizer`
- `Console AI Command Builder`
- `Sessions AI Copilot`
- `Loot / Evidence Manager`
- `History compare/replay enhancements`
- `Startup dependency health checks`
- `Stronger packaging and onboarding`

### Still needing broader polish
- `Small-terminal layout polish`
- `Large scan/finding/queue performance tuning`
- `Dense-table UX improvements`
- `More complete documentation, examples, and screenshots`

## Critical

### 1. Stability and Regression Protection
- Add unit tests for:
  - settings loading and saving
  - `.env` file loading
  - persistence helpers
  - scan parsing
  - vuln history persistence
  - workspace target logic
  - AutoExp exploit matching and filtering
  - AI request/response normalization
- Add regression tests for:
  - Scanner AI
  - Vulns AI
  - AutoExp AI planner
  - AutoExp AI approval copilot
- Add smoke tests for startup, boot overlay, reconnect, and major tab imports.
- Add safer exception handling so one broken scan result or AI provider failure does not crash a worker or tab.

### 2. Full Live QA Pass
- Test against a real Metasploit RPC instance.
- Verify:
  - boot flow
  - reconnect flow
  - console usability
  - sessions refresh and interaction
  - scanner execution and history
  - vuln scanning and history
  - workspace import/export
  - notes generation/export
  - AutoExp analysis, AI review, and launch behavior
- Verify behavior on small and medium terminal sizes.
- Document known runtime issues and fix them before feature expansion.

### 3. Data Layer Upgrade
- Move from simple file persistence toward `SQLite`.
- Define tables for:
  - targets
  - scans
  - vuln scan history
  - current findings
  - credentials
  - notes
  - exploit matches
  - AI audit logs
- Keep backwards compatibility with existing stored data where possible.
- Add migration helpers and basic backup/export support.

### 4. Cross-Tab Host Correlation
- Standardize host matching across:
  - plain IPs
  - domains
  - URLs
  - `host:port`
- Ensure Scanner, Vulns, Workspace, AutoExp, Notes, and future Modules AI all resolve hosts the same way.
- Reduce duplicate target records caused by mixed URL/domain/IP forms.

### 5. AI Safety Hardening
- Expand approval rules for risky AI-assisted actions.
- Add clearer operator-facing reasons for why an action needs approval.
- Track manual overrides when the user proceeds against a `hold` or `skip` review.
- Improve dangerous command detection.
- Ensure AI suggestions remain scope-aware and do not drift beyond engagement targets.

## Important

### 6. Modules AI Recommender
- Recommend the best Metasploit modules from:
  - service
  - banner
  - CVE
  - OS hint
  - scanner findings
  - vuln findings
- Suggest:
  - best module
  - fallback module
  - payload options
  - required module options
  - pre-checks
- Add one-click routing into Modules or Console.

### 7. Loot / Evidence Manager
- Add a dedicated tab or subview for:
  - loot files
  - hashes
  - secrets
  - screenshots
  - proof-of-access notes
  - captured artifacts
- Support linking evidence to:
  - target
  - session
  - vulnerability
  - exploit attempt
- Add export support for evidence summaries.

### 8. Reporting Upgrade
- Add a stronger reporting flow with:
  - executive summary
  - technical findings
  - target summaries
  - exploit attempts
  - evidence
  - remediation notes
  - timeline
- Include AI summaries where useful.
- Support markdown-first output and prepare for PDF export later.

### 9. Dashboard AI Mission Brief
- Summarize:
  - top targets
  - top findings
  - active sessions
  - queued exploit paths
  - recent changes
- Return the top 3 next actions for the operator.
- Use the Dashboard as the AI-driven home screen.

### 10. Notes AI Writer
- Auto-create clean notes from:
  - scan results
  - vuln triage
  - workspace target detail
  - AutoExp AI plans
  - approval-review outcomes
- Support per-host and per-finding note generation.

### 11. Workspace AI Prioritizer
- Rank targets using:
  - exposure
  - findings
  - creds
  - sessions
  - role
  - exploitability
- Recommend what target should move to Vulns, Modules, or AutoExp next.

### 12. Console and Session AI
- `Console AI Command Builder`
  - build safe staged commands
  - explain why they matter
  - keep execution reviewable
- `Sessions AI Copilot`
  - suggest next enumeration steps
  - help with privilege escalation flow
  - help with loot collection priorities

### 13. AutoExp Maturity
- Add role-based workspace filters such as:
  - Web
  - DB
  - DC
  - Router
  - Mail
- Improve exploit ranking logic using:
  - evidence strength
  - recency
  - credential availability
  - live MSF module compatibility
- Improve queue and retry behavior.
- Add better fallback chaining and target grouping.

### 14. History Improvements
- Add compare views for:
  - scan runs
  - vuln history
  - exploit plans
- Add replay helpers for useful workflows.
- Improve filtering and navigation in large histories.

## Nice-to-Have

### 15. TUI Polish
- Continue visual consistency across all remaining tabs.
- Improve compact layouts for smaller terminals.
- Add clearer dense-table navigation.
- Add more intelligent keyboard shortcuts for cross-tab actions.
- Improve table sorting and filtering UX.

### 16. Performance Optimization
- Optimize large scan and findings datasets.
- Reduce heavy rerenders in dense tabs.
- Add lazy loading or chunked rendering where appropriate.
- Improve responsiveness with larger exploit queues.

### 17. Better Startup and Dependency UX
- Add startup checks for:
  - required binaries
  - RPC state
  - AI configuration
  - writable storage
- Show dependency and binary health in Settings or Dashboard.

### 18. Better Packaging and Onboarding
- Improve README and quick-start docs.
- Add example workflows and screenshots.
- Add a cleaner project setup guide.
- Add a versioned changelog and release checklist.

### 19. Future Architecture Path
- Keep the logic split clean enough that a web frontend could be added later.
- Design the backend and persistence with future multi-client support in mind.
- Treat the TUI as the operator console and preserve reusability of core services.

## Suggested Implementation Order

1. Stability and regression protection
2. Full live QA pass
3. SQLite data layer
4. Cross-tab host correlation cleanup
5. AI safety hardening
6. Modules AI Recommender
7. Loot / Evidence manager
8. Reporting upgrade
9. Dashboard AI Mission Brief
10. Notes AI Writer
11. Workspace AI Prioritizer
12. Console / Sessions AI
13. AutoExp maturity improvements
14. History improvements
15. TUI polish and performance

## Short Summary

MetaShell is already strong as a TUI pentest operations cockpit, but the biggest missing pieces are:

- broader automated testing and regression coverage
- real end-to-end QA
- stronger persistence validation
- full host-data correlation completion
- better AI safety hardening
- Modules AI
- remaining AI modules across Dashboard, Notes, Workspace, Console, and Sessions
- loot/evidence management
- stronger reporting

Once those are in place, the project will feel much closer to a complete operator platform rather than a promising advanced prototype.
