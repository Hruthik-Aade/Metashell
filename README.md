# MetaShell

**A unified, macOS-first terminal workspace for authorized penetration testing and security research.**

![Version](https://img.shields.io/badge/version-2.7.0-blue) ![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB) ![Textual](https://img.shields.io/badge/TUI-Textual-555555) ![Platform](https://img.shields.io/badge/platform-macOS-black)

MetaShell brings Metasploit Framework operations, network reconnaissance, vulnerability assessment, engagement documentation and optional AI-assisted analysis into a single keyboard-driven terminal user interface (TUI). Built in Python with Textual and Rich, it is designed to reduce context switching between security tools while retaining operator control and traceable engagement records.

MetaShell is an orchestration layer for existing tools, not a replacement for Metasploit Framework.

## Features

| Module | Capability |
| --- | --- |
| Dashboard | Live overview of connection status, activity and engagement metrics |
| Console | Interactive Metasploit RPC console and command output |
| Sessions & Modules | Session management and searchable Metasploit module browser |
| History | Persistent, filterable command history |
| Workspace & Notes | Target inventory, engagement metadata, Markdown notes and exports |
| Scanner | Nmap integration, XML parsing and scan history |
| Vulnerabilities | Multi-engine finding aggregation, triage and report exports |
| Credentials | Local management of engagement credentials |
| Payloads & Listeners | Interfaces for Metasploit tooling in authorized lab environments |
| AutoExp | Candidate assessment planning and operator-reviewed workflows |
| Settings | RPC configuration, external tool paths, AI and storage preferences |

### Optional AI assistance

The shared AI subsystem supports OpenAI, Gemini, mock and disabled providers. It assists with scan interpretation, finding prioritization and assessment planning. Structured recommendations, risk labels, approval policies and JSONL audit logging help keep the operator informed. AI outputs require independent verification; approval policies are not a substitute for authorization or human judgment.

## Technology stack

| Component | Technology |
| --- | --- |
| Application | Python |
| Terminal interface | Textual, Rich |
| Metasploit integration | pymetasploit3 (RPC) |
| Scan integration | Nmap, optional Nuclei |
| XML processing | defusedxml |
| Persistence | Local JSON or optional SQLite |
| AI providers | OpenAI, Gemini, mock / disabled |

## Architecture

```mermaid
flowchart TD
    U[Operator] --> T[Textual TUI]
    T --> M[Metasploit RPC client]
    T --> S[Scanner integrations]
    T --> P[Repository and persistence]
    T --> A[Optional AI engine]
    M --> F[Metasploit Framework]
    S --> N[Nmap / Nuclei]
    P --> D[(JSON / SQLite)]
    A --> R[Configured AI provider]
    A --> L[Policy and audit logging]
```

## Getting started

### Prerequisites

- macOS (primary development platform; Apple Silicon or Intel). The installer also detects Linux distributions with apt, but equivalent runtime compatibility is not asserted.
- Python 3.10 or newer recommended for the installer. Package metadata declares Python 3.9+, but the installer uses features introduced in Python 3.10.
- Metasploit Framework with `msfrpcd` and `msfvenom` for live integration.
- Nmap recommended for scan features; Nuclei is optional.
- Homebrew on macOS for assisted installation of external tools.

### Recommended installation

Review the installer before executing it. It creates a local virtual environment, installs the Python package, configures local launchers and checks external tools.

```bash
git clone https://github.com/Hruthik-Aade/Metashell.git
cd Metashell
sh install.sh
metashell-doctor
metashell
```

If the launcher is not found, follow the installer's instructions for adding `~/.local/bin` to your PATH.

### Manual installation

```bash
git clone https://github.com/Hruthik-Aade/Metashell.git
cd Metashell
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m metashell
```

### Local configuration

For a manual setup, copy the example configuration if `.env` does not already exist:

```bash
cp -n .env.example .env
```

| Environment variable | Purpose |
| --- | --- |
| `MSF_PASS` | Local Metasploit RPC password |
| `OPENAI_API_KEY` | Optional OpenAI provider credential |
| `GEMINI_API_KEY` | Optional Gemini provider credential |

Configure the RPC connection, storage and optional AI provider through Settings. Keep RPC access restricted to trusted local or explicitly authorized environments. Use unique credentials and never commit `.env`, `.env.local`, API keys, engagement data or exported credentials. Review the information sent to any external AI provider before enabling it.

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+D` | Dashboard |
| `F1`–`F12` | Console through AutoExp tabs |
| `Ctrl+,` | Settings |
| `Ctrl+K` | Command palette |
| `Alt+H` | Keyboard help |
| `Ctrl+R` | Refresh sessions |
| `Ctrl+E` | Export notes |
| `Ctrl+L` | Clear console output |
| `Ctrl+Q` | Quit |

## Project structure

```text
Metashell/
├── metashell.py          # Source launcher
├── pyproject.toml        # Package metadata and CLI entry points
├── requirements.txt      # Runtime dependencies
├── install.sh            # Installer entry point
├── .env.example          # Local configuration template
├── metashell/
│   ├── app.py            # Textual application shell
│   ├── config.py         # Settings and environment configuration
│   ├── msf_client.py     # Metasploit RPC client
│   ├── repository.py     # JSON / SQLite storage abstraction
│   ├── persistence.py    # Data persistence helpers
│   ├── validation.py     # Input validation
│   ├── ai/               # AI providers, policy and audit subsystem
│   └── tabs/             # Terminal interface modules
├── scripts/              # Installer and environment diagnostics
└── tests/                # Automated test suite
```

## Development and testing

With the virtual environment active and dependencies installed:

```bash
python -m unittest discover -s tests
```

The repository includes tests for configuration, AI foundation, persistence, installer behavior, health checks, parsing and several UI modules. Live end-to-end validation requires a separately authorized test environment with the relevant external tools installed.

## Documentation

- [Detailed usage and requirements](metashell/README.md)
- [Complete project report](METASHELL_COMPLETE_PROJECT_REPORT.md)
- [Development roadmap](FULL_MISSING_ROADMAP.md)
- [AI module roadmap](AI_MODULE_TODO_PLAN.md)

## Security and responsible use

MetaShell is intended exclusively for authorized security assessments, controlled laboratory exercises and educational research. Obtain written permission and a clearly defined scope before testing systems. Protect all collected engagement data, use test environments for development, and independently validate automated or AI-generated findings. Local storage should be treated as sensitive; encryption at rest is not claimed.

## Contributing

Bug reports, documentation improvements and responsibly scoped feature contributions are welcome through [GitHub Issues](https://github.com/Hruthik-Aade/Metashell/issues) and pull requests. Remove credentials and client-specific data from logs, screenshots and examples before sharing.

## License

The package documentation identifies the project as MIT-licensed. A standalone license file has not yet been added at the repository root.

## Author

**Aade Hruthik Chandra** — [GitHub @Hruthik-Aade](https://github.com/Hruthik-Aade)

---

Built for security research, learning and responsible assessment.
