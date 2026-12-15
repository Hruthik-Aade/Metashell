# MetaShell 🐚

> A macOS-native Terminal UI (TUI) for Metasploit Framework — built with Python + Textual.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Textual](https://img.shields.io/badge/TUI-Textual-red)
![macOS](https://img.shields.io/badge/macOS-native-black)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Features

| Tab | Key | Description |
|-----|-----|-------------|
| 📊 **Dashboard** | `Ctrl+D` | Live overview of MSF status, targets, findings, scans, and recent activity |
| 💻 **Console** | F1 | Live interactive `msfconsole` I/O with boot animation and command history |
| 🔌 **Sessions** | F2 | View, interact with, and kill active Meterpreter/shell sessions |
| 🧩 **Modules** | F3 | Browse and search exploits, auxiliaries, post modules, and payloads |
| 🕘 **History** | F4 | Review and replay persistent command history |
| 🗂 **Workspace** | F5 | Manage targets, IPs, notes, and engagement status |
| 📝 **Notes** | F6 | Create, edit, and export markdown notes per engagement |
| 📡 **Scanner** | F7 | Run Nmap scanning with profiles, history, and XML parsing |
| 🔑 **Creds** | F8 | Manage discovered credentials and import from MSF |
| 💣 **Payloads** | F9 | Generate payloads via `msfvenom` with encoder and format options |
| 📻 **Listeners** | F10 | Set up and manage Metasploit handler jobs |
| ⚠ **Vulns** | F11 | Multi-engine vulnerability scanning and correlation |
| 🎯 **AutoExp** | F12 | Analyze targets and plan exploit execution |
| ⚙ **Settings** | Status line / `Ctrl+,` | Configure RPC settings and tool paths |

---

## Requirements

### System

- **macOS** (Apple Silicon or Intel)
- **Python 3.9+**
- **Metasploit Framework** installed

### External Tools

| Tool | Required | Install | Used By |
|------|----------|---------|---------|
| Metasploit (`msfrpcd`, `msfvenom`) | Yes | `brew install --cask metasploit` | Console, Sessions, Modules, Payloads, Listeners |
| Nmap | Recommended | `brew install nmap` | Scanner, Vulns |
| Nuclei | Optional | `brew install nuclei` | Vulns |

MetaShell detects tools automatically via Homebrew paths (`/opt/homebrew/bin/`, `/usr/local/bin/`) and `$PATH`. Missing optional tools are gracefully skipped with install guidance.

---

## Installation

### Recommended: installer

```bash
git clone https://github.com/hruthik-aade/metashell.git
cd metashell
./install.sh
metashell-doctor
metashell
```

The installer creates a local `.venv`, installs MetaShell, creates user-level
launchers in `~/.local/bin`, configures `.env` with `MSF_PASS` when needed, and
checks external tools. On macOS it can install missing tools with Homebrew. On
Ubuntu/Debian Linux it can install supported packages with `apt`.

If `~/.local/bin` is not on your `PATH`, the installer prints the shell command
to add it.

### Manual

```bash
git clone https://github.com/hruthik-aade/metashell.git
cd metashell
pip install -r requirements.txt
```

---

## Starting Metasploit RPC

MetaShell connects to Metasploit's MSGRPC API. Start the RPC daemon before launching:

```bash
# Option 1: Standalone daemon
msfrpcd -P msf_password -p 55553 -n -f

# Option 2: From msfconsole
load msgrpc Pass=msf_password ServerPort=55553
```

Set a custom password via environment variable:

```bash
export MSF_PASS="your_password"
```

MetaShell also auto-loads local `.env` and `.env.local` files from the project directory.
You can start from:

```bash
cp .env.example .env
```

---

## Usage

```bash
metashell

# Or from source
python metashell.py

# Or as a module
python -m metashell
```

If Metasploit is not running, MetaShell starts in **Demo Mode** so you can explore the UI.

On launch, MetaShell shows a full-screen boot overlay across the TUI, then opens on the Dashboard as the main starting screen.

---

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `F1` – `F12` | Switch tabs (Console → AutoExp) |
| `Ctrl+D` | Open Dashboard |
| `Alt+1` – `Alt+0`, `Alt+-`, `Alt+=` | Alternative tab switching |
| `Ctrl+,` | Open Settings from the status-line gear icon |
| `Ctrl+Q` | Quit |
| `Ctrl+L` | Clear console output |
| `Ctrl+R` | Refresh sessions |
| `Ctrl+E` | Export notes |

---

## Vulnerability Scanner Engines

The Vulns tab (F11) supports four scanning engines with three scan profiles:

**Engines:**
- **MSF Auxiliary** — Runs Metasploit auxiliary scanner modules (e.g., MS17-010, BlueKeep)
- **Nmap Scripts** — Executes Nmap vuln NSE scripts with XML parsing
- **Nuclei** — Runs ProjectDiscovery Nuclei templates with JSONL output
- **Custom Script** — Run any external tool with `{TARGET}` substitution

**Profiles:**

| Profile | MSF Modules | Nmap Scripts | Focus |
|---------|-------------|--------------|-------|
| Quick Web | 4 HTTP scanners | `http-vuln-*` | Web services |
| SMB / RDP | MS17-010, BlueKeep, SMB shares | `smb-vuln-*,rdp-vuln-*` | Windows services |
| Full Audit | 8 modules across all services | `vuln` (all) | Comprehensive |

---

## Project Structure

```
metashell/
├── metashell.py            # CLI entry point
├── requirements.txt        # Python dependencies
├── README.md
└── metashell/
    ├── __init__.py
    ├── __main__.py          # python -m metashell entry point
    ├── app.py               # Main Textual App class
    ├── config.py            # Global config (RPC host/port, file paths)
    ├── msf_client.py        # Metasploit RPC client wrapper
    ├── persistence.py       # JSON-based local storage
    ├── validation.py        # Input validation (targets, args)
    ├── metashell.tcss       # Textual CSS stylesheet
    └── tabs/
        ├── console.py       # ⚡ Console tab
        ├── sessions.py      # 🖥 Sessions tab
        ├── modules.py       # 🔍 Modules tab
        ├── history.py       # 📜 History tab
        ├── workspace.py     # 🗂 Workspace tab
        ├── notes.py         # 📝 Notes tab
        ├── scanner.py       # 📡 Nmap Scanner tab
        ├── credentials.py   # 🔑 Credentials tab
        ├── payloads.py      # 💣 Payloads tab
        ├── listeners.py     # 📻 Listeners tab
        ├── vulns.py         # 🛡 Vulnerability Scanner tab
        └── status_bar.py    # Bottom status bar widget
```

---

## Data Storage

All data is persisted as JSON in the user's home directory:

| File | Contents |
|------|----------|
| `~/.metashell_history.json` | Command history (max 1000 entries) |
| `~/.metashell_workspace.json` | Targets, engagement data |
| `~/.metashell_notes.json` | Markdown notes |
| `~/.metashell_scans.json` | Nmap scan results (max 100) |
| `~/.metashell_creds.json` | Discovered credentials |
| `~/.metashell_vulns.json` | Vulnerability findings (max 500) |

---

## How It Works

MetaShell connects to Metasploit's **MSGRPC API** via `pymetasploit3`. All commands typed in the Console tab are sent to a persistent MSF console session. Sessions, modules, and history are fetched via the same RPC client. External tools (Nmap, Nuclei) are invoked as subprocesses with real-time output streaming.

---

## Disclaimer

MetaShell is intended for **authorized penetration testing and security research only**. Always obtain proper written authorization before testing any system. Unauthorized access to computer systems is illegal.

---

## License

MIT

---

*v2.7.0 — by hruthik_aade*
