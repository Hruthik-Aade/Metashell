"""Metasploit RPC client wrapper with thread-safe state."""

from __future__ import annotations

import subprocess
import time
import threading
from typing import Callable, Optional

from pymetasploit3.msfrpc import MsfRpcClient

from metashell.config import CONFIG, resolve_optional_binary
from metashell.persistence import append_history


class MsfClient:
    """Thread-safe wrapper around the Metasploit RPC connection."""

    def __init__(self) -> None:
        self.client: Optional[MsfRpcClient] = None
        self.console = None
        self.daemon_process: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()
        self._connected = False
        self._starting = False
        self._reconnecting = False
        self._reconnect_thread: Optional[threading.Thread] = None
        self._reconnect_cb: Optional[Callable[[str], None]] = None

    # ── thread-safe properties ────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._connected

    @connected.setter
    def connected(self, value: bool) -> None:
        with self._lock:
            self._connected = value

    @property
    def starting(self) -> bool:
        with self._lock:
            return self._starting

    @starting.setter
    def starting(self, value: bool) -> None:
        with self._lock:
            self._starting = value

    @property
    def reconnecting(self) -> bool:
        with self._lock:
            return self._reconnecting

    @reconnecting.setter
    def reconnecting(self, value: bool) -> None:
        with self._lock:
            self._reconnecting = value

    def _start_reconnect(self) -> None:
        """Trigger a background reconnect loop (if not already running)."""
        with self._lock:
            if self._reconnecting:
                return
            self._reconnecting = True
        self._reconnect_thread = threading.Thread(
            target=self._reconnect_loop, daemon=True,
        )
        self._reconnect_thread.start()

    def _reconnect_loop(self) -> None:
        """Try to re-establish the RPC connection every 10s, up to 30 attempts."""
        if self._reconnect_cb:
            self._reconnect_cb("reconnecting")
        for _ in range(30):
            time.sleep(10)
            if self._try_connect():
                self.reconnecting = False
                if self._reconnect_cb:
                    self._reconnect_cb("reconnected")
                return
        self.reconnecting = False
        if self._reconnect_cb:
            self._reconnect_cb("failed")

    # ── connection ────────────────────────────────────────────────────────

    def _try_connect_with(self, ssl: bool, timeout: int = 8) -> bool:
        """Attempt RPC connection with given SSL setting, with a timeout.

        Uses a daemon thread so a stalled SSL handshake won't block forever.
        """
        import requests

        result: dict = {"ok": False}

        def _attempt() -> None:
            try:
                client = MsfRpcClient(
                    CONFIG["password"],
                    server=CONFIG["host"],
                    port=CONFIG["port"],
                    ssl=ssl,
                )
                console = client.consoles.console()
                time.sleep(0.5)
                console.read()
                result["client"] = client
                result["console"] = console
                result["ok"] = True
            except Exception:
                pass

        t = threading.Thread(target=_attempt, daemon=True)
        t.start()
        t.join(timeout=timeout)

        if result["ok"]:
            self.client = result["client"]
            self.console = result["console"]
            self.connected = True
            self.starting = False
            CONFIG["ssl"] = ssl  # remember which mode worked
            return True

        # thread either timed out or failed — don't wait for it
        self.client = None
        self.console = None
        return False

    def _try_connect(self) -> bool:
        """Try both SSL modes: configured first, then the opposite."""
        for ssl in [CONFIG["ssl"], not CONFIG["ssl"]]:
            if self._try_connect_with(ssl):
                return True
        return False

    @staticmethod
    def _find_msfrpcd() -> Optional[str]:
        """Locate the msfrpcd binary (Homebrew paths first, then $PATH)."""
        return resolve_optional_binary(
            "msfrpcd_path",
            "msfrpcd",
            (
                "/opt/homebrew/bin/msfrpcd",
                "/usr/local/bin/msfrpcd",
                "/opt/metasploit-framework/bin/msfrpcd",
                "/usr/bin/msfrpcd",
            ),
        )

    @staticmethod
    def _kill_stale_msfrpcd() -> bool:
        """Detect and kill stale msfrpcd processes listening on the configured port.

        Returns True if a stale process was found and killed.
        """
        import os
        import signal
        port = str(CONFIG["port"])
        try:
            out = subprocess.check_output(
                ["lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN"],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

        if not out:
            return False

        killed = False
        for line in out.splitlines():
            pid_str = line.strip()
            if not pid_str.isdigit():
                continue
            pid = int(pid_str)
            if pid <= 1 or pid == os.getpid():
                continue
            try:
                cmdline = subprocess.check_output(
                    ["ps", "-p", pid_str, "-o", "command="],
                    stderr=subprocess.DEVNULL,
                    text=True,
                ).strip().lower()
            except (subprocess.CalledProcessError, FileNotFoundError):
                continue
            if "msfrpcd" not in cmdline:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
                for _ in range(10):
                    time.sleep(0.3)
                    try:
                        os.kill(pid, 0)
                    except OSError:
                        break
                else:
                    os.kill(pid, signal.SIGKILL)
                killed = True
            except OSError:
                pass
        if killed:
            time.sleep(1)
        return killed

    def auto_connect_or_start(
        self,
        ready_cb: Optional[Callable] = None,
        fail_cb: Optional[Callable] = None,
        progress_cb: Optional[Callable[[int, int, str], None]] = None,
    ) -> None:
        # Mark as BOOTING immediately so the status bar never shows OFFLINE
        # during the initial connection attempt.
        self.starting = True

        def _progress(attempt: int, total: int, msg: str) -> None:
            if progress_cb:
                progress_cb(attempt, total, msg)

        _progress(0, 1, "Attempting direct connection...")
        if self._try_connect():
            # _try_connect already sets starting=False on success
            if ready_cb:
                ready_cb()
            return

        # Connection failed but something may be listening (stale daemon).
        # Kill it so a fresh start has a clean port.
        if self._kill_stale_msfrpcd():
            _progress(0, 1, "Killed stale daemon, retrying...")
            if self._try_connect():
                if ready_cb:
                    ready_cb()
                return

        _progress(0, 40, "Starting msfrpcd daemon...")

        msfrpcd_bin = self._find_msfrpcd()
        if not msfrpcd_bin:
            _progress(0, 0, "msfrpcd not found — install Metasploit Framework")
            # Still try connecting in case the daemon is managed externally
            # (e.g. Docker, systemd, or already running on nonstandard path)
            for i in range(10):
                time.sleep(2)
                _progress(i + 1, 10, "Waiting for external RPC service...")
                if self._try_connect():
                    if ready_cb:
                        ready_cb()
                    return
            self.starting = False
            if fail_cb:
                fail_cb()
            return

        try:
            cmd = [
                msfrpcd_bin,
                "-P", CONFIG["password"],
                "-a", CONFIG["host"],
                "-p", str(CONFIG["port"]),
                "-f",
            ]
            self.daemon_process = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for i in range(40):
                time.sleep(1)
                _progress(i + 1, 40, "Waiting for RPC daemon...")
                if self._try_connect():
                    if ready_cb:
                        ready_cb()
                    return
            self.starting = False
            if fail_cb:
                fail_cb()
        except Exception:
            self.starting = False
            _progress(0, 0, "Failed to start msfrpcd")
            if fail_cb:
                fail_cb()

    def shutdown(self) -> None:
        if self.daemon_process:
            self.daemon_process.terminate()
            try:
                self.daemon_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.daemon_process.kill()

    # ── modules ───────────────────────────────────────────────────────────

    def get_modules(self, mtype: str = "exploit") -> list[tuple]:
        if not self.connected:
            return []
        try:
            module_map = {
                "exploit": lambda: self.client.modules.exploits,
                "payload": lambda: self.client.modules.payloads,
                "auxiliary": lambda: self.client.modules.auxiliary,
                "post": lambda: self.client.modules.post,
            }
            getter = module_map.get(mtype)
            if not getter:
                return []
            names = getter()
            return [(mtype, n, f"Live MSF {mtype.capitalize()}", "normal") for n in names]
        except (ConnectionError, OSError, EOFError):
            self.connected = False
            self._start_reconnect()
            return []
        except Exception:
            return []

    def get_module_info(self, mtype: str, mname: str) -> Optional[dict]:
        if not self.connected:
            return None
        try:
            mod = self.client.modules.use(mtype, mname)

            try:
                if hasattr(self.client, "call"):
                    opts = self.client.call("module.options", [mtype, mname])
                elif hasattr(self.client, "rpc") and hasattr(self.client.rpc, "call"):
                    opts = self.client.rpc.call("module.options", [mtype, mname])
                else:
                    opts = getattr(mod, "options", {})
            except Exception:
                opts = getattr(mod, "options", {})

            authors = getattr(mod, "author", []) or getattr(mod, "authors", [])
            return {
                "name": getattr(mod, "name", mname),
                "fullname": f"{mtype}/{mname}",
                "platform": getattr(mod, "platform", []),
                "arch": getattr(mod, "arch", []),
                "privileged": getattr(mod, "privileged", False),
                "rank": getattr(mod, "rank", "normal"),
                "authors": authors,
                "description": getattr(mod, "description", "No description available."),
                "options": opts,
            }
        except Exception:
            return None

    # ── sessions ──────────────────────────────────────────────────────────

    def get_sessions(self) -> list[tuple]:
        if not self.connected:
            return []
        try:
            return [
                (
                    str(sid),
                    s.get("type", "") + " " + s.get("arch", ""),
                    s.get("tunnel_local", "") + " -> " + s.get("tunnel_peer", ""),
                    s.get("username", "?"),
                    s.get("platform", "?"),
                    "Active",
                    s.get("info", ""),
                )
                for sid, s in self.client.sessions.list.items()
            ]
        except (ConnectionError, OSError, EOFError):
            self.connected = False
            self._start_reconnect()
            return []
        except Exception:
            return []

    def kill_session(self, sid: str) -> bool:
        if not self.connected:
            return False
        try:
            self.client.sessions.session(sid).stop()
            return True
        except Exception:
            return False

    def read_session(self, sid: str) -> str:
        """Read pending output from a session shell."""
        if not self.connected:
            return ""
        try:
            sess = self.client.sessions.session(sid)
            data = sess.read()
            if isinstance(data, dict):
                return data.get("data", "")
            return str(data) if data else ""
        except Exception:
            return ""

    def write_session(self, sid: str, cmd: str) -> None:
        """Write a command to a session shell."""
        if not self.connected:
            return
        sess = self.client.sessions.session(sid)
        sess.write(cmd + "\n")

    # ── module execution (for auto-exploit) ─────────────────────────────

    def execute_module(self, mtype: str, mname: str, opts: dict) -> dict:
        """Execute an MSF module via RPC and return the result dict.

        Uses module.execute which gives each exploit its own job —
        no shared-console conflicts.
        Returns dict with 'job_id' and/or 'uuid' on success,
        or {'error': '...'} on failure.
        """
        if not self.connected:
            return {"error": "Not connected"}
        try:
            result = self.client.call("module.execute", [mtype, mname, opts])
            return dict(result) if result else {"error": "Empty response"}
        except Exception as exc:
            return {"error": str(exc)}

    def get_jobs(self) -> dict:
        """Return dict of {job_id: name} for running jobs."""
        if not self.connected:
            return {}
        try:
            return dict(self.client.call("job.list"))
        except Exception:
            return {}

    def get_session_ids(self) -> set[str]:
        """Return set of currently active session IDs."""
        if not self.connected:
            return set()
        try:
            return {str(sid) for sid in self.client.sessions.list}
        except Exception:
            return set()

    def get_sessions_full(self) -> dict[str, dict]:
        """Return full session dict {sid: {type, via_exploit, session_host, ...}}."""
        if not self.connected:
            return {}
        try:
            return {str(k): dict(v) for k, v in self.client.sessions.list.items()}
        except Exception:
            return {}

    def get_compatible_payloads(self, exploit_name: str) -> list[str]:
        """Return list of compatible payload names for an exploit."""
        if not self.connected:
            return []
        try:
            result = self.client.call("module.compatible_payloads", [exploit_name])
            return list(result.get("payloads", []))
        except Exception:
            return []

    # ── console commands ──────────────────────────────────────────────────

    def send_command_async(self, cmd: str) -> Optional[str]:
        if not self.connected:
            append_history(cmd, status="failure")
            return "[red]Error: Not connected to Metasploit. Command not sent.[/red]\n"
        try:
            self.console.write(cmd)
            append_history(cmd, status="success")
            return None
        except (ConnectionError, OSError, EOFError) as e:
            self.connected = False
            self._start_reconnect()
            append_history(cmd, status="failure")
            return f"[red]Error: connection lost — {e}[/red]"
        except Exception as e:
            append_history(cmd, status="failure")
            return f"[red]Error: {e}[/red]"

    def search_modules(self, query: str) -> list[tuple]:
        if not self.connected:
            return []
        results = []
        q = query.lower()
        for mt in ["exploit", "auxiliary", "post", "payload"]:
            for m in self.get_modules(mt):
                if q in m[1].lower() or q in (m[2] or "").lower():
                    results.append(m)
        return results

    def status(self) -> str:
        if self.starting:
            return "BOOTING"
        if self.reconnecting:
            return "RECONNECTING"
        return "LIVE" if self.connected else "OFFLINE"
