"""Input validation helpers for scan targets and nmap arguments."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

# Characters that must never appear in nmap arguments (shell metacharacters).
_DANGEROUS_CHARS = re.compile(r"[;&|`$(){}!<>\\\n\r]")

# Allowed hostname pattern: letters, digits, hyphens, dots.
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$")

# Schemes accepted in URL targets.
_ALLOWED_SCHEMES = {"http", "https", "ftp", "ssh", "telnet"}


def validate_scan_target(target: str) -> str | None:
    """Return an error message if *target* is invalid, else ``None``."""
    if not target:
        return "Please provide a target."
    if _DANGEROUS_CHARS.search(target):
        return "Target contains invalid characters."

    # Accept valid IP, CIDR, or hostname
    try:
        ipaddress.ip_address(target)
        return None
    except ValueError:
        pass
    try:
        ipaddress.ip_network(target, strict=False)
        return None
    except ValueError:
        pass
    if _HOSTNAME_RE.match(target) and len(target) <= 253:
        return None

    # Accept URLs (e.g. https://example.com:8080/path)
    parsed = urlparse(target)
    if parsed.scheme in _ALLOWED_SCHEMES and parsed.hostname:
        host = parsed.hostname
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            pass
        if _HOSTNAME_RE.match(host) and len(host) <= 253:
            return None

    return f"Invalid target: '{target}'. Provide an IP, CIDR, hostname, or URL."


def validate_nmap_args(args: str) -> str | None:
    """Return an error message if *args* contain dangerous content, else ``None``."""
    if _DANGEROUS_CHARS.search(args):
        return "Nmap arguments contain forbidden characters."
    return None


def validate_ip_address(ip: str) -> str | None:
    """Return an error message if *ip* is not a valid IP, CIDR, or hostname."""
    if not ip:
        return "IP address is required."
    if _DANGEROUS_CHARS.search(ip):
        return "IP contains invalid characters."
    try:
        ipaddress.ip_address(ip)
        return None
    except ValueError:
        pass
    try:
        ipaddress.ip_network(ip, strict=False)
        return None
    except ValueError:
        pass
    if _HOSTNAME_RE.match(ip) and len(ip) <= 253:
        return None
    return f"Invalid IP/hostname: '{ip}'."


def validate_port(port: str) -> str | None:
    """Return an error message if *port* is not a valid TCP/UDP port number."""
    if not port:
        return "Port is required."
    try:
        p = int(port)
    except ValueError:
        return f"Port must be a number, got '{port}'."
    if p < 1 or p > 65535:
        return f"Port must be 1–65535, got {p}."
    return None


def validate_lhost(host: str) -> str | None:
    """Return an error message if *host* is not a valid LHOST value."""
    if not host:
        return "LHOST is required."
    if _DANGEROUS_CHARS.search(host):
        return "LHOST contains invalid characters."
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if _HOSTNAME_RE.match(host) and len(host) <= 253:
        return None
    return f"Invalid LHOST: '{host}'."


def validate_nuclei_args(args: str) -> str | None:
    """Return an error message if *args* contain dangerous content, else ``None``."""
    if _DANGEROUS_CHARS.search(args):
        return "Nuclei arguments contain forbidden characters."
    return None


def validate_custom_command(cmd: str) -> str | None:
    """Return an error message if *cmd* contains dangerous shell metacharacters."""
    if not cmd:
        return "Command is required."
    if _DANGEROUS_CHARS.search(cmd):
        return "Command contains forbidden characters."
    return None
