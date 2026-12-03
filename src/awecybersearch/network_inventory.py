"""Passive inventory of local TCP listeners; never probes remote hosts."""
from __future__ import annotations

import ipaddress
import platform
import shutil
from dataclasses import dataclass
from pathlib import Path

from .models import Finding


@dataclass(frozen=True, order=True)
class Listener:
    address: str
    port: int
    protocol: str = "tcp"

    @property
    def wildcard(self) -> bool:
        return self.address in {"0.0.0.0", "::"}


def _decode_proc_address(value: str, protocol: str) -> str:
    raw = bytes.fromhex(value)
    if protocol == "tcp":
        if len(raw) != 4:
            raise ValueError("invalid IPv4 address length")
        return str(ipaddress.IPv4Address(raw[::-1]))
    if protocol == "tcp6":
        if len(raw) != 16:
            raise ValueError("invalid IPv6 address length")
        # Linux /proc/net/tcp6 stores each 32-bit word in native byte order.
        normalized = b"".join(raw[offset:offset + 4][::-1] for offset in range(0, 16, 4))
        return str(ipaddress.IPv6Address(normalized))
    raise ValueError("unsupported proc protocol")


def parse_linux_proc_net(content: str, protocol: str) -> list[Listener]:
    """Parse Linux /proc/net/tcp or tcp6; include only TCP LISTEN state (0A)."""
    listeners: set[Listener] = set()
    for line in content.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            address_hex, port_hex = fields[1].split(":", 1)
            if fields[3].upper() != "0A":
                continue
            address = _decode_proc_address(address_hex, protocol)
            port = int(port_hex, 16)
            if 0 <= port <= 65535:
                listeners.add(Listener(address, port, protocol))
        except (ValueError, IndexError):
            continue
    return sorted(listeners)


def _parse_endpoint(endpoint: str) -> tuple[str, int] | None:
    value = endpoint.strip()
    if value.startswith("["):
        closing = value.find("]")
        if closing < 0 or closing + 1 >= len(value) or value[closing + 1] != ":":
            return None
        address, port_text = value[1:closing], value[closing + 2:]
    else:
        if ":" not in value:
            return None
        address, port_text = value.rsplit(":", 1)
    try:
        parsed = str(ipaddress.ip_address(address))
        port = int(port_text)
    except ValueError:
        return None
    if not 0 <= port <= 65535:
        return None
    return parsed, port


def parse_windows_netstat(content: str) -> list[Listener]:
    """Parse netstat -ano -p tcp output and keep only LISTENING sockets."""
    listeners: set[Listener] = set()
    for line in content.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].upper() != "TCP" or fields[-2].upper() != "LISTENING":
            continue
        endpoint = _parse_endpoint(fields[1])
        if endpoint:
            listeners.add(Listener(endpoint[0], endpoint[1], "tcp"))
    return sorted(listeners)


def collect_local_listeners() -> list[Listener] | None:
    """Read local OS listener tables; None means the OS data was unavailable."""
    system = platform.system().lower()
    if system == "linux":
        root = Path("/proc/net")
        try:
            listeners = parse_linux_proc_net((root / "tcp").read_text(encoding="ascii"), "tcp")
            tcp6 = root / "tcp6"
            if tcp6.exists():
                listeners.extend(parse_linux_proc_net(tcp6.read_text(encoding="ascii"), "tcp6"))
            return sorted(set(listeners))
        except OSError:
            return None
    if system == "windows":
        executable = shutil.which("netstat.exe") or shutil.which("netstat")
        if not executable:
            return None
        from .checks import _run_readonly
        result = _run_readonly([executable, "-ano", "-p", "tcp"], timeout=4.0)
        if result is None or result[0] != 0:
            return None
        return parse_windows_netstat(result[1])
    return None


def summarize_listeners(listeners: list[Listener]) -> Finding:
    ordered = sorted(set(listeners))
    if not ordered:
        evidence = "No TCP listeners were reported by the local operating system."
        wildcard = []
    else:
        wildcard = [item for item in ordered if item.wildcard]
        evidence = "; ".join(
            f"{item.protocol} {item.address}:{item.port}" for item in ordered
        )[:3000]
    return Finding(
        "HOST-NET-001",
        "info",
        "Local TCP listener inventory",
        "Wildcard-bound listeners may accept connections from other network interfaces, subject to host firewall, routing and network controls. A listening socket alone does not prove network reachability or a vulnerability.",
        "network-exposure",
        evidence + (f" | wildcard-bound: {len(wildcard)}" if ordered else ""),
        "Review each service and its intended exposure. Bind administrative services to loopback or a trusted interface where appropriate, and verify firewall rules.",
    )


def check_local_listeners() -> Finding:
    listeners = collect_local_listeners()
    if listeners is None:
        return Finding(
            "HOST-NET-001", "info", "Local TCP listener inventory unavailable",
            "The operating system did not provide a readable local TCP listener table.",
            "network-exposure", "Listener data unavailable; no conclusion about exposure can be made.",
            "Run the scanner with sufficient read permissions and inspect local listening sockets using trusted OS tools.",
        )
    return summarize_listeners(listeners)
