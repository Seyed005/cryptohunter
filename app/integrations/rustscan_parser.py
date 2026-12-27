"""Hardened RustScan greppable output parser."""

from __future__ import annotations

from collections.abc import Sequence
import ipaddress
import re
from typing import Any

_DEFAULT_MAX_OUTPUT_BYTES = 2_000_000
_MAX_LINES = 10_000
_MAX_PORTS_PER_HOST = 65_535
_GREPPABLE_LINE_RE = re.compile(r"^(\[?[0-9A-Fa-f:.]+\]?)\s*->\s*\[([0-9,\s]*)\]$")


def _parse_approved_networks(
    approved_addresses: Sequence[str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if not isinstance(approved_addresses, Sequence) or isinstance(approved_addresses, (str, bytes)) or not approved_addresses:
        raise ValueError("Approved address scope cannot be empty.")
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in approved_addresses:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(f"Invalid approved scope entry: {entry!r}")
        nets.append(ipaddress.ip_network(entry.strip(), strict=False))
    return tuple(nets)


def _ip_within_approved(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    approved_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    if any(ip_obj.version == net.version and ip_obj in net for net in approved_nets):
        return True
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return any(net.version == 4 and mapped in net for net in approved_nets)
    return False


def parse_rustscan_output(
    output: str | bytes,
    *,
    approved_addresses: Sequence[str],
    max_bytes: int = _DEFAULT_MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse RustScan --greppable output while enforcing bounds and approved target scope."""
    if not isinstance(output, (str, bytes)):
        raise ValueError("RustScan output must be str or bytes.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= _DEFAULT_MAX_OUTPUT_BYTES:
        raise ValueError(f"max_bytes must be between 1 and {_DEFAULT_MAX_OUTPUT_BYTES}.")
    try:
        raw = output.encode("utf-8", errors="strict") if isinstance(output, str) else bytes(output)
    except UnicodeEncodeError as exc:
        raise ValueError("RustScan output contains invalid Unicode.") from exc
    if len(raw) > max_bytes:
        raise ValueError(f"RustScan output ({len(raw)} bytes) exceeds limit ({max_bytes} bytes).")
    if not raw.strip():
        raise ValueError("RustScan output is empty.")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("RustScan output must be valid UTF-8.") from exc
    if any((ord(ch) < 32 and ch not in "\r\n\t") or ord(ch) == 127 or ord(ch) == 27 for ch in text):
        raise ValueError("RustScan output contains unsafe control characters.")

    approved_nets = _parse_approved_networks(approved_addresses)
    lines = text.splitlines()
    if len(lines) > _MAX_LINES:
        raise ValueError(f"RustScan output line count ({len(lines)}) exceeds {_MAX_LINES}.")

    hosts_ports: dict[str, list[int]] = {}
    seen_pairs: set[tuple[str, int]] = set()
    observations: list[dict[str, Any]] = []

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _GREPPABLE_LINE_RE.fullmatch(line)
        if match is None:
            raise ValueError(f"Malformed RustScan greppable output at line {line_no}.")
        raw_ip, raw_ports = match.groups()
        cleaned_ip = raw_ip[1:-1] if raw_ip.startswith("[") and raw_ip.endswith("]") else raw_ip
        try:
            ip_obj = ipaddress.ip_address(cleaned_ip)
        except ValueError as exc:
            raise ValueError(f"RustScan line {line_no} contains invalid IP {cleaned_ip!r}.") from exc
        if not _ip_within_approved(ip_obj, approved_nets):
            raise ValueError(f"RustScan output reported out-of-scope IP {ip_obj}.")

        addr = str(ip_obj)
        host_port_list = hosts_ports.setdefault(addr, [])
        if not raw_ports.strip():
            continue

        port_tokens = [tok.strip() for tok in raw_ports.split(",")]
        if len(port_tokens) > _MAX_PORTS_PER_HOST:
            raise ValueError(f"RustScan line {line_no} exceeds maximum ports per host.")
        for tok in port_tokens:
            if not tok or not tok.isdigit():
                raise ValueError(f"RustScan line {line_no} contains invalid port {tok!r}.")
            port = int(tok)
            if not 1 <= port <= 65535:
                raise ValueError(f"RustScan line {line_no} port {port} is out of range 1..65535.")
            pair = (addr, port)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            host_port_list.append(port)
            observations.append({
                "source_tool": "rustscan",
                "address": addr,
                "port": port,
                "protocol": "tcp",
                "state": "open",
            })

    hosts = [
        {"address": addr, "open_ports": sorted(ports)}
        for addr, ports in hosts_ports.items()
    ]
    return {
        "scanner": "rustscan",
        "hosts": hosts,
        "observations": observations,
        "summary": {
            "hosts_found": len(hosts),
            "unique_open_ports": len(observations),
        },
    }


__all__ = ["parse_rustscan_output"]
