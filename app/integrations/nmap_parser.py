"""Hardened Nmap XML output parser."""

import re
from typing import Any
import xml.etree.ElementTree as ET

_DEFAULT_MAX_XML_BYTES = 2_000_000
_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_host(host_elem: ET.Element) -> dict[str, Any]:
    status_elem = host_elem.find("status")
    status = status_elem.attrib.get("state", "unknown") if status_elem is not None else "unknown"

    addresses: list[dict[str, Any]] = []
    for addr_elem in host_elem.findall("address"):
        addr = addr_elem.attrib.get("addr")
        if not addr:
            continue
        entry: dict[str, Any] = {
            "addr": addr,
            "addrtype": addr_elem.attrib.get("addrtype", "unknown"),
        }
        vendor = addr_elem.attrib.get("vendor")
        if vendor:
            entry["vendor"] = vendor
        addresses.append(entry)

    hostnames: list[dict[str, str]] = []
    for hn_elem in host_elem.findall("hostnames/hostname"):
        hn_name = hn_elem.attrib.get("name")
        if hn_name:
            hostnames.append(
                {
                    "name": hn_name,
                    "type": hn_elem.attrib.get("type", "unknown"),
                }
            )

    ports: list[dict[str, Any]] = []
    for port_elem in host_elem.findall("ports/port"):
        port_num = _safe_int(port_elem.attrib.get("portid"))
        if port_num is None:
            continue
        state_elem = port_elem.find("state")
        service_elem = port_elem.find("service")

        service_info = None
        if service_elem is not None:
            service_info = {
                "name": service_elem.attrib.get("name"),
                "product": service_elem.attrib.get("product"),
                "version": service_elem.attrib.get("version"),
                "extrainfo": service_elem.attrib.get("extrainfo"),
                "ostype": service_elem.attrib.get("ostype"),
                "tunnel": service_elem.attrib.get("tunnel"),
                "conf": service_elem.attrib.get("conf"),
            }

        scripts: list[dict[str, str]] = []
        for script_elem in port_elem.findall("script"):
            script_id = script_elem.attrib.get("id")
            if script_id:
                scripts.append(
                    {
                        "id": script_id,
                        "output": script_elem.attrib.get("output", ""),
                    }
                )

        ports.append(
            {
                "protocol": port_elem.attrib.get("protocol", "tcp"),
                "port": port_num,
                "state": state_elem.attrib.get("state", "unknown") if state_elem is not None else "unknown",
                "reason": state_elem.attrib.get("reason") if state_elem is not None else None,
                "service": service_info,
                "scripts": scripts,
            }
        )

    os_matches: list[dict[str, Any]] = []
    for os_elem in host_elem.findall("os/osmatch"):
        os_name = os_elem.attrib.get("name")
        if os_name:
            os_matches.append(
                {
                    "name": os_name,
                    "accuracy": _safe_int(os_elem.attrib.get("accuracy")),
                }
            )

    return {
        "status": status,
        "addresses": addresses,
        "hostnames": hostnames,
        "ports": ports,
        "os_matches": os_matches,
    }


def parse_nmap_xml(
    xml_data: str | bytes,
    *,
    max_bytes: int = _DEFAULT_MAX_XML_BYTES,
) -> dict[str, Any]:
    """Parse Nmap XML (-oX) output into a normalized dictionary with DTD/size guards."""
    raw = xml_data.encode("utf-8", errors="replace") if isinstance(xml_data, str) else bytes(xml_data)
    if not raw.strip():
        raise ValueError("Nmap XML output is empty.")
    if len(raw) > max_bytes:
        raise ValueError(f"Nmap XML output ({len(raw)} bytes) exceeds limit ({max_bytes} bytes).")
    # XML parsers accept UTF-16/32. Remove their NUL padding before checking so
    # declarations cannot evade the DTD/entity guard by changing byte encoding.
    if _DTD_OR_ENTITY_RE.search(raw.replace(b"\x00", b"")):
        raise ValueError("Rejected Nmap XML containing DOCTYPE or ENTITY declarations.")

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Nmap XML output: {exc}") from exc

    if root.tag != "nmaprun":
        raise ValueError(f"Unexpected Nmap XML root element: {root.tag!r}")

    hosts = [_parse_host(host_elem) for host_elem in root.findall("host")]

    finished_elem = root.find("runstats/finished")
    hosts_stats_elem = root.find("runstats/hosts")

    hosts_up = _safe_int(hosts_stats_elem.attrib.get("up")) if hosts_stats_elem is not None else None
    hosts_down = _safe_int(hosts_stats_elem.attrib.get("down")) if hosts_stats_elem is not None else None
    hosts_total = _safe_int(hosts_stats_elem.attrib.get("total")) if hosts_stats_elem is not None else None

    if hosts_up is None:
        hosts_up = sum(1 for h in hosts if h["status"] == "up")
    if hosts_down is None:
        hosts_down = sum(1 for h in hosts if h["status"] != "up")
    if hosts_total is None:
        hosts_total = len(hosts)

    return {
        "scanner": root.attrib.get("scanner", "nmap"),
        "args": root.attrib.get("args"),
        "version": root.attrib.get("version"),
        "start_time": root.attrib.get("startstr") or root.attrib.get("start"),
        "end_time": finished_elem.attrib.get("timestr") if finished_elem is not None else None,
        "elapsed": finished_elem.attrib.get("elapsed") if finished_elem is not None else None,
        "summary": {
            "hosts_up": hosts_up,
            "hosts_down": hosts_down,
            "hosts_total": hosts_total,
        },
        "hosts": hosts,
    }


__all__ = ["parse_nmap_xml"]
