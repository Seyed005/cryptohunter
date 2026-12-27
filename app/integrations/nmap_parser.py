"""Hardened Nmap XML output parser."""

import re
from typing import Any
import xml.etree.ElementTree as ET

_DEFAULT_MAX_XML_BYTES = 2_000_000
_MAX_XML_DEPTH = 64
_MAX_TEXT_FIELD = 512
_MAX_SCRIPT_OUTPUT = 16_384
_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class _DepthLimitedTreeBuilder(ET.TreeBuilder):
    """XML TreeBuilder that aborts cleanly when element nesting exceeds max_depth."""

    def __init__(self, max_depth: int = _MAX_XML_DEPTH) -> None:
        super().__init__()
        self._depth = 0
        self._max_depth = max_depth

    def start(self, tag: str, attrs: dict[str, str]) -> ET.Element:
        self._depth += 1
        if self._depth > self._max_depth:
            raise ValueError(f"Nmap XML nesting depth exceeds limit ({self._max_depth}).")
        return super().start(tag, attrs)

    def end(self, tag: str) -> ET.Element:
        self._depth -= 1
        return super().end(tag)


def _require_clean_text(
    value: str | None,
    *,
    field_name: str,
    allow_newlines: bool = False,
    max_len: int = _MAX_TEXT_FIELD,
) -> str | None:
    if value is None:
        return None
    if len(value) > max_len:
        raise ValueError(f"Nmap XML field {field_name!r} exceeds {max_len} characters.")
    if allow_newlines:
        if any((ord(c) < 32 and c not in "\t\n\r") or ord(c) == 127 or ord(c) == 27 for c in value):
            raise ValueError(f"Nmap XML field {field_name!r} contains unsafe control characters.")
    elif any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"Nmap XML field {field_name!r} contains control characters.")
    return value


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_host(host_elem: ET.Element) -> dict[str, Any]:
    status_elem = host_elem.find("status")
    status = _require_clean_text(
        status_elem.attrib.get("state", "unknown") if status_elem is not None else "unknown",
        field_name="host.status",
    ) or "unknown"

    addresses: list[dict[str, Any]] = []
    for addr_elem in host_elem.findall("address"):
        addr = _require_clean_text(addr_elem.attrib.get("addr"), field_name="address.addr")
        if not addr:
            continue
        entry: dict[str, Any] = {
            "addr": addr,
            "addrtype": _require_clean_text(addr_elem.attrib.get("addrtype", "unknown"), field_name="address.addrtype") or "unknown",
        }
        vendor = _require_clean_text(addr_elem.attrib.get("vendor"), field_name="address.vendor")
        if vendor:
            entry["vendor"] = vendor
        addresses.append(entry)

    hostnames: list[dict[str, str]] = []
    for hn_elem in host_elem.findall("hostnames/hostname"):
        hn_name = _require_clean_text(hn_elem.attrib.get("name"), field_name="hostname.name")
        if hn_name:
            hostnames.append(
                {
                    "name": hn_name,
                    "type": _require_clean_text(hn_elem.attrib.get("type", "unknown"), field_name="hostname.type") or "unknown",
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
                "name": _require_clean_text(service_elem.attrib.get("name"), field_name="service.name"),
                "product": _require_clean_text(service_elem.attrib.get("product"), field_name="service.product"),
                "version": _require_clean_text(service_elem.attrib.get("version"), field_name="service.version"),
                "extrainfo": _require_clean_text(service_elem.attrib.get("extrainfo"), field_name="service.extrainfo"),
                "ostype": _require_clean_text(service_elem.attrib.get("ostype"), field_name="service.ostype"),
                "tunnel": _require_clean_text(service_elem.attrib.get("tunnel"), field_name="service.tunnel"),
                "conf": _require_clean_text(service_elem.attrib.get("conf"), field_name="service.conf"),
            }

        scripts: list[dict[str, str]] = []
        for script_elem in port_elem.findall("script"):
            script_id = _require_clean_text(script_elem.attrib.get("id"), field_name="script.id")
            if script_id:
                scripts.append(
                    {
                        "id": script_id,
                        "output": _require_clean_text(
                            script_elem.attrib.get("output", ""),
                            field_name="script.output",
                            allow_newlines=True,
                            max_len=_MAX_SCRIPT_OUTPUT,
                        ) or "",
                    }
                )

        ports.append(
            {
                "protocol": _require_clean_text(port_elem.attrib.get("protocol", "tcp"), field_name="port.protocol") or "tcp",
                "port": port_num,
                "state": _require_clean_text(
                    state_elem.attrib.get("state", "unknown") if state_elem is not None else "unknown",
                    field_name="port.state",
                ) or "unknown",
                "reason": _require_clean_text(
                    state_elem.attrib.get("reason") if state_elem is not None else None,
                    field_name="port.reason",
                ),
                "service": service_info,
                "scripts": scripts,
            }
        )

    os_matches: list[dict[str, Any]] = []
    for os_elem in host_elem.findall("os/osmatch"):
        os_name = _require_clean_text(os_elem.attrib.get("name"), field_name="osmatch.name")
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
    """Parse Nmap XML (-oX) output into a normalized dictionary with DTD/depth/size guards."""
    if not isinstance(xml_data, (str, bytes)):
        raise ValueError("Nmap XML output must be str or bytes.")
    try:
        raw = xml_data.encode("utf-8", errors="strict") if isinstance(xml_data, str) else bytes(xml_data)
    except UnicodeEncodeError as exc:
        raise ValueError("Nmap XML output contains invalid Unicode.") from exc
    if not raw.strip():
        raise ValueError("Nmap XML output is empty.")
    if len(raw) > max_bytes:
        raise ValueError(f"Nmap XML output ({len(raw)} bytes) exceeds limit ({max_bytes} bytes).")
    # XML parsers accept UTF-16/32. Remove their NUL padding before checking so
    # declarations cannot evade the DTD/entity guard by changing byte encoding.
    if _DTD_OR_ENTITY_RE.search(raw.replace(b"\x00", b"")):
        raise ValueError("Rejected Nmap XML containing DOCTYPE or ENTITY declarations.")

    try:
        parser = ET.XMLParser(target=_DepthLimitedTreeBuilder(_MAX_XML_DEPTH))
        root = ET.fromstring(raw, parser=parser)
    except (ET.ParseError, RecursionError) as exc:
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
        "scanner": _require_clean_text(root.attrib.get("scanner", "nmap"), field_name="nmaprun.scanner") or "nmap",
        "args": _require_clean_text(root.attrib.get("args"), field_name="nmaprun.args", allow_newlines=True, max_len=2048),
        "version": _require_clean_text(root.attrib.get("version"), field_name="nmaprun.version"),
        "start_time": _require_clean_text(root.attrib.get("startstr") or root.attrib.get("start"), field_name="nmaprun.start_time"),
        "end_time": _require_clean_text(finished_elem.attrib.get("timestr") if finished_elem is not None else None, field_name="finished.timestr"),
        "elapsed": _require_clean_text(finished_elem.attrib.get("elapsed") if finished_elem is not None else None, field_name="finished.elapsed"),
        "summary": {
            "hosts_up": hosts_up,
            "hosts_down": hosts_down,
            "hosts_total": hosts_total,
        },
        "hosts": hosts,
    }


__all__ = ["parse_nmap_xml"]
