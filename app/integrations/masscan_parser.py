"""Strict, bounded Masscan JSON parser bound to an approved plan."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from collections.abc import Sequence
from typing import Any, Sequence
import uuid

_MAX_JSON_BYTES = 2_000_000
_MAX_RECORDS = 65_536
_MAX_TEXT_FIELD = 256
_MAX_NESTING = 64
_VALID_STATES = {"open", "closed", "open|filtered", "filtered"}
_HOST_FIELDS = {"ip", "timestamp", "ports"}
_PORT_FIELDS = {"port", "proto", "status", "reason", "ttl"}
_ISO8601_DATETIME_RE = re.compile(
    r"^([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt ]"
    r"([0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]+))?"
    r"(Z|z|[+-][0-9]{2}:?[0-9]{2})?\Z"
)


def parse_masscan_json(
    data: str | bytes,
    *,
    scan_id: str,
    target: str,
    authorization_id: str,
    approved_addresses: Sequence[str],
    approved_ports: Sequence[tuple[str, int, int]],
    tool_version: str = "1.3.2",
    max_bytes: int = _MAX_JSON_BYTES,
    max_records: int = _MAX_RECORDS,
) -> dict[str, Any]:
    """Parse evidence only when each result matches the approved target/port set.

    ``max_bytes`` and ``max_records`` may reduce, but never raise, hard ceilings.
    The returned records are observations, never vulnerability findings.
    """
    for name, value in (("scan_id", scan_id), ("target", target), ("authorization_id", authorization_id)):
        if not isinstance(value, str) or not value or len(value) > _MAX_TEXT_FIELD or _has_control(value):
            raise ValueError(f"{name} must be safe text of 1..{_MAX_TEXT_FIELD} characters.")
    if not isinstance(tool_version, str) or not tool_version or len(tool_version) > 64 or _has_control(tool_version):
        raise ValueError("tool_version is invalid.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= _MAX_JSON_BYTES:
        raise ValueError(f"max_bytes must be between 1 and the hard ceiling {_MAX_JSON_BYTES}.")
    if isinstance(max_records, bool) or not isinstance(max_records, int) or not 0 <= max_records <= _MAX_RECORDS:
        raise ValueError(f"max_records must be between 0 and the hard ceiling {_MAX_RECORDS}.")
    if not isinstance(data, (str, bytes)):
        raise ValueError("Masscan JSON must be str or bytes.")
    # Freeze caller-owned authorization collections before any parsing work.
    if (not isinstance(approved_addresses, Sequence) or isinstance(approved_addresses, (str, bytes))
            or len(approved_addresses) > 256):
        raise ValueError("Approved address set must be a bounded sequence of at most 256 pinned IPs.")
    if (not isinstance(approved_ports, Sequence) or isinstance(approved_ports, (str, bytes))
            or not 1 <= len(approved_ports) <= 1024):
        raise ValueError("Approved port set must be a bounded sequence of 1..1024 ranges.")
    approved_addresses = tuple(approved_addresses)
    approved_ports = tuple(tuple(item) if isinstance(item, (tuple, list)) else item for item in approved_ports)
    if len(approved_addresses) > 256 or not 1 <= len(approved_ports) <= 1024:
        raise ValueError("Approved address or port set exceeded its limit during snapshot.")
    if len(data) > max_bytes:
        raise ValueError(f"Masscan JSON exceeds the {max_bytes}-byte parser limit.")
    try:
        raw = data.encode("utf-8", errors="strict") if isinstance(data, str) else data
    except UnicodeEncodeError as exc:
        raise ValueError("Masscan JSON contains invalid Unicode.") from exc
    if len(raw) > max_bytes:
        raise ValueError(f"Masscan JSON exceeds the {max_bytes}-byte parser limit.")
    if not raw.strip():
        raise ValueError("Masscan JSON output is empty.")
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Masscan JSON must use UTF-8 encoding.") from exc
    _validate_nesting(raw, max_depth=_MAX_NESTING)
    try:
        records = json.loads(decoded, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("Malformed or excessively nested Masscan JSON.") from exc
    if not isinstance(records, list):
        raise ValueError("Masscan JSON root must be an array.")
    if len(records) > min(max_records, _MAX_RECORDS):
        raise ValueError(f"Masscan result count exceeds the {max_records}-record limit.")

    approved_ips = tuple(_parse_approved_ip(item) for item in approved_addresses)
    if not approved_ips:
        raise ValueError("The approved plan has no pinned target addresses.")
    if not approved_ports:
        raise ValueError("The approved plan has no explicit ports.")
    approved_ranges: list[tuple[str, int, int]] = []
    for entry in approved_ports:
        if not isinstance(entry, tuple) or len(entry) != 3:
            raise ValueError("Approved ports must be immutable (protocol, first, last) tuples.")
        proto, first, last = entry
        if proto not in {"tcp", "udp"} or any(isinstance(x, bool) or not isinstance(x, int) for x in (first, last)):
            raise ValueError("Approved port tuple is invalid.")
        if not 1 <= first <= last <= 65535:
            raise ValueError("Approved port range is invalid.")
        approved_ranges.append((proto, first, last))

    observations: list[dict[str, Any]] = []
    seen: dict[tuple[str, int, str], str] = {}
    for record_index, record in enumerate(records):
        if not isinstance(record, dict) or set(record) - _HOST_FIELDS:
            raise ValueError(f"Masscan record {record_index} has an invalid structure or unexpected fields.")
        address = _parse_ip(record.get("ip"), record_index)
        if address not in approved_ips:
            raise ValueError(f"Masscan record {record_index} reported out-of-plan address {address}.")
        timestamp = _validate_timestamp(record.get("timestamp"), record_index)
        ports = record.get("ports")
        if not isinstance(ports, list):
            raise ValueError(f"Masscan record {record_index} must contain a ports array.")
        for port_index, item in enumerate(ports):
            if not isinstance(item, dict) or set(item) - _PORT_FIELDS:
                raise ValueError(f"Masscan port record {record_index}:{port_index} has an invalid structure.")
            port = item.get("port")
            protocol = item.get("proto")
            state = item.get("status")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError(f"Masscan port record {record_index}:{port_index} has an invalid port.")
            if not isinstance(protocol, str) or protocol not in {"tcp", "udp"}:
                raise ValueError(f"Masscan port record {record_index}:{port_index} has an invalid protocol.")
            if not any(proto == protocol and first <= port <= last for proto, first, last in approved_ranges):
                raise ValueError(f"Masscan observation {address}:{port}/{protocol} is outside the approved plan.")
            if not isinstance(state, str) or state not in _VALID_STATES:
                raise ValueError(f"Masscan port record {record_index}:{port_index} has an invalid state.")
            reason = item.get("reason")
            if reason is not None and (
                not isinstance(reason, str) or len(reason) > _MAX_TEXT_FIELD or _has_control(reason)
            ):
                raise ValueError(f"Masscan port record {record_index}:{port_index} has an invalid reason.")
            ttl = item.get("ttl")
            if ttl is not None and (
                isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 <= ttl <= 255
            ):
                raise ValueError(f"Masscan port record {record_index}:{port_index} has an invalid TTL.")
            identity = (str(address), port, protocol)
            previous_state = seen.get(identity)
            if previous_state is not None and previous_state != state:
                raise ValueError(f"Conflicting duplicate observation for {address}:{port}/{protocol}.")
            if previous_state is not None:
                continue
            if len(observations) >= min(max_records, _MAX_RECORDS):
                raise ValueError(f"Masscan observation count exceeds the {max_records}-record limit.")
            seen[identity] = state
            observations.append({
                "source_tool": "masscan",
                "tool_version": tool_version,
                "scan_id": scan_id,
                "authorization_id": authorization_id,
                "target": target,
                "address": str(address),
                "port": port,
                "protocol": protocol,
                "state": state,
                "timestamp": timestamp,
                "reason": reason,
                "ttl": ttl,
                "evidence_reference": f"{scan_id}:{record_index}:{port_index}",
                "validation": "validated_against_approved_plan",
                "is_vulnerability": False,
            })
    return {
        "source_tool": "masscan",
        "tool_version": tool_version,
        "scan_id": scan_id,
        "authorization_id": authorization_id,
        "target": target,
        "observations": observations,
        "summary": {
            "hosts_in_output": len(records),
            "unique_observations": len(observations),
            "open_ports": sum(item["state"] == "open" for item in observations),
        },
        "provenance": {
            "evidence_id": str(uuid.uuid4()),
            "source_integration": "masscan_parser",
            "source_tool": "masscan",
            "collection_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_output_sha256": hashlib.sha256(raw).hexdigest(),
            "collection_status": "parsed",
            "validation_status": "validated_against_approved_plan",
            "immutable_storage": False,
        },
    }


def _parse_approved_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str):
        raise ValueError("Approved pinned target entries must be strings.")
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"Invalid approved pinned target {value!r}.") from exc


def _parse_ip(value: object, record_index: int) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError(f"Masscan record {record_index} has no valid IP address.")
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"Masscan record {record_index} has an invalid IP address.") from exc


def _validate_timestamp(value: object, record_index: int) -> str | int | float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError(f"Masscan record {record_index} has an invalid timestamp.")
    if isinstance(value, str) and (len(value) > _MAX_TEXT_FIELD or _has_control(value)):
        raise ValueError(f"Masscan record {record_index} timestamp is invalid.")
    if isinstance(value, str):
        try:
            datetime.fromisoformat(_normalize_iso8601_for_validation(value))
        except ValueError as exc:
            raise ValueError(f"Masscan record {record_index} timestamp is not valid ISO-8601.") from exc
    if isinstance(value, (int, float)) and value < 0:
        raise ValueError(f"Masscan record {record_index} timestamp cannot be negative.")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Masscan record {record_index} timestamp must be finite.")
    return value


def _normalize_iso8601_for_validation(value: str) -> str:
    """Normalize ISO-8601 datetimes to microsecond/colon-offset form for Python 3.10+ validation."""
    match = _ISO8601_DATETIME_RE.fullmatch(value)
    if match is None:
        raise ValueError("Timestamp must be a valid ISO-8601 datetime with seconds.")
    date_part, time_part, fraction, tz = match.groups()
    normalized = f"{date_part}T{time_part}"
    if fraction is not None:
        normalized += f".{fraction[:6].ljust(6, '0')}"
    if tz is not None:
        if tz in ("Z", "z"):
            normalized += "+00:00"
        else:
            sign = tz[0]
            offset_digits = tz[1:].replace(":", "")
            hours, minutes = int(offset_digits[:2]), int(offset_digits[2:])
            if hours > 23 or minutes > 59:
                raise ValueError("Timezone offset out of range.")
            normalized += f"{sign}{offset_digits[:2]}:{offset_digits[2:]}"
    return normalized


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON keys are prohibited.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value}.")


def _validate_nesting(raw: bytes, *, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        char = chr(byte)
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                raise ValueError("Masscan JSON nesting exceeds parser limit.")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("Malformed Masscan JSON nesting.")
    if depth != 0 or in_string:
        raise ValueError("Malformed Masscan JSON nesting.")


def _has_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 or ord(char) == 27 for char in value)


__all__ = ["parse_masscan_json"]
