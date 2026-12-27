"""Safe Nmap command builder and scan adapter with strict scope and approval guards."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import threading
import time
from typing import Any
import uuid

from app.integrations.discovery import WhichLookup
from app.integrations.nmap_parser import parse_nmap_xml
from app.integrations.safety import (
    ApprovalRequiredError,
    OutputLimitExceededError,
    ResolverFn,
    ScanCancelledError,
    ScanTimeoutError,
    ValidatedTarget,
    ensure_process_tree_support,
    _issue_execution_approval,
    run_tool_command,
    validate_scan_target,
    verify_pinned_target,
)

NMAP_PROFILES: dict[str, tuple[str, ...]] = {
    "quick": ("-F",),
    "service": ("-sV",),
    "ping": ("-sn",),
}

_PORTS_SPEC_RE = re.compile(r"^[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*$")
_MAX_PORT_SEGMENTS = 64
_MIN_TIMING = 0
_MAX_TIMING = 4


@dataclass(frozen=True, slots=True)
class NmapApprovalRequest:
    """Explicit scan details presented to the user before executing Nmap."""

    target: str
    allowed_scopes: tuple[str, ...]
    allow_private: bool
    resolved_ips: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    profile: str
    ports: str | None
    timing: int | None
    timeout: float
    max_output_bytes: int
    commands: tuple[tuple[str, ...], ...]

    @property
    def expected_activity(self) -> str:
        return {
            "quick": "TCP fast port scan using Nmap -F; no NSE scripts",
            "service": "TCP service/version detection using Nmap -sV; no NSE scripts",
            "ping": "Host discovery only using Nmap -sn; no port scan or NSE scripts",
        }[self.profile]

    def fingerprint(self) -> str:
        payload = {
            "target": self.target,
            "allowed_scopes": self.allowed_scopes,
            "allow_private": self.allow_private,
            "resolved_ips": self.resolved_ips,
            "pinned_targets": self.pinned_targets,
            "profile": self.profile,
            "ports": self.ports,
            "timing": self.timing,
            "timeout": self.timeout,
            "max_output_bytes": self.max_output_bytes,
            "commands": self.commands,
            "expected_activity": self.expected_activity,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


ApprovalCallback = Callable[[NmapApprovalRequest], bool]


def validate_nmap_ports(ports: str, *, profile: str) -> str:
    """Validate an Nmap port specification such as '22,80,443' or '1-1024'."""
    if profile == "ping":
        raise ValueError("Port specification cannot be used with the 'ping' profile.")
    if not isinstance(ports, str):
        raise ValueError("Ports specification must be a string.")
    cleaned = ports.strip()
    if not cleaned or cleaned != ports or not _PORTS_SPEC_RE.match(cleaned):
        raise ValueError(f"Invalid ports specification: {ports!r}")

    segments = cleaned.split(",")
    if len(segments) > _MAX_PORT_SEGMENTS:
        raise ValueError(f"Too many port segments (max {_MAX_PORT_SEGMENTS}).")

    for seg in segments:
        if "-" in seg:
            start_s, end_s = seg.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535 and start_p <= end_p):
                raise ValueError(f"Invalid port range: {seg!r}")
        else:
            port = int(seg)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port number: {port}")

    return cleaned


def validate_nmap_timing(timing: int) -> int:
    """Validate Nmap timing template (-T0..-T4; blocks insane -T5)."""
    if isinstance(timing, bool) or not isinstance(timing, int):
        raise ValueError("Timing template must be an integer between 0 and 4.")
    if not (_MIN_TIMING <= timing <= _MAX_TIMING):
        raise ValueError(
            f"Timing template must be between {_MIN_TIMING} and {_MAX_TIMING} (-T5 is disallowed)."
        )
    return timing


def _validate_nmap_executable(executable: str) -> str:
    """Validate that the Nmap executable path is absolute, traversal-free, and named nmap."""
    if not isinstance(executable, str) or not executable or executable.strip() != executable:
        raise ValueError("Invalid Nmap executable path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in executable):
        raise ValueError("Nmap executable path contains invalid control characters.")
    if not os.path.isabs(executable):
        raise ValueError("Nmap executable path must be absolute.")
    if ".." in Path(executable).parts or os.path.basename(executable) != "nmap":
        raise ValueError("Nmap executable path must point directly to an 'nmap' binary.")
    if os.path.exists(executable) and (not os.path.isfile(executable) or not os.access(executable, os.X_OK)):
        raise FileNotFoundError(f"Nmap executable is not an executable regular file: {executable}")
    return executable


def _build_family_command(
    executable: str,
    pinned_targets: Sequence[str],
    *,
    has_ipv6: bool,
    profile: str = "quick",
    ports: str | None = None,
    timing: int | None = None,
) -> list[str]:
    """Build a strictly allowlisted Nmap argument array targeting pinned addresses."""
    executable = _validate_nmap_executable(executable)
    if profile not in NMAP_PROFILES:
        allowed = ", ".join(sorted(NMAP_PROFILES))
        raise ValueError(f"Unsupported Nmap profile {profile!r}; allowed: {allowed}.")

    cmd: list[str] = [executable, "-n", *NMAP_PROFILES[profile]]

    if ports is not None:
        validated_ports = validate_nmap_ports(ports, profile=profile)
        cmd.extend(["-p", validated_ports])

    if timing is not None:
        validated_timing = validate_nmap_timing(timing)
        cmd.append(f"-T{validated_timing}")

    if has_ipv6:
        cmd.append("-6")

    cmd.extend(["-oX", "-", "--", *pinned_targets])
    return cmd


def build_nmap_commands(
    executable: str,
    validated_target: ValidatedTarget,
    *,
    profile: str = "quick",
    ports: str | None = None,
    timing: int | None = None,
) -> list[list[str]]:
    """Build one numeric-target Nmap command per validated address family."""
    grouped: dict[int, list[str]] = {4: [], 6: []}
    for target in validated_target.pinned_targets:
        try:
            family = ipaddress.ip_network(target, strict=False).version
        except ValueError:
            family = ipaddress.ip_address(target).version
        grouped[family].append(target)

    commands: list[list[str]] = []
    for family in (4, 6):
        targets = grouped[family]
        if targets:
            commands.append(
                _build_family_command(
                    executable,
                    targets,
                    has_ipv6=(family == 6),
                    profile=profile,
                    ports=ports,
                    timing=timing,
                )
            )
    return commands


def build_nmap_command(
    executable: str,
    validated_target: ValidatedTarget,
    *,
    profile: str = "quick",
    ports: str | None = None,
    timing: int | None = None,
) -> list[str]:
    """Build a single-family command; use build_nmap_commands for dual-stack targets."""
    commands = build_nmap_commands(
        executable,
        validated_target,
        profile=profile,
        ports=ports,
        timing=timing,
    )
    if len(commands) != 1:
        raise ValueError("Dual-stack targets require build_nmap_commands().")
    return commands[0]


def run_nmap_scan(
    target: str,
    *,
    profile: str = "quick",
    ports: str | None = None,
    timing: int | None = None,
    timeout: float = 60.0,
    max_output_bytes: int = 2_000_000,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    approval_callback: ApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run an approved Nmap request after validating and approving its scope.

    ``approval_callback`` is a trusted authorization delegate: it must return
    true only after the exact request has been authorized. The CLI supplies an
    explicit human confirmation callback; future orchestration must connect its
    actual approval service rather than treating this callback as policy.
    """
    ensure_process_tree_support()
    lookup = shutil.which if which_fn is None else which_fn
    executable = lookup("nmap")
    if not executable:
        raise FileNotFoundError("Nmap executable not found in PATH.")
    executable = _validate_nmap_executable(executable)

    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching --scope is required for every Nmap scan.")

    validated = validate_scan_target(
        target,
        allow_private=allow_private,
        allowed_scopes=scope_snapshot,
        resolver_fn=resolver_fn,
    )

    if isinstance(timeout, bool) or not (1.0 <= float(timeout) <= 300.0):
        raise ValueError("Timeout must be between 1 and 300 seconds.")
    if isinstance(max_output_bytes, bool) or not (1024 <= int(max_output_bytes) <= 10_000_000):
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")

    validated_ports = validate_nmap_ports(ports, profile=profile) if ports is not None else None
    validated_timing = validate_nmap_timing(timing) if timing is not None else None

    commands = build_nmap_commands(
        executable,
        validated,
        profile=profile,
        ports=validated_ports,
        timing=validated_timing,
    )

    request = NmapApprovalRequest(
        target=validated.raw_target,
        allowed_scopes=scope_snapshot,
        allow_private=allow_private,
        resolved_ips=validated.resolved_ips,
        pinned_targets=validated.pinned_targets,
        profile=profile,
        ports=validated_ports,
        timing=validated_timing,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        commands=tuple(tuple(command) for command in commands),
    )

    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError("Nmap scan cancelled before approval or process launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError("Nmap scan cancelled: explicit approval of this exact request is required.")

    # Re-verify DNS immediately prior to process launch to stop mid-approval rebinding.
    verify_pinned_target(
        validated,
        allow_private=allow_private,
        allowed_scopes=scope_snapshot,
        resolver_fn=resolver_fn,
    )

    request_digest = request.fingerprint()
    deadline = time.monotonic() + float(timeout)
    total_output = 0
    parsed_scans: list[dict[str, Any]] = []
    raw_outputs: list[bytes] = []
    for index, command in enumerate(commands):
        if cancellation_event is not None and cancellation_event.is_set():
            exc = ScanCancelledError("Nmap scan cancelled before the next address-family process launch.")
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_nmap_scans(parsed_scans))
            raise exc
        remaining_time = deadline - time.monotonic()
        if remaining_time < 0.01:
            exc = ScanTimeoutError(f"Nmap scan exceeded total timeout of {timeout}s.")
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_nmap_scans(parsed_scans))
            raise exc
        remaining_output = int(max_output_bytes) - total_output
        if remaining_output < 1024:
            exc = OutputLimitExceededError(
                f"Nmap output reached limit ({max_output_bytes} bytes).",
                captured_bytes=total_output,
            )
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_nmap_scans(parsed_scans))
            raise exc
        command_approval = _issue_execution_approval(
            command,
            timeout=remaining_time,
            max_output_bytes=remaining_output,
            context_digest=request_digest,
            allow_subsecond=True,
        )
        try:
            result = run_tool_command(
                command,
                timeout=remaining_time,
                max_output_bytes=remaining_output,
                approval=command_approval,
                approval_context_digest=request_digest,
                cancellation_event=cancellation_event,
            )
        except Exception as exc:
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_nmap_scans(parsed_scans))
            raise
        if result.returncode != 0:
            err_text = result.stderr.decode("utf-8", errors="replace").strip()
            exc = RuntimeError(f"Nmap exited with code {result.returncode}: {err_text or 'scan failed'}")
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_nmap_scans(parsed_scans))
            raise exc
        total_output += len(result.stdout) + len(result.stderr)
        raw_outputs.append(result.stdout)
        try:
            parsed_scans.append(parse_nmap_xml(result.stdout, max_bytes=remaining_output))
        except Exception as exc:
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_nmap_scans(parsed_scans))
            raise

    parsed = _merge_nmap_scans(parsed_scans)
    return {
        "tool": "nmap",
        "target": validated.raw_target,
        "resolved_ips": list(validated.resolved_ips),
        "pinned_targets": list(validated.pinned_targets),
        "profile": profile,
        "ports": validated_ports,
        "timing": validated_timing,
        "command": commands[0] if len(commands) == 1 else None,
        "commands": commands,
        "returncode": result.returncode,
        "scan": parsed,
        "provenance": {
            "evidence_id": str(uuid.uuid4()),
            "source_integration": "nmap_adapter",
            "source_tool": "nmap",
            "collection_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "request_digest": request_digest,
            "source_output_sha256": hashlib.sha256(b"\n".join(raw_outputs)).hexdigest(),
            "command_outputs_sha256": [hashlib.sha256(raw).hexdigest() for raw in raw_outputs],
            "collection_status": "completed",
            "validation_status": "validated_against_approved_scope_and_dtd_guard",
            "immutable_storage": False,
        },
    }


def _merge_nmap_scans(scans: list[dict[str, Any]]) -> dict[str, Any]:
    if len(scans) == 1:
        return scans[0]
    merged = dict(scans[0])
    merged["hosts"] = [host for scan in scans for host in scan["hosts"]]
    merged["summary"] = {
        key: sum(scan["summary"][key] for scan in scans)
        for key in ("hosts_up", "hosts_down", "hosts_total")
    }
    merged["end_time"] = scans[-1].get("end_time")
    merged["elapsed"] = str(sum(float(scan.get("elapsed") or 0) for scan in scans))
    merged["args"] = " | ".join(str(scan.get("args") or "") for scan in scans)
    return merged


__all__ = [
    "ApprovalCallback",
    "NMAP_PROFILES",
    "NmapApprovalRequest",
    "build_nmap_command",
    "build_nmap_commands",
    "run_nmap_scan",
    "validate_nmap_ports",
    "validate_nmap_timing",
]
