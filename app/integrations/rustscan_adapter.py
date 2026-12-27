"""Safe RustScan adapter with scope, approval, DNS-pinning, and greppable-only guards."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import re
import shutil
import threading
import time
from typing import Any

from app.integrations.base import (
    IntegrationMetadata,
    build_provenance,
    detect_cli_tool_version,
    validate_optional_safe_text,
    validate_trusted_executable,
)
from app.integrations.discovery import WhichLookup
from app.integrations.rustscan_parser import parse_rustscan_output
from app.integrations.safety import (
    ApprovalRequiredError,
    OutputLimitExceededError,
    ResolverFn,
    ScanCancelledError,
    ScanTimeoutError,
    ValidatedTarget,
    _issue_execution_approval,
    ensure_process_tree_support,
    run_tool_command,
    validate_scan_target,
    verify_pinned_target,
)

RUSTSCAN_METADATA = IntegrationMetadata(
    tool_name="rustscan",
    display_name="RustScan",
    category="network_recon",
    executable="rustscan",
    integration_module="app.integrations.rustscan_adapter",
    supports_version=True,
    execution_mode="subprocess",
)

_PORTS_SPEC_RE = re.compile(r"^[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*$")
_MAX_PORT_SEGMENTS = 64
_MAX_PORTS_COUNT = 1024
_DEFAULT_BATCH_SIZE = 500
_MAX_BATCH_SIZE = 1000
_DEFAULT_SCAN_TIMEOUT_MS = 1500
_MIN_SCAN_TIMEOUT_MS = 100
_MAX_SCAN_TIMEOUT_MS = 5000
_DEFAULT_TRIES = 1
_MAX_TRIES = 3


@dataclass(frozen=True, slots=True)
class RustScanApprovalRequest:
    """Explicit RustScan details presented before execution."""

    target: str
    allowed_scopes: tuple[str, ...]
    allow_private: bool
    engagement_id: str | None
    resolved_ips: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    ports: str | None
    batch_size: int
    scan_timeout_ms: int
    tries: int
    timeout: float
    max_output_bytes: int
    commands: tuple[tuple[str, ...], ...]

    @property
    def expected_activity(self) -> str:
        return "Bounded TCP port discovery using RustScan --greppable (-g); Nmap chaining disabled"

    def fingerprint(self) -> str:
        payload = {
            "target": self.target,
            "allowed_scopes": self.allowed_scopes,
            "allow_private": self.allow_private,
            "engagement_id": self.engagement_id,
            "resolved_ips": self.resolved_ips,
            "pinned_targets": self.pinned_targets,
            "ports": self.ports,
            "batch_size": self.batch_size,
            "scan_timeout_ms": self.scan_timeout_ms,
            "tries": self.tries,
            "timeout": self.timeout,
            "max_output_bytes": self.max_output_bytes,
            "commands": self.commands,
            "expected_activity": self.expected_activity,
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


RustScanApprovalCallback = Callable[[RustScanApprovalRequest], bool]


def validate_rustscan_ports(ports: str) -> str:
    """Validate bounded explicit RustScan TCP port list or non-overlapping ranges."""
    if not isinstance(ports, str):
        raise ValueError("Ports specification must be a string.")
    cleaned = ports.strip()
    if not cleaned or cleaned != ports or not _PORTS_SPEC_RE.match(cleaned):
        raise ValueError(f"Invalid ports specification: {ports!r}")
    segments = cleaned.split(",")
    if len(segments) > _MAX_PORT_SEGMENTS:
        raise ValueError(f"Too many port segments (max {_MAX_PORT_SEGMENTS}).")

    ranges: list[tuple[int, int]] = []
    total_ports = 0
    for seg in segments:
        if "-" in seg:
            start_s, end_s = seg.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
        else:
            start_p = end_p = int(seg)
        if not (1 <= start_p <= end_p <= 65535):
            raise ValueError(f"Invalid port or range: {seg!r}")
        total_ports += (end_p - start_p + 1)
        ranges.append((start_p, end_p))
    if total_ports > _MAX_PORTS_COUNT:
        raise ValueError(f"Port count ({total_ports}) exceeds maximum ({_MAX_PORTS_COUNT}).")
    ordered = sorted(ranges)
    if any(cur[0] <= prev[1] for prev, cur in zip(ordered, ordered[1:])):
        raise ValueError("Port selections cannot overlap or duplicate ports.")
    return cleaned


def _validate_runtime_bounds(
    *,
    batch_size: int,
    scan_timeout_ms: int,
    tries: int,
    timeout: float,
    max_output_bytes: int,
) -> tuple[int, int, int, float, int]:
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= _MAX_BATCH_SIZE:
        raise ValueError(f"batch_size must be an integer between 1 and {_MAX_BATCH_SIZE}.")
    if (
        isinstance(scan_timeout_ms, bool)
        or not isinstance(scan_timeout_ms, int)
        or not _MIN_SCAN_TIMEOUT_MS <= scan_timeout_ms <= _MAX_SCAN_TIMEOUT_MS
    ):
        raise ValueError(f"scan_timeout_ms must be an integer between {_MIN_SCAN_TIMEOUT_MS} and {_MAX_SCAN_TIMEOUT_MS}.")
    if isinstance(tries, bool) or not isinstance(tries, int) or not 1 <= tries <= _MAX_TRIES:
        raise ValueError(f"tries must be an integer between 1 and {_MAX_TRIES}.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1.0 <= float(timeout) <= 300.0:
        raise ValueError("Timeout must be between 1 and 300 seconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1024 <= max_output_bytes <= 10_000_000:
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")
    return batch_size, scan_timeout_ms, tries, float(timeout), max_output_bytes


def build_rustscan_commands(
    executable: str,
    validated_target: ValidatedTarget,
    *,
    ports: str | None = None,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    scan_timeout_ms: int = _DEFAULT_SCAN_TIMEOUT_MS,
    tries: int = _DEFAULT_TRIES,
) -> list[list[str]]:
    """Build strictly allowlisted --greppable RustScan command arrays per address family."""
    validated_exe = validate_trusted_executable(executable, ("rustscan",))
    _validate_runtime_bounds(
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
        timeout=30.0,
        max_output_bytes=2_000_000,
    )
    validated_ports = validate_rustscan_ports(ports) if ports is not None else None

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
        if not targets:
            continue
        cmd = [
            validated_exe,
            "--greppable",
            "-a",
            ",".join(targets),
            "-b",
            str(batch_size),
            "-t",
            str(scan_timeout_ms),
            "--tries",
            str(tries),
        ]
        if validated_ports is not None:
            cmd.extend(["-p", validated_ports])
        commands.append(cmd)
    return commands


def build_rustscan_command(
    executable: str,
    validated_target: ValidatedTarget,
    *,
    ports: str | None = None,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    scan_timeout_ms: int = _DEFAULT_SCAN_TIMEOUT_MS,
    tries: int = _DEFAULT_TRIES,
) -> list[str]:
    """Build a single-family RustScan command; dual-stack targets require build_rustscan_commands()."""
    commands = build_rustscan_commands(
        executable,
        validated_target,
        ports=ports,
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
    )
    if len(commands) != 1:
        raise ValueError("Dual-stack targets require build_rustscan_commands().")
    return commands[0]


def detect_rustscan_version(
    *,
    which_fn: WhichLookup | None = None,
    approval_callback: Callable[[list[str]], bool] | None = None,
    timeout: float = 5.0,
    cancellation_event: threading.Event | None = None,
) -> str:
    """Detect installed RustScan version safely with explicit approval."""
    lookup = shutil.which if which_fn is None else which_fn
    executable = lookup("rustscan")
    if not executable:
        raise FileNotFoundError("RustScan executable not found in PATH.")
    return detect_cli_tool_version(
        executable,
        expected_names=("rustscan",),
        version_args=("--version",),
        approval_callback=approval_callback,
        timeout=timeout,
        cancellation_event=cancellation_event,
    )


def _prepare_rustscan_context(
    target: str,
    *,
    ports: str | None = None,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    scan_timeout_ms: int = _DEFAULT_SCAN_TIMEOUT_MS,
    tries: int = _DEFAULT_TRIES,
    timeout: float = 30.0,
    max_output_bytes: int = 2_000_000,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
) -> tuple[ValidatedTarget, tuple[str, ...], RustScanApprovalRequest]:
    lookup = shutil.which if which_fn is None else which_fn
    executable = lookup("rustscan")
    if not executable:
        raise FileNotFoundError("RustScan executable not found in PATH.")
    validated_exe = validate_trusted_executable(executable, ("rustscan",))

    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching --scope is required for every RustScan scan.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=256)
    _validate_runtime_bounds(
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
    )
    validated_ports = validate_rustscan_ports(ports) if ports is not None else None
    validated = validate_scan_target(
        target,
        allow_private=allow_private,
        allowed_scopes=scope_snapshot,
        resolver_fn=resolver_fn,
    )
    commands = build_rustscan_commands(
        validated_exe,
        validated,
        ports=validated_ports,
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
    )
    request = RustScanApprovalRequest(
        target=validated.raw_target,
        allowed_scopes=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        resolved_ips=validated.resolved_ips,
        pinned_targets=validated.pinned_targets,
        ports=validated_ports,
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        commands=tuple(tuple(cmd) for cmd in commands),
    )
    return validated, scope_snapshot, request


def build_rustscan_plan(
    target: str,
    *,
    ports: str | None = None,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    scan_timeout_ms: int = _DEFAULT_SCAN_TIMEOUT_MS,
    tries: int = _DEFAULT_TRIES,
    timeout: float = 30.0,
    max_output_bytes: int = 2_000_000,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
) -> RustScanApprovalRequest:
    """Build and validate a non-executing RustScan execution plan."""
    _, _, request = _prepare_rustscan_context(
        target,
        ports=ports,
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        allow_private=allow_private,
        allowed_scopes=allowed_scopes,
        engagement_id=engagement_id,
        which_fn=which_fn,
        resolver_fn=resolver_fn,
    )
    return request


def run_rustscan_scan(
    target: str,
    *,
    ports: str | None = None,
    batch_size: int = _DEFAULT_BATCH_SIZE,
    scan_timeout_ms: int = _DEFAULT_SCAN_TIMEOUT_MS,
    tries: int = _DEFAULT_TRIES,
    timeout: float = 30.0,
    max_output_bytes: int = 2_000_000,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: RustScanApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Execute an approved, scope-validated RustScan --greppable scan."""
    ensure_process_tree_support()
    validated, scope_snapshot, request = _prepare_rustscan_context(
        target,
        ports=ports,
        batch_size=batch_size,
        scan_timeout_ms=scan_timeout_ms,
        tries=tries,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        allow_private=allow_private,
        allowed_scopes=allowed_scopes,
        engagement_id=engagement_id,
        which_fn=which_fn,
        resolver_fn=resolver_fn,
    )

    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError("RustScan scan cancelled before approval or process launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError("RustScan scan cancelled: explicit approval of this exact request is required.")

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
    commands = [list(cmd) for cmd in request.commands]
    last_rc = 0

    for index, command in enumerate(commands):
        if cancellation_event is not None and cancellation_event.is_set():
            exc = ScanCancelledError("RustScan scan cancelled before the next address-family launch.")
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_rustscan_scans(parsed_scans))
            raise exc
        remaining_time = deadline - time.monotonic()
        if remaining_time < 0.01:
            exc = ScanTimeoutError(f"RustScan scan exceeded total timeout of {timeout}s.")
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_rustscan_scans(parsed_scans))
            raise exc
        remaining_output = int(max_output_bytes) - total_output
        if remaining_output < 1024:
            exc = OutputLimitExceededError(
                f"RustScan output reached limit ({max_output_bytes} bytes).",
                captured_bytes=total_output,
            )
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_rustscan_scans(parsed_scans))
            raise exc

        approval = _issue_execution_approval(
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
                approval=approval,
                approval_context_digest=request_digest,
                cancellation_event=cancellation_event,
            )
        except Exception as exc:
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_rustscan_scans(parsed_scans))
            raise

        if result.returncode != 0:
            err_text = result.stderr.decode("utf-8", errors="replace").strip()
            exc = RuntimeError(f"RustScan exited with code {result.returncode}: {err_text or 'scan failed'}")
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_rustscan_scans(parsed_scans))
            raise exc

        last_rc = result.returncode
        total_output += len(result.stdout) + len(result.stderr)
        raw_outputs.append(result.stdout)
        try:
            parsed_scans.append(
                parse_rustscan_output(
                    result.stdout,
                    approved_addresses=validated.pinned_targets,
                    max_bytes=remaining_output,
                )
            )
        except Exception as exc:
            if parsed_scans:
                setattr(exc, "partial_scan", _merge_rustscan_scans(parsed_scans))
            raise

    merged = _merge_rustscan_scans(parsed_scans)
    return {
        "tool": "rustscan",
        "target": validated.raw_target,
        "resolved_ips": list(validated.resolved_ips),
        "pinned_targets": list(validated.pinned_targets),
        "ports": request.ports,
        "batch_size": request.batch_size,
        "scan_timeout_ms": request.scan_timeout_ms,
        "tries": request.tries,
        "command": commands[0] if len(commands) == 1 else None,
        "commands": commands,
        "returncode": last_rc,
        "scan": merged,
        "provenance": build_provenance(
            source_tool="rustscan",
            source_integration="rustscan_adapter",
            raw_outputs=raw_outputs,
            request_digest=request_digest,
            engagement_id=request.engagement_id,
            collection_status="completed",
            validation_status="validated_against_approved_scope",
        ),
    }


def _merge_rustscan_scans(scans: list[dict[str, Any]]) -> dict[str, Any]:
    if len(scans) == 1:
        return scans[0]
    hosts = [host for scan in scans for host in scan["hosts"]]
    observations = [obs for scan in scans for obs in scan["observations"]]
    return {
        "scanner": "rustscan",
        "hosts": hosts,
        "observations": observations,
        "summary": {
            "hosts_found": len(hosts),
            "unique_open_ports": len(observations),
        },
    }


__all__ = [
    "RUSTSCAN_METADATA",
    "RustScanApprovalCallback",
    "RustScanApprovalRequest",
    "build_rustscan_command",
    "build_rustscan_commands",
    "build_rustscan_plan",
    "detect_rustscan_version",
    "run_rustscan_scan",
    "validate_rustscan_ports",
]
