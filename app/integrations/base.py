"""Shared metadata, executable validation, version checks, and provenance helpers."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import threading
from typing import Any
import uuid

from app.integrations.safety import (
    ApprovalRequiredError,
    _issue_execution_approval,
    run_tool_command,
)

_SAFE_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+._A-Za-z0-9]*)?")


@dataclass(frozen=True, slots=True)
class IntegrationMetadata:
    """Immutable metadata describing a CryptoHunter external tool integration."""

    tool_name: str
    display_name: str
    category: str
    executable: str
    integration_module: str
    supports_version: bool = True
    execution_mode: str = "subprocess"


def validate_optional_safe_text(
    value: str | None,
    *,
    field_name: str,
    max_len: int = 256,
) -> str | None:
    """Validate optional short identifiers against length and control characters."""
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > max_len or value.strip() != value:
        raise ValueError(f"{field_name} must be 1..{max_len} non-whitespace-padded characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} contains invalid control characters.")
    return value


def validate_trusted_executable(executable: str, expected_names: Sequence[str]) -> str:
    """Validate that an executable path is absolute, traversal-free, and matches expected names."""
    if not isinstance(executable, str) or not executable or executable.strip() != executable:
        raise ValueError("Executable path must be a non-empty string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in executable):
        raise ValueError("Executable path contains invalid control characters.")
    if not os.path.isabs(executable):
        raise ValueError("Executable path must be absolute.")
    if ".." in Path(executable).parts:
        raise ValueError("Executable path cannot contain traversal segments.")
    if os.path.basename(executable) not in expected_names:
        raise ValueError(f"Unexpected executable basename {os.path.basename(executable)!r}.")
    if os.path.exists(executable) and (not os.path.isfile(executable) or not os.access(executable, os.X_OK)):
        raise FileNotFoundError(f"Executable is not an executable regular file: {executable}")
    return executable


def build_provenance(
    *,
    source_tool: str,
    source_integration: str,
    raw_outputs: Sequence[bytes],
    request_digest: str | None = None,
    engagement_id: str | None = None,
    collection_status: str = "completed",
    validation_status: str = "validated_against_approved_scope",
) -> dict[str, Any]:
    """Build standardized, non-immutable evidence provenance metadata."""
    validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=256)
    combined = b"\n".join(raw_outputs)
    return {
        "evidence_id": str(uuid.uuid4()),
        "engagement_id": engagement_id,
        "source_integration": source_integration,
        "source_tool": source_tool,
        "collection_timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "request_digest": request_digest,
        "source_output_sha256": hashlib.sha256(combined).hexdigest(),
        "command_outputs_sha256": [hashlib.sha256(raw).hexdigest() for raw in raw_outputs],
        "collection_status": collection_status,
        "validation_status": validation_status,
        "immutable_storage": False,
    }


def detect_cli_tool_version(
    executable: str,
    *,
    expected_names: Sequence[str],
    version_args: Sequence[str] = ("--version",),
    approval_callback: Callable[[list[str]], bool] | None = None,
    timeout: float = 5.0,
    max_output_bytes: int = 8192,
    cancellation_event: threading.Event | None = None,
) -> str:
    """Safely detect a tool's version via safety.run_tool_command after explicit approval."""
    validated_exe = validate_trusted_executable(executable, expected_names)
    cmd = [validated_exe, *version_args]
    if approval_callback is None or approval_callback(list(cmd)) is not True:
        raise ApprovalRequiredError("Version probe cancelled: explicit approval is required.")
    digest = hashlib.sha256("\0".join(cmd).encode("utf-8")).hexdigest()
    approval = _issue_execution_approval(
        cmd,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        context_digest=digest,
    )
    result = run_tool_command(
        cmd,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        approval=approval,
        approval_context_digest=digest,
        cancellation_event=cancellation_event,
    )
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Version probe exited with code {result.returncode}: {err or 'failed'}")
    combined = (result.stdout + b"\n" + result.stderr).decode("utf-8", errors="strict")
    match = _SAFE_VERSION_RE.search(combined)
    if match is None:
        raise ValueError("Unable to parse tool version from output.")
    return match.group(0)


__all__ = [
    "IntegrationMetadata",
    "build_provenance",
    "detect_cli_tool_version",
    "validate_optional_safe_text",
    "validate_trusted_executable",
]
