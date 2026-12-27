"""Batch 4 controlled authentication auditing: Hydra, John the Ripper, and Hashcat."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
import json
import re
import shutil
import threading
from typing import Any

from app.attacks.hash_attacks import identify_hash
from app.integrations.base import (
    IntegrationMetadata,
    build_provenance,
    detect_cli_tool_version,
    validate_optional_safe_text,
    validate_trusted_executable,
)
from app.integrations.discovery import WhichLookup
from app.integrations.safety import (
    ApprovalRequiredError,
    ResolverFn,
    ScanCancelledError,
    _issue_execution_approval,
    ensure_process_tree_support,
    run_tool_command,
    validate_scan_target,
    verify_pinned_target,
)
from app.integrations.scope import validate_local_input_file
from app.integrations.web_enum import _decode_strict_text

HYDRA_METADATA = IntegrationMetadata("hydra", "Hydra", "auth_audit", "hydra", "app.integrations.auth_audit")
JOHN_METADATA = IntegrationMetadata("john", "John the Ripper", "auth_audit", "john", "app.integrations.auth_audit")
HASHCAT_METADATA = IntegrationMetadata("hashcat", "Hashcat", "auth_audit", "hashcat", "app.integrations.auth_audit")

HYDRA_ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"ssh", "ftp", "http-get", "http-post-form"})
_JOHN_FORMAT_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
_HYDRA_FOUND_RE = re.compile(
    r"^\[([0-9]{1,5})\]\[([A-Za-z0-9-]+)\]\s+host:\s*([^\s]+)\s+login:\s*([^\s]+)\s+password:\s*(.+)$"
)
_MAX_OUTPUT_BYTES = 2_000_000
_MAX_HASH_FILE_BYTES = 2_000_000
_MAX_HYDRA_WORDLIST_BYTES = 1_000_000
_MAX_LOCAL_WORDLIST_BYTES = 10_000_000


@dataclass(frozen=True, slots=True)
class AuthAuditApprovalRequest:
    """Explicit controlled authentication audit request requiring human approval."""

    tool_name: str
    target_or_hash_file: str
    allowed_scopes: tuple[str, ...]
    allow_private: bool
    engagement_id: str | None
    resolved_ips: tuple[str, ...]
    wordlist_path: str
    timeout: float
    max_output_bytes: int
    command: tuple[str, ...]

    @property
    def expected_activity(self) -> str:
        return f"Controlled bounded {self.tool_name} authentication audit; secrets redacted in output"

    def fingerprint(self) -> str:
        payload = {
            "tool_name": self.tool_name,
            "target_or_hash_file": self.target_or_hash_file,
            "allowed_scopes": self.allowed_scopes,
            "allow_private": self.allow_private,
            "engagement_id": self.engagement_id,
            "resolved_ips": self.resolved_ips,
            "wordlist_path": self.wordlist_path,
            "timeout": self.timeout,
            "max_output_bytes": self.max_output_bytes,
            "command": self.command,
            "expected_activity": self.expected_activity,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


AuthAuditApprovalCallback = Callable[[AuthAuditApprovalRequest], bool]


def identify_audit_hash_format(sample_hash: str) -> dict[str, Any]:
    """Identify likely hash formats using CryptoHunter's hash_attacks module."""
    if not isinstance(sample_hash, str) or not sample_hash.strip() or len(sample_hash) > 512:
        raise ValueError("sample_hash must be a non-empty string of at most 512 characters.")
    if any(ord(c) < 32 or ord(c) == 127 for c in sample_hash):
        raise ValueError("sample_hash contains invalid control characters.")
    stripped = sample_hash.strip()
    return {
        "hash_length": len(stripped),
        "possible_types": identify_hash(stripped),
    }


def parse_hydra_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse Hydra findings while redacting recovered plaintext credentials."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="Hydra")
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = _HYDRA_FOUND_RE.match(line.strip())
        if m:
            port_s, service, host, login, secret = m.groups()
            findings.append({
                "host": host,
                "port": int(port_s),
                "service": service,
                "login": login,
                "secret_redacted": True,
                "secret_length": len(secret),
            })
    return {"tool": "hydra", "findings": findings, "summary": {"matches": len(findings)}}


def parse_john_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse John the Ripper output while redacting cracked passwords."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="John")
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("Loaded ", "Press ", "Warning:", "Use the ")):
            continue
        if ":" in s and not s.endswith(":"):
            account, secret = s.split(":", 1)
            findings.append({
                "account": account,
                "secret_redacted": True,
                "secret_length": len(secret),
            })
    return {"tool": "john", "findings": findings, "summary": {"cracked": len(findings)}}


def parse_hashcat_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse Hashcat output while redacting recovered secret values."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="Hashcat")
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("STATUS", "Session", "Hash.", "Recovered", "Speed", "Progress")):
            continue
        if ":" in s:
            digest_part, secret = s.rsplit(":", 1)
            if digest_part and secret:
                findings.append({
                    "hash_prefix": digest_part[:16],
                    "secret_redacted": True,
                    "secret_length": len(secret),
                })
    return {"tool": "hashcat", "findings": findings, "summary": {"cracked": len(findings)}}


def detect_auth_tool_version(
    metadata: IntegrationMetadata,
    *,
    version_args: Sequence[str] = ("--version",),
    which_fn: WhichLookup | None = None,
    approval_callback: Callable[[list[str]], bool] | None = None,
    timeout: float = 5.0,
) -> str:
    """Safely detect an installed authentication auditing tool's version."""
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(metadata.executable)
    if not exe:
        raise FileNotFoundError(f"{metadata.display_name} executable not found in PATH.")
    return detect_cli_tool_version(
        exe,
        expected_names=(metadata.executable,),
        version_args=version_args,
        approval_callback=approval_callback,
        timeout=timeout,
    )


def run_hydra_audit(
    target: str,
    *,
    protocol: str = "ssh",
    port: int = 22,
    username: str,
    wordlist_path: str,
    tasks: int = 2,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: AuthAuditApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run a tightly bounded, scope-validated Hydra lab authentication audit (single user, <=4 tasks)."""
    ensure_process_tree_support()
    if protocol not in HYDRA_ALLOWED_PROTOCOLS:
        raise ValueError(f"Unsupported Hydra protocol {protocol!r}; allowed: {sorted(HYDRA_ALLOWED_PROTOCOLS)}.")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Hydra port must be between 1 and 65535.")
    if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
        raise ValueError("Hydra requires a single safe username (1..64 safe characters); spraying is disallowed.")
    if isinstance(tasks, bool) or not isinstance(tasks, int) or not 1 <= tasks <= 4:
        raise ValueError("Hydra tasks must be between 1 and 4.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1.0 <= float(timeout) <= 300.0:
        raise ValueError("timeout must be between 1.0 and 300.0 seconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1024 <= max_output_bytes <= 10_000_000:
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")

    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching scope is required for Hydra.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(HYDRA_METADATA.executable)
    if not exe:
        raise FileNotFoundError("Hydra executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (HYDRA_METADATA.executable,))
    clean_wl = validate_local_input_file(wordlist_path, field_name="wordlist_path", max_bytes=_MAX_HYDRA_WORDLIST_BYTES)
    validated_target = validate_scan_target(target, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
    pinned_ip = validated_target.pinned_targets[0]

    cmd = [
        validated_exe,
        "-l",
        username,
        "-P",
        clean_wl,
        "-s",
        str(port),
        "-t",
        str(tasks),
        "-W",
        "1",
        "-f",
        "-I",
        pinned_ip,
        protocol,
    ]
    request = AuthAuditApprovalRequest(
        tool_name="hydra",
        target_or_hash_file=validated_target.raw_target,
        allowed_scopes=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        resolved_ips=validated_target.resolved_ips,
        wordlist_path=clean_wl,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        command=tuple(cmd),
    )
    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError("Hydra audit cancelled before approval or launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError("Hydra audit cancelled: explicit approval is required.")

    verify_pinned_target(validated_target, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
    digest = request.fingerprint()
    approval = _issue_execution_approval(cmd, timeout=float(timeout), max_output_bytes=int(max_output_bytes), context_digest=digest)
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
        raise RuntimeError(f"Hydra exited with code {result.returncode}: {err or 'failed'}")
    parsed = parse_hydra_output(result.stdout, max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES))
    return {
        "tool": "hydra",
        "target": validated_target.raw_target,
        "resolved_ips": list(validated_target.resolved_ips),
        "command": cmd,
        "returncode": result.returncode,
        "audit": parsed,
        "provenance": build_provenance(
            source_tool="hydra",
            source_integration="auth_audit",
            raw_outputs=[b"[redacted-auth-output]"],
            request_digest=digest,
            engagement_id=clean_engagement,
            collection_status="completed",
            validation_status="validated_controlled_lab_audit",
        ),
    }


def run_john_audit(
    hash_file: str,
    *,
    wordlist_path: str,
    hash_format: str | None = None,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    engagement_id: str | None = None,
    approval_callback: AuthAuditApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run a local bounded John the Ripper audit on an explicit hash file."""
    ensure_process_tree_support()
    if hash_format is not None and (not isinstance(hash_format, str) or not _JOHN_FORMAT_RE.fullmatch(hash_format)):
        raise ValueError("Invalid John hash_format identifier.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1.0 <= float(timeout) <= 300.0:
        raise ValueError("timeout must be between 1.0 and 300.0 seconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1024 <= max_output_bytes <= 10_000_000:
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")

    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(JOHN_METADATA.executable)
    if not exe:
        raise FileNotFoundError("John executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (JOHN_METADATA.executable,))
    clean_hf = validate_local_input_file(hash_file, field_name="hash_file", max_bytes=_MAX_HASH_FILE_BYTES)
    clean_wl = validate_local_input_file(wordlist_path, field_name="wordlist_path", max_bytes=_MAX_LOCAL_WORDLIST_BYTES)

    cmd = [validated_exe, f"--wordlist={clean_wl}", f"--max-run-time={int(timeout)}"]
    if hash_format is not None:
        cmd.append(f"--format={hash_format}")
    cmd.extend(["--", clean_hf])

    request = AuthAuditApprovalRequest(
        tool_name="john",
        target_or_hash_file=clean_hf,
        allowed_scopes=("local-file",),
        allow_private=True,
        engagement_id=clean_engagement,
        resolved_ips=(),
        wordlist_path=clean_wl,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        command=tuple(cmd),
    )
    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError("John audit cancelled before approval or launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError("John audit cancelled: explicit approval is required.")

    digest = request.fingerprint()
    approval = _issue_execution_approval(cmd, timeout=float(timeout), max_output_bytes=int(max_output_bytes), context_digest=digest)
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
        raise RuntimeError(f"John exited with code {result.returncode}: {err or 'failed'}")
    parsed = parse_john_output(result.stdout, max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES))
    return {
        "tool": "john",
        "hash_file": clean_hf,
        "command": cmd,
        "returncode": result.returncode,
        "audit": parsed,
        "provenance": build_provenance(
            source_tool="john",
            source_integration="auth_audit",
            raw_outputs=[b"[redacted-auth-output]"],
            request_digest=digest,
            engagement_id=clean_engagement,
            collection_status="completed",
            validation_status="validated_local_hash_audit",
        ),
    }


def run_hashcat_audit(
    hash_file: str,
    *,
    hash_mode: int,
    wordlist_path: str,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    engagement_id: str | None = None,
    approval_callback: AuthAuditApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run a local bounded Hashcat dictionary audit with potfile disabled (--potfile-disable)."""
    ensure_process_tree_support()
    if isinstance(hash_mode, bool) or not isinstance(hash_mode, int) or not 0 <= hash_mode <= 99999:
        raise ValueError("Hashcat hash_mode must be an integer between 0 and 99999.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1.0 <= float(timeout) <= 300.0:
        raise ValueError("timeout must be between 1.0 and 300.0 seconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1024 <= max_output_bytes <= 10_000_000:
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")

    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(HASHCAT_METADATA.executable)
    if not exe:
        raise FileNotFoundError("Hashcat executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (HASHCAT_METADATA.executable,))
    clean_hf = validate_local_input_file(hash_file, field_name="hash_file", max_bytes=_MAX_HASH_FILE_BYTES)
    clean_wl = validate_local_input_file(wordlist_path, field_name="wordlist_path", max_bytes=_MAX_LOCAL_WORDLIST_BYTES)

    cmd = [
        validated_exe,
        "-m",
        str(hash_mode),
        "-a",
        "0",
        "--potfile-disable",
        f"--runtime={int(timeout)}",
        "--quiet",
        clean_hf,
        clean_wl,
    ]
    request = AuthAuditApprovalRequest(
        tool_name="hashcat",
        target_or_hash_file=clean_hf,
        allowed_scopes=("local-file",),
        allow_private=True,
        engagement_id=clean_engagement,
        resolved_ips=(),
        wordlist_path=clean_wl,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        command=tuple(cmd),
    )
    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError("Hashcat audit cancelled before approval or launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError("Hashcat audit cancelled: explicit approval is required.")

    digest = request.fingerprint()
    approval = _issue_execution_approval(cmd, timeout=float(timeout), max_output_bytes=int(max_output_bytes), context_digest=digest)
    result = run_tool_command(
        cmd,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        approval=approval,
        approval_context_digest=digest,
        cancellation_event=cancellation_event,
    )
    # Hashcat returns 0 (cracked) or 1 (exhausted without error); >=2 indicates error.
    if result.returncode not in (0, 1):
        err = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Hashcat exited with code {result.returncode}: {err or 'failed'}")
    parsed = parse_hashcat_output(result.stdout, max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES)) if result.stdout.strip() else {"tool": "hashcat", "findings": [], "summary": {"cracked": 0}}
    return {
        "tool": "hashcat",
        "hash_file": clean_hf,
        "hash_mode": hash_mode,
        "command": cmd,
        "returncode": result.returncode,
        "audit": parsed,
        "provenance": build_provenance(
            source_tool="hashcat",
            source_integration="auth_audit",
            raw_outputs=[b"[redacted-auth-output]"],
            request_digest=digest,
            engagement_id=clean_engagement,
            collection_status="completed",
            validation_status="validated_local_hash_audit",
        ),
    }


__all__ = [
    "AuthAuditApprovalCallback",
    "AuthAuditApprovalRequest",
    "HASHCAT_METADATA",
    "HYDRA_ALLOWED_PROTOCOLS",
    "HYDRA_METADATA",
    "JOHN_METADATA",
    "detect_auth_tool_version",
    "identify_audit_hash_format",
    "parse_hashcat_output",
    "parse_hydra_output",
    "parse_john_output",
    "run_hashcat_audit",
    "run_hydra_audit",
    "run_john_audit",
]
