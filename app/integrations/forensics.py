"""Bounded, fail-closed network analysis and digital forensics integrations.

Supports TShark, Binwalk, ExifTool, YARA, and Foremost using CryptoHunter's
shared subprocess runner, input-file validation, isolated temporary directories,
original-evidence integrity checks, and SHA-256 provenance tracking.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from app.integrations.base import (
    IntegrationMetadata,
    build_provenance,
    detect_cli_tool_version,
    validate_optional_safe_text,
    validate_trusted_executable,
)
from app.integrations.safety import (
    ApprovalRequiredError,
    CommandResult,
    ScanCancelledError,
    _MAX_OUTPUT_BYTES,
    _issue_execution_approval,
    run_tool_command,
)
from app.integrations.scope import validate_local_input_file
from app.integrations.web_enum import _decode_strict_text, _reject_json_constant, _unique_json_object

TSHARK_METADATA = IntegrationMetadata(
    tool_name="tshark",
    display_name="TShark",
    category="network_analysis",
    executable="tshark",
    integration_module="app.integrations.forensics",
)
BINWALK_METADATA = IntegrationMetadata(
    tool_name="binwalk",
    display_name="Binwalk",
    category="digital_forensics",
    executable="binwalk",
    integration_module="app.integrations.forensics",
)
EXIFTOOL_METADATA = IntegrationMetadata(
    tool_name="exiftool",
    display_name="ExifTool",
    category="digital_forensics",
    executable="exiftool",
    integration_module="app.integrations.forensics",
)
YARA_METADATA = IntegrationMetadata(
    tool_name="yara",
    display_name="YARA",
    category="digital_forensics",
    executable="yara",
    integration_module="app.integrations.forensics",
)
FOREMOST_METADATA = IntegrationMetadata(
    tool_name="foremost",
    display_name="Foremost",
    category="digital_forensics",
    executable="foremost",
    integration_module="app.integrations.forensics",
)

_CAPTURE_EXTENSIONS = (".pcap", ".pcapng", ".cap")
_YARA_RULE_EXTENSIONS = (".yar", ".yara")
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_FOREMOST_TYPE_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")
_BINWALK_LINE_RE = re.compile(r"^(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+)$")
_YARA_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s+\[([^\]]+)\])?\s+(.+)$")
_FOREMOST_FILE_RE = re.compile(r"^\d+:\s+(\S+)\s+(\d+\s+\S+|\d+)\s+(.+)$")

_MAX_FORENSIC_INPUT_BYTES = 20_000_000
_MAX_YARA_RULE_BYTES = 1_000_000
_MAX_EXTRACTED_BYTES = 20_000_000
_MAX_EXTRACTED_FILES = 200
_MAX_TSHARK_PACKETS = 5000


@dataclass(frozen=True, slots=True)
class ForensicsApprovalRequest:
    """Explicit bounded forensic or capture analysis request requiring human approval."""

    tool_name: str
    input_target: str
    mode: str
    engagement_id: str | None
    input_sha256: str | None
    temp_output_dir: str | None
    timeout: float
    max_output_bytes: int
    command: tuple[str, ...]

    @property
    def expected_activity(self) -> str:
        return f"Bounded read-only {self.tool_name} ({self.mode}) analysis in isolated workspace"

    def fingerprint(self) -> str:
        payload = {
            "tool_name": self.tool_name,
            "input_target": self.input_target,
            "mode": self.mode,
            "engagement_id": self.engagement_id,
            "input_sha256": self.input_sha256,
            "temp_output_dir": self.temp_output_dir,
            "timeout": self.timeout,
            "max_output_bytes": self.max_output_bytes,
            "command": self.command,
            "expected_activity": self.expected_activity,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


ForensicsApprovalCallback = Callable[[ForensicsApprovalRequest], bool]


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _validate_forensic_timeout_and_limits(timeout: float, max_output_bytes: int) -> None:
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not (1.0 <= float(timeout) <= 300.0):
        raise ValueError("timeout must be between 1.0 and 300.0 seconds.")
    if not isinstance(max_output_bytes, int) or isinstance(max_output_bytes, bool) or not (4096 <= max_output_bytes <= _MAX_OUTPUT_BYTES):
        raise ValueError(f"max_output_bytes must be between 4096 and {_MAX_OUTPUT_BYTES}.")


def _require_forensics_approval(
    request: ForensicsApprovalRequest,
    approval_callback: ForensicsApprovalCallback | None,
    cancellation_event: threading.Event | None = None,
) -> None:
    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError(f"{request.tool_name} analysis cancelled before launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError(f"{request.tool_name} analysis declined or missing explicit human approval.")


def _execute_forensics_command(
    metadata: IntegrationMetadata,
    request: ForensicsApprovalRequest,
    *,
    timeout: float,
    max_output_bytes: int,
    cancellation_event: threading.Event | None,
) -> CommandResult:
    exec_approval = _issue_execution_approval(
        request.command,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        context_digest=request.fingerprint(),
        allow_subsecond=True,
    )
    res = run_tool_command(
        list(request.command),
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        approval=exec_approval,
        approval_context_digest=request.fingerprint(),
        cancellation_event=cancellation_event,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"{metadata.display_name} exited with code {res.returncode}: {err or 'failed'}")
    return res


def _assert_original_evidence_intact(path: str, before_sha256: str) -> str:
    after_sha256 = _sha256_file(path)
    if after_sha256 != before_sha256:
        raise RuntimeError(f"Original evidence file modified during forensic analysis: {path}")
    return after_sha256


def _collect_isolated_extraction_summary(
    temp_dir: str,
    *,
    max_extracted_bytes: int = _MAX_EXTRACTED_BYTES,
    max_files: int = _MAX_EXTRACTED_FILES,
) -> dict[str, Any]:
    """Inspect extracted outputs inside an isolated temporary directory without allowing symlink/path escapes."""
    base_path = Path(temp_dir).resolve()
    files: list[dict[str, Any]] = []
    total_bytes = 0

    for root, dirs, names in os.walk(base_path, followlinks=False):
        root_path = Path(root)
        for dirname in dirs:
            if (root_path / dirname).is_symlink():
                raise ValueError(f"Refusing symlink directory produced during extraction: {dirname}")
        for name in sorted(names):
            candidate = root_path / name
            if candidate.is_symlink():
                raise ValueError(f"Refusing symlink artifact produced during extraction: {name}")
            resolved = candidate.resolve()
            if not resolved.is_relative_to(base_path):
                raise ValueError(f"Extracted artifact escaped isolated workspace: {name}")
            size = resolved.stat().st_size
            total_bytes += size
            if len(files) >= max_files:
                raise ValueError(f"Extracted artifact count exceeds maximum of {max_files} files.")
            if total_bytes > max_extracted_bytes:
                raise ValueError(f"Extracted artifact size exceeds maximum of {max_extracted_bytes} bytes.")
            files.append({
                "relative_path": resolved.relative_to(base_path).as_posix(),
                "size_bytes": size,
                "sha256": _sha256_file(str(resolved)),
            })

    return {
        "file_count": len(files),
        "total_bytes": total_bytes,
        "files": files,
    }


def _cleanup_isolated_dir(temp_dir: str) -> str | None:
    try:
        shutil.rmtree(temp_dir)
        return None
    except OSError as exc:
        return f"{type(exc).__name__}: {exc}"


def detect_forensics_tool_version(
    metadata: IntegrationMetadata,
    *,
    which_fn: Callable[[str], str | None] | None = None,
    approval_callback: Callable[[list[str]], bool] | None = None,
    timeout: float = 5.0,
) -> str:
    """Detect the installed version of a forensic or network analysis tool."""
    version_args_map: dict[str, tuple[str, ...]] = {
        "tshark": ("--version",),
        "binwalk": ("--version",),
        "exiftool": ("-ver",),
        "yara": ("--version",),
        "foremost": ("-V",),
    }
    exe = (which_fn or shutil.which)(metadata.executable)
    if not exe:
        raise FileNotFoundError(f"Executable not found for tool: {metadata.executable}")
    return detect_cli_tool_version(
        exe,
        expected_names=(metadata.executable,),
        version_args=version_args_map.get(metadata.tool_name, ("--version",)),
        approval_callback=approval_callback,
        timeout=timeout,
    )


def _check_clean_parsed_text(value: Any, *, field_name: str) -> None:
    if isinstance(value, str):
        if any(ord(c) < 32 and c not in ("\t", "\n", "\r") or ord(c) == 127 for c in value):
            raise ValueError(f"{field_name} contains disallowed control characters.")
    elif isinstance(value, list):
        for item in value:
            _check_clean_parsed_text(item, field_name=field_name)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_clean_parsed_text(k, field_name=field_name)
            _check_clean_parsed_text(v, field_name=field_name)


def _decode_strict_text_allow_empty(output: str | bytes, *, max_bytes: int, label: str) -> tuple[bytes, str]:
    if not isinstance(output, (str, bytes)):
        raise ValueError(f"{label} output must be str or bytes.")
    raw = output.encode("utf-8", errors="strict") if isinstance(output, str) else bytes(output)
    if not raw.strip():
        return raw, ""
    return _decode_strict_text(output, max_bytes=max_bytes, label=label)


def parse_tshark_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse bounded TShark JSON packet output."""
    _, text = _decode_strict_text_allow_empty(output, max_bytes=max_bytes, label="TShark")
    stripped = text.strip()
    if not stripped:
        return {"tool": "tshark", "packets": [], "summary": {"packet_count": 0}}
    parsed = json.loads(
        stripped,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(parsed, list):
        raise ValueError("TShark JSON output must be a list of packet records.")
    if len(parsed) > _MAX_TSHARK_PACKETS:
        raise ValueError(f"TShark output exceeds maximum packet limit of {_MAX_TSHARK_PACKETS}.")

    packets: list[dict[str, Any]] = []
    for item in parsed:
        if not isinstance(item, dict):
            raise ValueError("TShark JSON packet entry must be an object.")
        _check_clean_parsed_text(item, field_name="tshark_packet")
        layers = item.get("_source", {}).get("layers", {})
        if not isinstance(layers, dict):
            layers = {}
        frame = layers.get("frame", {}) if isinstance(layers.get("frame"), dict) else {}
        ip = layers.get("ip", {}) if isinstance(layers.get("ip"), dict) else {}
        packets.append({
            "frame_number": str(frame.get("frame.number", "")) if frame.get("frame.number") is not None else "",
            "protocols": str(frame.get("frame.protocols", "")) if frame.get("frame.protocols") is not None else "",
            "ip_src": str(ip.get("ip.src", "")) if ip.get("ip.src") is not None else "",
            "ip_dst": str(ip.get("ip.dst", "")) if ip.get("ip.dst") is not None else "",
        })
    return {"tool": "tshark", "packets": packets, "summary": {"packet_count": len(packets)}}


def parse_binwalk_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse Binwalk signature scan output."""
    _, text = _decode_strict_text_allow_empty(output, max_bytes=max_bytes, label="Binwalk")
    signatures: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("DECIMAL", "scan time", "---")):
            continue
        match = _BINWALK_LINE_RE.match(line)
        if match:
            signatures.append({
                "offset": int(match.group(1)),
                "hex_offset": match.group(2),
                "description": match.group(3).strip(),
            })
    return {"tool": "binwalk", "signatures": signatures, "summary": {"signature_count": len(signatures)}}


def parse_exiftool_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse ExifTool JSON output cleanly with strict duplicate/constant checks."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="ExifTool")
    stripped = text.strip()
    if not stripped:
        raise ValueError("ExifTool output is empty.")
    parsed = json.loads(
        stripped,
        object_pairs_hook=_unique_json_object,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(parsed, list) or not all(isinstance(entry, dict) for entry in parsed):
        raise ValueError("ExifTool JSON output must be a list of metadata objects.")
    _check_clean_parsed_text(parsed, field_name="exiftool_metadata")
    return {"tool": "exiftool", "records": parsed, "summary": {"record_count": len(parsed)}}


def parse_yara_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse YARA match lines (`<rule> [tags] <target>`)."""
    _, text = _decode_strict_text_allow_empty(output, max_bytes=max_bytes, label="YARA")
    matches: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _YARA_LINE_RE.match(line)
        if match:
            tags = [t.strip() for t in (match.group(2) or "").split(",") if t.strip()]
            matches.append({
                "rule": match.group(1),
                "tags": tags,
                "target": match.group(3).strip(),
            })
    return {"tool": "yara", "matches": matches, "summary": {"match_count": len(matches)}}


def parse_foremost_audit(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse Foremost audit summary lines."""
    _, text = _decode_strict_text_allow_empty(output, max_bytes=max_bytes, label="Foremost")
    carved_entries: list[dict[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        match = _FOREMOST_FILE_RE.match(line)
        if match:
            carved_entries.append({
                "filename": match.group(1),
                "size": match.group(2),
                "offset": match.group(3),
            })
    return {"tool": "foremost", "audit_entries": carved_entries, "summary": {"carved_count": len(carved_entries)}}


def run_tshark_analysis(
    *,
    capture_path: str | None = None,
    interface: str | None = None,
    allow_live_interface: bool = False,
    display_filter: str | None = None,
    packet_count: int = 200,
    engagement_id: str | None = None,
    timeout: float = 30.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    which_fn: Callable[[str], str | None] | None = None,
    approval_callback: ForensicsApprovalCallback | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Execute bounded TShark packet inspection on a validated capture file or explicitly approved local interface."""
    if bool(capture_path) == bool(interface):
        raise ValueError("Provide exactly one of capture_path or interface.")
    _validate_forensic_timeout_and_limits(timeout, max_output_bytes)
    if not isinstance(packet_count, int) or isinstance(packet_count, bool) or not (1 <= packet_count <= _MAX_TSHARK_PACKETS):
        raise ValueError(f"packet_count must be between 1 and {_MAX_TSHARK_PACKETS}.")

    clean_filter = validate_optional_safe_text(display_filter, field_name="display_filter", max_len=256)
    engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=128)
    exe = validate_trusted_executable((which_fn or shutil.which)(TSHARK_METADATA.executable) or "", (TSHARK_METADATA.executable,))

    before_sha256: str | None = None
    if capture_path is not None:
        validated_target = validate_local_input_file(
            capture_path,
            field_name="capture_path",
            max_bytes=_MAX_FORENSIC_INPUT_BYTES,
            allowed_extensions=_CAPTURE_EXTENSIONS,
        )
        before_sha256 = _sha256_file(validated_target)
        mode = "pcap_file"
        argv = [exe, "-n", "-r", validated_target, "-c", str(packet_count), "-T", "json"]
    else:
        if not allow_live_interface:
            raise PermissionError("Live interface capture requires explicit allow_live_interface=True authorization.")
        if not isinstance(interface, str) or not _INTERFACE_RE.fullmatch(interface):
            raise ValueError("interface must match ^[A-Za-z0-9_.:-]{1,32}$.")
        validated_target = interface
        mode = "live_interface"
        argv = [exe, "-n", "-i", validated_target, "-c", str(packet_count), "-T", "json"]

    if clean_filter:
        argv.extend(["-Y", clean_filter])

    req = ForensicsApprovalRequest(
        tool_name=TSHARK_METADATA.tool_name,
        input_target=validated_target,
        mode=mode,
        engagement_id=engagement,
        input_sha256=before_sha256,
        temp_output_dir=None,
        timeout=float(timeout),
        max_output_bytes=max_output_bytes,
        command=tuple(argv),
    )
    _require_forensics_approval(req, approval_callback, cancellation_event)
    cmd_res = _execute_forensics_command(
        TSHARK_METADATA,
        req,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        cancellation_event=cancellation_event,
    )
    if before_sha256 is not None:
        _assert_original_evidence_intact(validated_target, before_sha256)

    parsed = parse_tshark_output(cmd_res.stdout, max_bytes=max_output_bytes)
    parsed["command"] = list(argv)
    parsed["input_target"] = validated_target
    parsed["mode"] = mode
    parsed["input_sha256"] = before_sha256
    parsed["provenance"] = build_provenance(
        source_tool=TSHARK_METADATA.tool_name,
        source_integration=TSHARK_METADATA.integration_module,
        raw_outputs=(cmd_res.stdout,),
        request_digest=req.fingerprint(),
        engagement_id=engagement,
        validation_status="validated_capture_input" if before_sha256 else "validated_local_interface",
    )
    return parsed


def run_binwalk_analysis(
    target_path: str,
    *,
    extract: bool = False,
    engagement_id: str | None = None,
    timeout: float = 30.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    max_extracted_bytes: int = _MAX_EXTRACTED_BYTES,
    max_extracted_files: int = _MAX_EXTRACTED_FILES,
    which_fn: Callable[[str], str | None] | None = None,
    approval_callback: ForensicsApprovalCallback | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run Binwalk signature scan or single-level isolated extraction without recursive matryoshka bombs."""
    _validate_forensic_timeout_and_limits(timeout, max_output_bytes)
    validated_target = validate_local_input_file(
        target_path,
        field_name="target_path",
        max_bytes=_MAX_FORENSIC_INPUT_BYTES,
    )
    before_sha256 = _sha256_file(validated_target)
    engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=128)
    exe = validate_trusted_executable((which_fn or shutil.which)(BINWALK_METADATA.executable) or "", (BINWALK_METADATA.executable,))

    temp_dir: str | None = None
    extraction_summary: dict[str, Any] = {"file_count": 0, "total_bytes": 0, "files": []}
    cleanup_error: str | None = None
    try:
        if extract:
            temp_dir = tempfile.mkdtemp(prefix="cryptohunter_binwalk_")
            argv = [exe, "-e", "-d", "1", "-C", temp_dir, validated_target]
            mode = "isolated_extract"
        else:
            argv = [exe, "-B", validated_target]
            mode = "signature_scan"

        req = ForensicsApprovalRequest(
            tool_name=BINWALK_METADATA.tool_name,
            input_target=validated_target,
            mode=mode,
            engagement_id=engagement,
            input_sha256=before_sha256,
            temp_output_dir=temp_dir,
            timeout=float(timeout),
            max_output_bytes=max_output_bytes,
            command=tuple(argv),
        )
        _require_forensics_approval(req, approval_callback, cancellation_event)
        cmd_res = _execute_forensics_command(
            BINWALK_METADATA,
            req,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            cancellation_event=cancellation_event,
        )
        _assert_original_evidence_intact(validated_target, before_sha256)
        if temp_dir is not None:
            extraction_summary = _collect_isolated_extraction_summary(
                temp_dir,
                max_extracted_bytes=max_extracted_bytes,
                max_files=max_extracted_files,
            )
    finally:
        if temp_dir is not None and os.path.exists(temp_dir):
            cleanup_error = _cleanup_isolated_dir(temp_dir)

    parsed = parse_binwalk_output(cmd_res.stdout, max_bytes=max_output_bytes)
    parsed["command"] = list(argv)
    parsed["target_path"] = validated_target
    parsed["mode"] = mode
    parsed["input_sha256"] = before_sha256
    parsed["extraction"] = extraction_summary
    parsed["temp_dir_cleaned"] = temp_dir is None or cleanup_error is None
    if cleanup_error is not None:
        parsed["cleanup_error"] = cleanup_error
    parsed["provenance"] = build_provenance(
        source_tool=BINWALK_METADATA.tool_name,
        source_integration=BINWALK_METADATA.integration_module,
        raw_outputs=(cmd_res.stdout,),
        request_digest=req.fingerprint(),
        engagement_id=engagement,
        validation_status="validated_local_file",
    )
    return parsed


def run_exiftool_analysis(
    target_path: str,
    *,
    engagement_id: str | None = None,
    timeout: float = 15.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    which_fn: Callable[[str], str | None] | None = None,
    approval_callback: ForensicsApprovalCallback | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run ExifTool JSON metadata inspection on a validated local file."""
    _validate_forensic_timeout_and_limits(timeout, max_output_bytes)
    validated_target = validate_local_input_file(
        target_path,
        field_name="target_path",
        max_bytes=_MAX_FORENSIC_INPUT_BYTES,
    )
    before_sha256 = _sha256_file(validated_target)
    engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=128)
    exe = validate_trusted_executable((which_fn or shutil.which)(EXIFTOOL_METADATA.executable) or "", (EXIFTOOL_METADATA.executable,))
    argv = [exe, "-j", validated_target]

    req = ForensicsApprovalRequest(
        tool_name=EXIFTOOL_METADATA.tool_name,
        input_target=validated_target,
        mode="metadata_json",
        engagement_id=engagement,
        input_sha256=before_sha256,
        temp_output_dir=None,
        timeout=float(timeout),
        max_output_bytes=max_output_bytes,
        command=tuple(argv),
    )
    _require_forensics_approval(req, approval_callback, cancellation_event)
    cmd_res = _execute_forensics_command(
        EXIFTOOL_METADATA,
        req,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        cancellation_event=cancellation_event,
    )
    _assert_original_evidence_intact(validated_target, before_sha256)
    parsed = parse_exiftool_output(cmd_res.stdout, max_bytes=max_output_bytes)
    parsed["command"] = list(argv)
    parsed["target_path"] = validated_target
    parsed["input_sha256"] = before_sha256
    parsed["provenance"] = build_provenance(
        source_tool=EXIFTOOL_METADATA.tool_name,
        source_integration=EXIFTOOL_METADATA.integration_module,
        raw_outputs=(cmd_res.stdout,),
        request_digest=req.fingerprint(),
        engagement_id=engagement,
        validation_status="validated_local_file",
    )
    return parsed


def run_yara_scan(
    rule_path: str,
    target_path: str,
    *,
    engagement_id: str | None = None,
    timeout: float = 20.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    which_fn: Callable[[str], str | None] | None = None,
    approval_callback: ForensicsApprovalCallback | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run YARA against a validated local rule file and bounded local target file."""
    _validate_forensic_timeout_and_limits(timeout, max_output_bytes)
    validated_rule = validate_local_input_file(
        rule_path,
        field_name="rule_path",
        max_bytes=_MAX_YARA_RULE_BYTES,
        allowed_extensions=_YARA_RULE_EXTENSIONS,
    )
    validated_target = validate_local_input_file(
        target_path,
        field_name="target_path",
        max_bytes=_MAX_FORENSIC_INPUT_BYTES,
    )
    before_sha256 = _sha256_file(validated_target)
    engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=128)
    exe = validate_trusted_executable((which_fn or shutil.which)(YARA_METADATA.executable) or "", (YARA_METADATA.executable,))
    argv = [exe, "-g", "-a", str(int(timeout)), validated_rule, validated_target]

    req = ForensicsApprovalRequest(
        tool_name=YARA_METADATA.tool_name,
        input_target=validated_target,
        mode="rule_match",
        engagement_id=engagement,
        input_sha256=before_sha256,
        temp_output_dir=None,
        timeout=float(timeout),
        max_output_bytes=max_output_bytes,
        command=tuple(argv),
    )
    _require_forensics_approval(req, approval_callback, cancellation_event)
    cmd_res = _execute_forensics_command(
        YARA_METADATA,
        req,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        cancellation_event=cancellation_event,
    )
    _assert_original_evidence_intact(validated_target, before_sha256)
    parsed = parse_yara_output(cmd_res.stdout, max_bytes=max_output_bytes)
    parsed["command"] = list(argv)
    parsed["rule_path"] = validated_rule
    parsed["target_path"] = validated_target
    parsed["input_sha256"] = before_sha256
    parsed["provenance"] = build_provenance(
        source_tool=YARA_METADATA.tool_name,
        source_integration=YARA_METADATA.integration_module,
        raw_outputs=(cmd_res.stdout,),
        request_digest=req.fingerprint(),
        engagement_id=engagement,
        validation_status="validated_local_rule_and_file",
    )
    return parsed


def run_foremost_carve(
    target_path: str,
    *,
    file_types: Sequence[str] = (),
    engagement_id: str | None = None,
    timeout: float = 30.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    max_extracted_bytes: int = _MAX_EXTRACTED_BYTES,
    max_extracted_files: int = _MAX_EXTRACTED_FILES,
    which_fn: Callable[[str], str | None] | None = None,
    approval_callback: ForensicsApprovalCallback | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run Foremost file carving into an isolated temporary directory without modifying original evidence."""
    _validate_forensic_timeout_and_limits(timeout, max_output_bytes)
    validated_target = validate_local_input_file(
        target_path,
        field_name="target_path",
        max_bytes=_MAX_FORENSIC_INPUT_BYTES,
    )
    clean_types: list[str] = []
    for item in file_types:
        if not isinstance(item, str) or not _FOREMOST_TYPE_RE.fullmatch(item):
            raise ValueError(f"Invalid Foremost file type specifier: {item!r}")
        clean_types.append(item.lower())

    before_sha256 = _sha256_file(validated_target)
    engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=128)
    exe = validate_trusted_executable((which_fn or shutil.which)(FOREMOST_METADATA.executable) or "", (FOREMOST_METADATA.executable,))

    temp_dir = tempfile.mkdtemp(prefix="cryptohunter_foremost_")
    audit_text = ""
    extraction_summary: dict[str, Any] = {"file_count": 0, "total_bytes": 0, "files": []}
    cleanup_error: str | None = None
    try:
        argv = [exe, "-T", "-o", temp_dir, "-i", validated_target]
        if clean_types:
            argv.extend(["-t", ",".join(clean_types)])
        req = ForensicsApprovalRequest(
            tool_name=FOREMOST_METADATA.tool_name,
            input_target=validated_target,
            mode="isolated_carve",
            engagement_id=engagement,
            input_sha256=before_sha256,
            temp_output_dir=temp_dir,
            timeout=float(timeout),
            max_output_bytes=max_output_bytes,
            command=tuple(argv),
        )
        _require_forensics_approval(req, approval_callback, cancellation_event)
        cmd_res = _execute_forensics_command(
            FOREMOST_METADATA,
            req,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            cancellation_event=cancellation_event,
        )
        _assert_original_evidence_intact(validated_target, before_sha256)
        audit_candidate = Path(temp_dir) / "audit.txt"
        if audit_candidate.exists() and not audit_candidate.is_symlink() and audit_candidate.is_file():
            audit_text = audit_candidate.read_text(encoding="utf-8", errors="strict")
        extraction_summary = _collect_isolated_extraction_summary(
            temp_dir,
            max_extracted_bytes=max_extracted_bytes,
            max_files=max_extracted_files,
        )
    finally:
        if os.path.exists(temp_dir):
            cleanup_error = _cleanup_isolated_dir(temp_dir)

    raw_audit = audit_text.encode("utf-8") if audit_text else cmd_res.stdout
    parsed = parse_foremost_audit(raw_audit, max_bytes=max_output_bytes)
    parsed["command"] = list(argv)
    parsed["target_path"] = validated_target
    parsed["input_sha256"] = before_sha256
    parsed["extraction"] = extraction_summary
    parsed["temp_dir_cleaned"] = cleanup_error is None
    if cleanup_error is not None:
        parsed["cleanup_error"] = cleanup_error
    parsed["provenance"] = build_provenance(
        source_tool=FOREMOST_METADATA.tool_name,
        source_integration=FOREMOST_METADATA.integration_module,
        raw_outputs=(cmd_res.stdout, raw_audit),
        request_digest=req.fingerprint(),
        engagement_id=engagement,
        validation_status="validated_local_file",
    )
    return parsed


__all__ = [
    "BINWALK_METADATA",
    "EXIFTOOL_METADATA",
    "FOREMOST_METADATA",
    "ForensicsApprovalCallback",
    "ForensicsApprovalRequest",
    "TSHARK_METADATA",
    "YARA_METADATA",
    "detect_forensics_tool_version",
    "parse_binwalk_output",
    "parse_exiftool_output",
    "parse_foremost_audit",
    "parse_tshark_output",
    "parse_yara_output",
    "run_binwalk_analysis",
    "run_exiftool_analysis",
    "run_foremost_carve",
    "run_tshark_analysis",
    "run_yara_scan",
]
