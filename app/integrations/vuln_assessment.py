"""Batch 3 vulnerability assessment integrations: Nikto, Nuclei, SQLmap, and testssl.sh."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
import json
import re
import shutil
import threading
from typing import Any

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
from app.integrations.scope import validate_scan_url, verify_pinned_web_target
from app.integrations.web_enum import _decode_strict_text, _reject_json_constant, _unique_json_object

NIKTO_METADATA = IntegrationMetadata("nikto", "Nikto", "vuln_assessment", "nikto", "app.integrations.vuln_assessment")
NUCLEI_METADATA = IntegrationMetadata("nuclei", "Nuclei", "vuln_assessment", "nuclei", "app.integrations.vuln_assessment")
SQLMAP_METADATA = IntegrationMetadata("sqlmap", "SQLmap", "vuln_assessment", "sqlmap", "app.integrations.vuln_assessment")
TESTSSL_METADATA = IntegrationMetadata("testssl.sh", "testssl.sh", "vuln_assessment", "testssl.sh", "app.integrations.vuln_assessment")

NIKTO_PROFILES: dict[str, str] = {
    "safe_headers": "12b",
    "misconfig": "123b",
}
NUCLEI_SAFE_TAGS: frozenset[str] = frozenset({"misconfig", "exposure", "ssl", "tls", "headers", "cve", "tech"})
NUCLEI_SAFE_SEVERITIES: frozenset[str] = frozenset({"info", "low", "medium", "high"})
_SEVERITY_MAP = {
    "ok": "info",
    "info": "info",
    "informational": "info",
    "low": "low",
    "minor": "low",
    "medium": "medium",
    "warn": "medium",
    "warning": "medium",
    "high": "high",
    "critical": "critical",
}
_HOST_PORT_RE = re.compile(r"^(\[?[A-Za-z0-9._:-]+\]?):([0-9]{1,5})$")
_MAX_OUTPUT_BYTES = 2_000_000


def normalize_severity(raw: str | None) -> str:
    """Normalize tool-specific severity strings to info/low/medium/high/critical."""
    if not isinstance(raw, str) or not raw.strip():
        return "info"
    return _SEVERITY_MAP.get(raw.strip().lower(), "info")


@dataclass(frozen=True, slots=True)
class VulnApprovalRequest:
    """Explicit non-destructive vulnerability assessment request for approval."""

    tool_name: str
    target: str
    allowed_scopes: tuple[str, ...]
    allow_private: bool
    engagement_id: str | None
    resolved_ips: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    profile: str
    rate_limit: int | None
    request_timeout: int
    timeout: float
    max_output_bytes: int
    command: tuple[str, ...]

    @property
    def expected_activity(self) -> str:
        return f"Non-destructive {self.tool_name} assessment ({self.profile}); exploitation disabled"

    def fingerprint(self) -> str:
        payload = {
            "tool_name": self.tool_name,
            "target": self.target,
            "allowed_scopes": self.allowed_scopes,
            "allow_private": self.allow_private,
            "engagement_id": self.engagement_id,
            "resolved_ips": self.resolved_ips,
            "pinned_targets": self.pinned_targets,
            "profile": self.profile,
            "rate_limit": self.rate_limit,
            "request_timeout": self.request_timeout,
            "timeout": self.timeout,
            "max_output_bytes": self.max_output_bytes,
            "command": self.command,
            "expected_activity": self.expected_activity,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


VulnApprovalCallback = Callable[[VulnApprovalRequest], bool]


def _validate_vuln_bounds(*, request_timeout: int, timeout: float, max_output_bytes: int, rate_limit: int | None = None) -> None:
    if isinstance(request_timeout, bool) or not isinstance(request_timeout, int) or not 1 <= request_timeout <= 30:
        raise ValueError("request_timeout must be an integer between 1 and 30.")
    if rate_limit is not None and (isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= 50):
        raise ValueError("rate_limit must be an integer between 1 and 50.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1.0 <= float(timeout) <= 300.0:
        raise ValueError("timeout must be between 1.0 and 300.0 seconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1024 <= max_output_bytes <= 10_000_000:
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")


def parse_nikto_output(
    output: str | bytes,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
    max_bytes: int = _MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse Nikto JSON output and validate host/IP stays within authorized scope."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="Nikto")
    try:
        doc = json.loads(text, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed Nikto JSON output: {exc}") from exc

    records = doc if isinstance(doc, list) else [doc]
    findings: list[dict[str, Any]] = []
    for entry in records:
        if not isinstance(entry, dict):
            raise ValueError("Nikto JSON entries must be objects.")
        host = entry.get("host") or entry.get("ip")
        if isinstance(host, str) and host:
            validate_scan_target(host, allow_private=allow_private, allowed_scopes=allowed_scopes, resolver_fn=resolver_fn)
        vulns = entry.get("vulnerabilities", [])
        if not isinstance(vulns, list):
            raise ValueError("Nikto vulnerabilities field must be a list.")
        for item in vulns[:5000]:
            if not isinstance(item, dict):
                raise ValueError("Nikto vulnerability entries must be objects.")
            findings.append({
                "id": str(item.get("id") or ""),
                "method": str(item.get("method") or "GET"),
                "url": str(item.get("url") or "/"),
                "msg": str(item.get("msg") or ""),
                "severity": normalize_severity(item.get("severity") or "medium"),
                "references": [str(item["OSVDB"])] if item.get("OSVDB") else [],
            })
    return {"tool": "nikto", "findings": findings, "summary": {"count": len(findings)}}


def parse_nuclei_output(
    output: str | bytes,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
    max_bytes: int = _MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse Nuclei NDJSON output with scope validation and severity normalization."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="Nuclei")
    findings: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise ValueError(f"Malformed Nuclei JSON at line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Nuclei line {line_no} must be a JSON object.")
        matched = obj.get("matched-at") or obj.get("host")
        if not isinstance(matched, str) or not matched:
            raise ValueError(f"Nuclei line {line_no} is missing host/matched-at.")
        if matched.startswith(("http://", "https://")):
            validate_scan_url(matched, allow_private=allow_private, allowed_scopes=allowed_scopes, resolver_fn=resolver_fn)
        else:
            validate_scan_target(matched.split(":")[0], allow_private=allow_private, allowed_scopes=allowed_scopes, resolver_fn=resolver_fn)
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        refs = info.get("reference") if isinstance(info.get("reference"), list) else []
        findings.append({
            "template_id": str(obj.get("template-id") or ""),
            "name": str(info.get("name") or obj.get("template-id") or ""),
            "matched_at": matched,
            "severity": normalize_severity(info.get("severity")),
            "references": [str(r) for r in refs[:20]],
        })
    return {"tool": "nuclei", "findings": findings, "summary": {"count": len(findings)}}


def parse_sqlmap_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse bounded SQLmap console output into non-destructive detection findings."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="SQLmap")
    findings: list[dict[str, Any]] = []
    cur_param: str | None = None
    cur_type: str | None = None
    cur_title: str | None = None

    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Parameter:"):
            cur_param = s.split(":", 1)[1].strip()
        elif s.startswith("Type:") and cur_param:
            cur_type = s.split(":", 1)[1].strip()
        elif s.startswith("Title:") and cur_param:
            cur_title = s.split(":", 1)[1].strip()
            findings.append({
                "parameter": cur_param,
                "injection_type": cur_type or "unknown",
                "title": cur_title,
                "severity": "high",
            })
            cur_type = None
            cur_title = None
    return {"tool": "sqlmap", "findings": findings, "summary": {"count": len(findings), "vulnerable": bool(findings)}}


def parse_testssl_output(output: str | bytes, *, max_bytes: int = _MAX_OUTPUT_BYTES) -> dict[str, Any]:
    """Parse testssl.sh JSON output and normalize TLS finding severities."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="testssl.sh")
    try:
        doc = json.loads(text, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed testssl.sh JSON output: {exc}") from exc
    if isinstance(doc, dict) and isinstance(doc.get("scanResult"), list):
        items = [entry for res in doc["scanResult"] if isinstance(res, dict) for entry in res.get("findings", [])]
    elif isinstance(doc, list):
        items = doc
    else:
        raise ValueError("testssl.sh JSON output must be a list or scanResult object.")

    findings: list[dict[str, Any]] = []
    for item in items[:5000]:
        if not isinstance(item, dict):
            raise ValueError("testssl.sh finding entries must be objects.")
        findings.append({
            "id": str(item.get("id") or ""),
            "severity": normalize_severity(item.get("severity")),
            "finding": str(item.get("finding") or ""),
            "cve": str(item.get("cve") or "") or None,
            "cwe": str(item.get("cwe") or "") or None,
        })
    return {"tool": "testssl.sh", "findings": findings, "summary": {"count": len(findings)}}


def detect_vuln_tool_version(
    metadata: IntegrationMetadata,
    *,
    version_args: Sequence[str] = ("--version",),
    which_fn: WhichLookup | None = None,
    approval_callback: Callable[[list[str]], bool] | None = None,
    timeout: float = 5.0,
) -> str:
    """Safely detect an installed vulnerability assessment tool's version."""
    lookup = shutil.which if which_fn is None else which_fn
    executable = lookup(metadata.executable)
    if not executable:
        raise FileNotFoundError(f"{metadata.display_name} executable not found in PATH.")
    return detect_cli_tool_version(
        executable,
        expected_names=(metadata.executable,),
        version_args=version_args,
        approval_callback=approval_callback,
        timeout=timeout,
    )


def _execute_vuln_request(
    metadata: IntegrationMetadata,
    *,
    validated_exe: str,
    target_str: str,
    pinned_host_validation: Any,
    scope_snapshot: tuple[str, ...],
    allow_private: bool,
    engagement_id: str | None,
    profile: str,
    rate_limit: int | None,
    request_timeout: int,
    timeout: float,
    max_output_bytes: int,
    command: list[str],
    parser_fn: Callable[[bytes], dict[str, Any]],
    approval_callback: VulnApprovalCallback | None,
    resolver_fn: ResolverFn | None,
    cancellation_event: threading.Event | None,
    is_web_target: bool = True,
) -> dict[str, Any]:
    request = VulnApprovalRequest(
        tool_name=metadata.tool_name,
        target=target_str,
        allowed_scopes=scope_snapshot,
        allow_private=allow_private,
        engagement_id=engagement_id,
        resolved_ips=pinned_host_validation.resolved_ips,
        pinned_targets=pinned_host_validation.pinned_targets,
        profile=profile,
        rate_limit=rate_limit,
        request_timeout=request_timeout,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        command=tuple(command),
    )
    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError(f"{metadata.display_name} cancelled before approval or launch.")
    if approval_callback is None or approval_callback(request) is not True:
        raise ApprovalRequiredError(f"{metadata.display_name} cancelled: explicit approval is required.")

    if is_web_target:
        verify_pinned_target(pinned_host_validation, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
    else:
        verify_pinned_target(pinned_host_validation, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)

    digest = request.fingerprint()
    approval = _issue_execution_approval(
        command,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        context_digest=digest,
    )
    result = run_tool_command(
        command,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        approval=approval,
        approval_context_digest=digest,
        cancellation_event=cancellation_event,
    )
    if result.returncode != 0:
        err = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"{metadata.display_name} exited with code {result.returncode}: {err or 'failed'}")
    parsed = parser_fn(result.stdout)
    return {
        "tool": metadata.tool_name,
        "target": target_str,
        "resolved_ips": list(pinned_host_validation.resolved_ips),
        "profile": profile,
        "command": command,
        "returncode": result.returncode,
        "scan": parsed,
        "provenance": build_provenance(
            source_tool=metadata.tool_name,
            source_integration=metadata.integration_module,
            raw_outputs=[result.stdout],
            request_digest=digest,
            engagement_id=engagement_id,
            collection_status="completed",
            validation_status="validated_non_destructive_scope",
        ),
    }


def run_nikto_scan(
    url: str,
    *,
    profile: str = "safe_headers",
    pause_seconds: int = 1,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: VulnApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run a non-destructive Nikto web server assessment."""
    ensure_process_tree_support()
    if profile not in NIKTO_PROFILES:
        raise ValueError(f"Unsupported Nikto profile {profile!r}; allowed: {sorted(NIKTO_PROFILES)}.")
    if isinstance(pause_seconds, bool) or not isinstance(pause_seconds, int) or not 0 <= pause_seconds <= 10:
        raise ValueError("pause_seconds must be an integer between 0 and 10.")
    _validate_vuln_bounds(request_timeout=request_timeout, timeout=timeout, max_output_bytes=max_output_bytes)
    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching scope is required for Nikto.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(NIKTO_METADATA.executable)
    if not exe:
        raise FileNotFoundError("Nikto executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (NIKTO_METADATA.executable,))
    web_target = validate_scan_url(url, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
    cmd = [
        validated_exe,
        "-h",
        web_target.url,
        "-Tuning",
        NIKTO_PROFILES[profile],
        "-Pause",
        str(pause_seconds),
        "-timeout",
        str(request_timeout),
        "-maxtime",
        str(int(timeout)),
        "-nointeractive",
        "-Format",
        "json",
        "-o",
        "-",
    ]
    return _execute_vuln_request(
        NIKTO_METADATA,
        validated_exe=validated_exe,
        target_str=web_target.url,
        pinned_host_validation=web_target.host_validation,
        scope_snapshot=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        profile=profile,
        rate_limit=None,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command=cmd,
        parser_fn=lambda raw: parse_nikto_output(
            raw, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn,
            max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES),
        ),
        approval_callback=approval_callback,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
    )


def run_nuclei_scan(
    url: str,
    *,
    tags: Sequence[str] = ("misconfig", "headers"),
    severities: Sequence[str] = ("info", "low", "medium"),
    rate_limit: int = 10,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: VulnApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run a bounded Nuclei scan with safe template tags and OAST disabled (-no-interactsh)."""
    ensure_process_tree_support()
    _validate_vuln_bounds(request_timeout=request_timeout, timeout=timeout, max_output_bytes=max_output_bytes, rate_limit=rate_limit)
    tag_tuple = tuple(t.strip().lower() for t in tags)
    sev_tuple = tuple(s.strip().lower() for s in severities)
    if not tag_tuple or not set(tag_tuple) <= NUCLEI_SAFE_TAGS:
        raise ValueError(f"Nuclei tags must be a non-empty subset of {sorted(NUCLEI_SAFE_TAGS)}.")
    if not sev_tuple or not set(sev_tuple) <= NUCLEI_SAFE_SEVERITIES:
        raise ValueError(f"Nuclei severities must be a non-empty subset of {sorted(NUCLEI_SAFE_SEVERITIES)}.")
    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching scope is required for Nuclei.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(NUCLEI_METADATA.executable)
    if not exe:
        raise FileNotFoundError("Nuclei executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (NUCLEI_METADATA.executable,))
    web_target = validate_scan_url(url, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
    cmd = [
        validated_exe,
        "-u",
        web_target.url,
        "-tags",
        ",".join(tag_tuple),
        "-severity",
        ",".join(sev_tuple),
        "-rl",
        str(rate_limit),
        "-c",
        "5",
        "-timeout",
        str(request_timeout),
        "-no-interactsh",
        "-duc",
        "-jsonl",
        "-silent",
    ]
    return _execute_vuln_request(
        NUCLEI_METADATA,
        validated_exe=validated_exe,
        target_str=web_target.url,
        pinned_host_validation=web_target.host_validation,
        scope_snapshot=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        profile=f"tags:{','.join(tag_tuple)}",
        rate_limit=rate_limit,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command=cmd,
        parser_fn=lambda raw: parse_nuclei_output(
            raw, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn,
            max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES),
        ),
        approval_callback=approval_callback,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
    )


def run_sqlmap_scan(
    url: str,
    *,
    level: int = 1,
    threads: int = 1,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: VulnApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run non-destructive SQLmap detection only (--risk=1 --technique=BE, no dump/shell)."""
    ensure_process_tree_support()
    if isinstance(level, bool) or not isinstance(level, int) or not 1 <= level <= 2:
        raise ValueError("SQLmap level must be 1 or 2 for safe assessment.")
    if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= 3:
        raise ValueError("SQLmap threads must be between 1 and 3.")
    _validate_vuln_bounds(request_timeout=request_timeout, timeout=timeout, max_output_bytes=max_output_bytes)
    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching scope is required for SQLmap.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(SQLMAP_METADATA.executable)
    if not exe:
        raise FileNotFoundError("SQLmap executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (SQLMAP_METADATA.executable,))
    web_target = validate_scan_url(url, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
    cmd = [
        validated_exe,
        "-u",
        web_target.url,
        "--batch",
        "--level",
        str(level),
        "--risk",
        "1",
        "--technique=BE",
        "--threads",
        str(threads),
        "--timeout",
        str(request_timeout),
        "--retries",
        "1",
        "--disable-coloring",
    ]
    return _execute_vuln_request(
        SQLMAP_METADATA,
        validated_exe=validated_exe,
        target_str=web_target.url,
        pinned_host_validation=web_target.host_validation,
        scope_snapshot=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        profile=f"detect_only_level_{level}",
        rate_limit=None,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command=cmd,
        parser_fn=lambda raw: parse_sqlmap_output(raw, max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES)),
        approval_callback=approval_callback,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
    )


def run_testssl_scan(
    target: str,
    *,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: VulnApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run an approved testssl.sh TLS configuration assessment against host:port."""
    ensure_process_tree_support()
    _validate_vuln_bounds(request_timeout=request_timeout, timeout=timeout, max_output_bytes=max_output_bytes)
    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError("An explicit matching scope is required for testssl.sh.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id")
    lookup = shutil.which if which_fn is None else which_fn
    exe = lookup(TESTSSL_METADATA.executable)
    if not exe:
        raise FileNotFoundError("testssl.sh executable not found in PATH.")
    validated_exe = validate_trusted_executable(exe, (TESTSSL_METADATA.executable,))

    if not isinstance(target, str) or not target or target.strip() != target:
        raise ValueError("testssl.sh target must be a non-empty host or host:port string.")
    if target.startswith(("http://", "https://")):
        web_target = validate_scan_url(target, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
        host_validation = web_target.host_validation
        normalized_target = f"{web_target.host}:{web_target.port}"
    else:
        match = _HOST_PORT_RE.fullmatch(target)
        if match and not target.count(":") > 1:
            host_part, port_s = match.groups()
            port = int(port_s)
            if not 1 <= port <= 65535:
                raise ValueError("Target port must be in 1..65535.")
        elif target.startswith("[") and "]:" in target:
            host_part, port_s = target[1:].split("]:", 1)
            port = int(port_s)
            if not 1 <= port <= 65535:
                raise ValueError("Target port must be in 1..65535.")
        else:
            host_part = target.strip("[]")
            port = 443
        host_validation = validate_scan_target(host_part, allow_private=allow_private, allowed_scopes=scope_snapshot, resolver_fn=resolver_fn)
        pinned_ip = host_validation.pinned_targets[0]
        normalized_target = f"[{pinned_ip}]:{port}" if ":" in pinned_ip else f"{pinned_ip}:{port}"

    cmd = [
        validated_exe,
        "--quiet",
        "--warnings",
        "off",
        "--connect-timeout",
        str(request_timeout),
        "--openssl-timeout",
        str(request_timeout),
        "--jsonfile",
        "-",
        normalized_target,
    ]
    return _execute_vuln_request(
        TESTSSL_METADATA,
        validated_exe=validated_exe,
        target_str=normalized_target,
        pinned_host_validation=host_validation,
        scope_snapshot=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        profile="tls_assessment",
        rate_limit=None,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command=cmd,
        parser_fn=lambda raw: parse_testssl_output(raw, max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES)),
        approval_callback=approval_callback,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
        is_web_target=False,
    )


__all__ = [
    "NIKTO_METADATA",
    "NIKTO_PROFILES",
    "NUCLEI_METADATA",
    "NUCLEI_SAFE_SEVERITIES",
    "NUCLEI_SAFE_TAGS",
    "SQLMAP_METADATA",
    "TESTSSL_METADATA",
    "VulnApprovalCallback",
    "VulnApprovalRequest",
    "detect_vuln_tool_version",
    "normalize_severity",
    "parse_nikto_output",
    "parse_nuclei_output",
    "parse_sqlmap_output",
    "parse_testssl_output",
    "run_nikto_scan",
    "run_nuclei_scan",
    "run_sqlmap_scan",
    "run_testssl_scan",
]
