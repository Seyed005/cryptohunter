"""Batch 2 web enumeration integrations: Gobuster, FFUF, Wfuzz, and WhatWeb."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
import json
import re
import shutil
import threading
from typing import Any
from urllib.parse import urljoin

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
)
from app.integrations.scope import (
    ValidatedWebTarget,
    validate_local_input_file,
    validate_redirect_in_scope,
    validate_scan_url,
    verify_pinned_web_target,
)

GOBUSTER_METADATA = IntegrationMetadata("gobuster", "Gobuster", "web_enum", "gobuster", "app.integrations.web_enum")
FFUF_METADATA = IntegrationMetadata("ffuf", "FFUF", "web_enum", "ffuf", "app.integrations.web_enum")
WFUZZ_METADATA = IntegrationMetadata("wfuzz", "Wfuzz", "web_enum", "wfuzz", "app.integrations.web_enum")
WHATWEB_METADATA = IntegrationMetadata("whatweb", "WhatWeb", "web_enum", "whatweb", "app.integrations.web_enum")

_MAX_THREADS = 20
_MAX_RATE_RPS = 100
_MAX_REQ_TIMEOUT = 30
_MAX_OUTPUT_BYTES = 2_000_000
_MAX_WORDLIST_BYTES = 10_000_000
_GOBUSTER_LINE_RE = re.compile(
    r"^([^\s]+)\s+\(Status:\s*([0-9]{3})\)\s*\[Size:\s*([0-9]+)\](?:\s*\[-->\s*([^\]]+)\])?$"
)


@dataclass(frozen=True, slots=True)
class WebEnumApprovalRequest:
    """Explicit web enumeration request presented for human/policy approval."""

    tool_name: str
    url: str
    allowed_scopes: tuple[str, ...]
    allow_private: bool
    engagement_id: str | None
    resolved_ips: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    wordlist_path: str | None
    threads: int
    rate_limit: int | None
    request_timeout: int
    timeout: float
    max_output_bytes: int
    command: tuple[str, ...]

    @property
    def expected_activity(self) -> str:
        return f"Bounded HTTP/HTTPS web enumeration using {self.tool_name}; redirects disabled or scope-checked"

    def fingerprint(self) -> str:
        payload = {
            "tool_name": self.tool_name,
            "url": self.url,
            "allowed_scopes": self.allowed_scopes,
            "allow_private": self.allow_private,
            "engagement_id": self.engagement_id,
            "resolved_ips": self.resolved_ips,
            "pinned_targets": self.pinned_targets,
            "wordlist_path": self.wordlist_path,
            "threads": self.threads,
            "rate_limit": self.rate_limit,
            "request_timeout": self.request_timeout,
            "timeout": self.timeout,
            "max_output_bytes": self.max_output_bytes,
            "command": self.command,
            "expected_activity": self.expected_activity,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


WebEnumApprovalCallback = Callable[[WebEnumApprovalRequest], bool]


def _validate_web_enum_limits(
    *,
    threads: int,
    request_timeout: int,
    timeout: float,
    max_output_bytes: int,
    rate_limit: int | None = None,
) -> None:
    if isinstance(threads, bool) or not isinstance(threads, int) or not 1 <= threads <= _MAX_THREADS:
        raise ValueError(f"threads must be an integer between 1 and {_MAX_THREADS}.")
    if isinstance(request_timeout, bool) or not isinstance(request_timeout, int) or not 1 <= request_timeout <= _MAX_REQ_TIMEOUT:
        raise ValueError(f"request_timeout must be an integer between 1 and {_MAX_REQ_TIMEOUT}.")
    if rate_limit is not None and (isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= _MAX_RATE_RPS):
        raise ValueError(f"rate_limit must be an integer between 1 and {_MAX_RATE_RPS}.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1.0 <= float(timeout) <= 300.0:
        raise ValueError("timeout must be between 1.0 and 300.0 seconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1024 <= max_output_bytes <= 10_000_000:
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("Duplicate JSON keys are prohibited.")
        out[key] = val
    return out


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value!r}.")


def _decode_strict_text(output: str | bytes, *, max_bytes: int, label: str) -> tuple[bytes, str]:
    if not isinstance(output, (str, bytes)):
        raise ValueError(f"{label} output must be str or bytes.")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= _MAX_OUTPUT_BYTES:
        raise ValueError(f"max_bytes must be between 1 and {_MAX_OUTPUT_BYTES}.")
    try:
        raw = output.encode("utf-8", errors="strict") if isinstance(output, str) else bytes(output)
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} output contains invalid Unicode.") from exc
    if len(raw) > max_bytes:
        raise ValueError(f"{label} output ({len(raw)} bytes) exceeds limit ({max_bytes} bytes).")
    if not raw.strip():
        raise ValueError(f"{label} output is empty.")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} output must be valid UTF-8.") from exc
    if any((ord(c) < 32 and c not in "\r\n\t") or ord(c) == 127 or ord(c) == 27 for c in text):
        raise ValueError(f"{label} output contains unsafe control characters.")
    return raw, text


def _build_gobuster_command(
    executable: str,
    target: ValidatedWebTarget,
    *,
    wordlist_path: str,
    threads: int,
    request_timeout: int,
) -> list[str]:
    return [
        executable,
        "dir",
        "-u",
        target.url,
        "-w",
        wordlist_path,
        "-t",
        str(threads),
        "--timeout",
        f"{request_timeout}s",
        "--no-progress",
        "-q",
    ]


def _build_ffuf_command(
    executable: str,
    target: ValidatedWebTarget,
    *,
    wordlist_path: str,
    threads: int,
    rate_limit: int,
    request_timeout: int,
) -> list[str]:
    fuzz_url = f"{target.url.rstrip('/')}/FUZZ"
    return [
        executable,
        "-u",
        fuzz_url,
        "-w",
        wordlist_path,
        "-t",
        str(threads),
        "-rate",
        str(rate_limit),
        "-timeout",
        str(request_timeout),
        "-of",
        "json",
        "-o",
        "-",
        "-s",
    ]


def _build_wfuzz_command(
    executable: str,
    target: ValidatedWebTarget,
    *,
    wordlist_path: str,
    threads: int,
    request_timeout: int,
) -> list[str]:
    fuzz_url = f"{target.url.rstrip('/')}/FUZZ"
    return [
        executable,
        "-z",
        f"file,{wordlist_path}",
        "-t",
        str(threads),
        "--conn-delay",
        str(request_timeout),
        "--req-delay",
        str(request_timeout),
        "-f",
        "json",
        fuzz_url,
    ]


def _build_whatweb_command(
    executable: str,
    target: ValidatedWebTarget,
    *,
    aggression: int,
    threads: int,
    request_timeout: int,
) -> list[str]:
    return [
        executable,
        "--aggression",
        str(aggression),
        "--max-threads",
        str(threads),
        "--open-timeout",
        str(request_timeout),
        "--read-timeout",
        str(request_timeout),
        "--follow-redirect=never",
        "--log-json=-",
        "--",
        target.url,
    ]


def parse_gobuster_output(
    output: str | bytes,
    *,
    base_url: str,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
    max_bytes: int = _MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse Gobuster dir output and verify any redirect targets remain within scope."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="Gobuster")
    findings: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _GOBUSTER_LINE_RE.fullmatch(line)
        if match is None:
            raise ValueError(f"Malformed Gobuster output at line {line_no}.")
        path, status_s, size_s, redirect = match.groups()
        entry: dict[str, Any] = {
            "path": path,
            "status": int(status_s),
            "size": int(size_s),
            "redirect": None,
        }
        if redirect is not None:
            resolved_redirect = urljoin(base_url, redirect.strip())
            validate_redirect_in_scope(
                resolved_redirect,
                allow_private=allow_private,
                allowed_scopes=allowed_scopes,
                resolver_fn=resolver_fn,
            )
            entry["redirect"] = resolved_redirect
        findings.append(entry)
    return {"tool": "gobuster", "findings": findings, "summary": {"count": len(findings)}}


def parse_ffuf_output(
    output: str | bytes,
    *,
    base_url: str,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
    max_bytes: int = _MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse FFUF JSON output and verify redirectlocation values remain within scope."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="FFUF")
    try:
        doc = json.loads(text, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed FFUF JSON output: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise ValueError("FFUF JSON output must be an object containing a 'results' list.")

    findings: list[dict[str, Any]] = []
    for item in doc["results"][:10_000]:
        if not isinstance(item, dict):
            raise ValueError("FFUF result entries must be JSON objects.")
        status = item.get("status")
        length = item.get("length", 0)
        url_val = item.get("url")
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ValueError("FFUF result has invalid HTTP status.")
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise ValueError("FFUF result has invalid length.")
        if not isinstance(url_val, str) or not url_val:
            raise ValueError("FFUF result is missing url.")
        validate_scan_url(
            url_val,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
        )
        redirect = item.get("redirectlocation")
        if isinstance(redirect, str) and redirect:
            validate_redirect_in_scope(
                urljoin(base_url, redirect),
                allow_private=allow_private,
                allowed_scopes=allowed_scopes,
                resolver_fn=resolver_fn,
            )
        findings.append({
            "url": url_val,
            "status": status,
            "length": length,
            "redirect": redirect or None,
        })
    return {"tool": "ffuf", "findings": findings, "summary": {"count": len(findings)}}


def parse_wfuzz_output(
    output: str | bytes,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
    max_bytes: int = _MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse Wfuzz JSON output and validate reported URLs remain in scope."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="Wfuzz")
    try:
        doc = json.loads(text, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed Wfuzz JSON output: {exc}") from exc
    if not isinstance(doc, list):
        raise ValueError("Wfuzz JSON output must be a list of results.")

    findings: list[dict[str, Any]] = []
    for item in doc[:10_000]:
        if not isinstance(item, dict):
            raise ValueError("Wfuzz result entries must be JSON objects.")
        code = item.get("code")
        url_val = item.get("url")
        if isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599:
            raise ValueError("Wfuzz result has invalid HTTP status code.")
        if not isinstance(url_val, str) or not url_val:
            raise ValueError("Wfuzz result is missing url.")
        validate_scan_url(
            url_val,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
        )
        findings.append({
            "url": url_val,
            "code": code,
            "chars": item.get("chars"),
            "lines": item.get("lines"),
            "words": item.get("words"),
            "payload": item.get("payload"),
        })
    return {"tool": "wfuzz", "findings": findings, "summary": {"count": len(findings)}}


def parse_whatweb_output(
    output: str | bytes,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
    max_bytes: int = _MAX_OUTPUT_BYTES,
) -> dict[str, Any]:
    """Parse WhatWeb JSON array or NDJSON output and validate reported targets."""
    _, text = _decode_strict_text(output, max_bytes=max_bytes, label="WhatWeb")
    stripped = text.strip()
    try:
        if stripped.startswith("["):
            records = json.loads(stripped, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
        else:
            records = [
                json.loads(line, object_pairs_hook=_unique_json_object, parse_constant=_reject_json_constant)
                for line in stripped.splitlines()
                if line.strip()
            ]
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Malformed WhatWeb JSON output: {exc}") from exc
    if not isinstance(records, list):
        raise ValueError("WhatWeb JSON output must decode to a list.")

    findings: list[dict[str, Any]] = []
    for item in records[:1000]:
        if not isinstance(item, dict):
            raise ValueError("WhatWeb records must be JSON objects.")
        target_val = item.get("target")
        http_status = item.get("http_status")
        if not isinstance(target_val, str) or not target_val:
            raise ValueError("WhatWeb record is missing target URL.")
        validate_scan_url(
            target_val,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
        )
        if http_status is not None and (isinstance(http_status, bool) or not isinstance(http_status, int) or not 100 <= http_status <= 599):
            raise ValueError("WhatWeb record has invalid http_status.")
        plugins = item.get("plugins")
        if plugins is not None and not isinstance(plugins, dict):
            raise ValueError("WhatWeb plugins field must be an object.")
        findings.append({
            "target": target_val,
            "http_status": http_status,
            "plugins": sorted(plugins.keys()) if isinstance(plugins, dict) else [],
        })
    return {"tool": "whatweb", "findings": findings, "summary": {"count": len(findings)}}


def _run_web_enum_tool(
    metadata: IntegrationMetadata,
    *,
    url: str,
    allowed_scopes: Sequence[str] | None,
    allow_private: bool,
    engagement_id: str | None,
    wordlist_path: str | None,
    threads: int,
    rate_limit: int | None,
    request_timeout: int,
    timeout: float,
    max_output_bytes: int,
    command_builder: Callable[[str, ValidatedWebTarget], list[str]],
    parser_fn: Callable[[bytes], dict[str, Any]],
    approval_callback: WebEnumApprovalCallback | None,
    which_fn: WhichLookup | None,
    resolver_fn: ResolverFn | None,
    cancellation_event: threading.Event | None,
    forbid_wordlist_chars: str = "",
) -> dict[str, Any]:
    ensure_process_tree_support()
    lookup = shutil.which if which_fn is None else which_fn
    executable = lookup(metadata.executable)
    if not executable:
        raise FileNotFoundError(f"{metadata.display_name} executable not found in PATH.")
    validated_exe = validate_trusted_executable(executable, (metadata.executable,))

    scope_snapshot = tuple(allowed_scopes or ())
    if not scope_snapshot:
        raise ValueError(f"An explicit matching scope is required for {metadata.display_name}.")
    clean_engagement = validate_optional_safe_text(engagement_id, field_name="engagement_id", max_len=256)
    _validate_web_enum_limits(
        threads=threads,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        rate_limit=rate_limit,
    )
    validated_target = validate_scan_url(
        url,
        allow_private=allow_private,
        allowed_scopes=scope_snapshot,
        resolver_fn=resolver_fn,
    )
    clean_wordlist: str | None = None
    if wordlist_path is not None:
        clean_wordlist = validate_local_input_file(
            wordlist_path,
            field_name="wordlist_path",
            max_bytes=_MAX_WORDLIST_BYTES,
            forbid_chars=forbid_wordlist_chars,
        )

    command = command_builder(validated_exe, validated_target)
    request = WebEnumApprovalRequest(
        tool_name=metadata.tool_name,
        url=validated_target.url,
        allowed_scopes=scope_snapshot,
        allow_private=allow_private,
        engagement_id=clean_engagement,
        resolved_ips=validated_target.host_validation.resolved_ips,
        pinned_targets=validated_target.host_validation.pinned_targets,
        wordlist_path=clean_wordlist,
        threads=threads,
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

    verify_pinned_web_target(
        validated_target,
        allow_private=allow_private,
        allowed_scopes=scope_snapshot,
        resolver_fn=resolver_fn,
    )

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
        "url": validated_target.url,
        "resolved_ips": list(validated_target.host_validation.resolved_ips),
        "command": command,
        "returncode": result.returncode,
        "scan": parsed,
        "provenance": build_provenance(
            source_tool=metadata.tool_name,
            source_integration=metadata.integration_module,
            raw_outputs=[result.stdout],
            request_digest=digest,
            engagement_id=clean_engagement,
            collection_status="completed",
            validation_status="validated_against_approved_web_scope",
        ),
    }


def detect_web_tool_version(
    metadata: IntegrationMetadata,
    *,
    version_args: Sequence[str] = ("--version",),
    which_fn: WhichLookup | None = None,
    approval_callback: Callable[[list[str]], bool] | None = None,
    timeout: float = 5.0,
) -> str:
    """Safely detect an installed web enumeration tool's version."""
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


def run_gobuster_scan(
    url: str,
    *,
    wordlist_path: str,
    threads: int = 5,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: WebEnumApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run an approved, scope-validated Gobuster directory enumeration scan."""
    clean_wl = validate_local_input_file(wordlist_path, field_name="wordlist_path", max_bytes=_MAX_WORDLIST_BYTES)
    return _run_web_enum_tool(
        GOBUSTER_METADATA,
        url=url,
        allowed_scopes=allowed_scopes,
        allow_private=allow_private,
        engagement_id=engagement_id,
        wordlist_path=clean_wl,
        threads=threads,
        rate_limit=None,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command_builder=lambda exe, target: _build_gobuster_command(
            exe, target, wordlist_path=clean_wl, threads=threads, request_timeout=request_timeout
        ),
        parser_fn=lambda raw: parse_gobuster_output(
            raw,
            base_url=url,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
            max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES),
        ),
        approval_callback=approval_callback,
        which_fn=which_fn,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
    )


def run_ffuf_scan(
    url: str,
    *,
    wordlist_path: str,
    threads: int = 5,
    rate_limit: int = 20,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: WebEnumApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run an approved, rate-limited FFUF web fuzzing scan."""
    clean_wl = validate_local_input_file(wordlist_path, field_name="wordlist_path", max_bytes=_MAX_WORDLIST_BYTES)
    return _run_web_enum_tool(
        FFUF_METADATA,
        url=url,
        allowed_scopes=allowed_scopes,
        allow_private=allow_private,
        engagement_id=engagement_id,
        wordlist_path=clean_wl,
        threads=threads,
        rate_limit=rate_limit,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command_builder=lambda exe, target: _build_ffuf_command(
            exe, target, wordlist_path=clean_wl, threads=threads, rate_limit=rate_limit, request_timeout=request_timeout
        ),
        parser_fn=lambda raw: parse_ffuf_output(
            raw,
            base_url=url,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
            max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES),
        ),
        approval_callback=approval_callback,
        which_fn=which_fn,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
    )


def run_wfuzz_scan(
    url: str,
    *,
    wordlist_path: str,
    threads: int = 5,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: WebEnumApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run an approved Wfuzz web enumeration scan (rejects payload/wordlist delimiter injection)."""
    clean_wl = validate_local_input_file(
        wordlist_path,
        field_name="wordlist_path",
        max_bytes=_MAX_WORDLIST_BYTES,
        forbid_chars=",",
    )
    return _run_web_enum_tool(
        WFUZZ_METADATA,
        url=url,
        allowed_scopes=allowed_scopes,
        allow_private=allow_private,
        engagement_id=engagement_id,
        wordlist_path=clean_wl,
        threads=threads,
        rate_limit=None,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command_builder=lambda exe, target: _build_wfuzz_command(
            exe, target, wordlist_path=clean_wl, threads=threads, request_timeout=request_timeout
        ),
        parser_fn=lambda raw: parse_wfuzz_output(
            raw,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
            max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES),
        ),
        approval_callback=approval_callback,
        which_fn=which_fn,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
        forbid_wordlist_chars=",",
    )


def run_whatweb_scan(
    url: str,
    *,
    aggression: int = 1,
    threads: int = 5,
    request_timeout: int = 10,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    engagement_id: str | None = None,
    approval_callback: WebEnumApprovalCallback | None = None,
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run an approved WhatWeb technology identification scan with redirects disabled."""
    if isinstance(aggression, bool) or not isinstance(aggression, int) or not 1 <= aggression <= 3:
        raise ValueError("aggression must be an integer between 1 and 3.")
    return _run_web_enum_tool(
        WHATWEB_METADATA,
        url=url,
        allowed_scopes=allowed_scopes,
        allow_private=allow_private,
        engagement_id=engagement_id,
        wordlist_path=None,
        threads=threads,
        rate_limit=None,
        request_timeout=request_timeout,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        command_builder=lambda exe, target: _build_whatweb_command(
            exe, target, aggression=aggression, threads=threads, request_timeout=request_timeout
        ),
        parser_fn=lambda raw: parse_whatweb_output(
            raw,
            allow_private=allow_private,
            allowed_scopes=allowed_scopes,
            resolver_fn=resolver_fn,
            max_bytes=min(max_output_bytes, _MAX_OUTPUT_BYTES),
        ),
        approval_callback=approval_callback,
        which_fn=which_fn,
        resolver_fn=resolver_fn,
        cancellation_event=cancellation_event,
    )


__all__ = [
    "FFUF_METADATA",
    "GOBUSTER_METADATA",
    "WFUZZ_METADATA",
    "WHATWEB_METADATA",
    "WebEnumApprovalCallback",
    "WebEnumApprovalRequest",
    "detect_web_tool_version",
    "parse_ffuf_output",
    "parse_gobuster_output",
    "parse_wfuzz_output",
    "parse_whatweb_output",
    "run_ffuf_scan",
    "run_gobuster_scan",
    "run_wfuzz_scan",
    "run_whatweb_scan",
]
