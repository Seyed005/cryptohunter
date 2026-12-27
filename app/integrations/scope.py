"""Shared URL, file, redirect, and capture-source scope validation built on safety.py."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import os
from pathlib import Path
from urllib.parse import urlsplit

from app.integrations.safety import (
    ResolverFn,
    ValidatedTarget,
    validate_scan_target,
    verify_pinned_target,
)

_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})
_MAX_URL_LENGTH = 2048


@dataclass(frozen=True, slots=True)
class ValidatedWebTarget:
    """Validated HTTP/HTTPS target bound to safety.ValidatedTarget scope checks."""

    url: str
    scheme: str
    host: str
    port: int
    path: str
    host_validation: ValidatedTarget


def validate_scan_url(
    url: str,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
) -> ValidatedWebTarget:
    """Validate an HTTP/HTTPS target URL and enforce safety.validate_scan_target on its host."""
    if not isinstance(url, str) or not url or url.strip() != url:
        raise ValueError("Target URL must be a non-empty string without leading/trailing whitespace.")
    if len(url) > _MAX_URL_LENGTH:
        raise ValueError(f"Target URL exceeds maximum length ({_MAX_URL_LENGTH}).")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("Target URL contains invalid whitespace or control characters.")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        raise ValueError("Target URL must use http:// or https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URL cannot embed credentials.")
    if parsed.fragment:
        raise ValueError("Target URL cannot contain fragments.")
    if not parsed.hostname:
        raise ValueError("Target URL must include a valid hostname or IP.")
    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("Target URL contains an invalid port.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("Target URL port must be in 1..65535.")

    host = parsed.hostname
    host_validation = validate_scan_target(
        host,
        allow_private=allow_private,
        allowed_scopes=allowed_scopes,
        resolver_fn=resolver_fn,
    )
    normalized_path = parsed.path or "/"
    return ValidatedWebTarget(
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        path=normalized_path,
        host_validation=host_validation,
    )


def verify_pinned_web_target(
    validated: ValidatedWebTarget,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
) -> None:
    """Re-verify web target DNS resolution right before subprocess launch."""
    verify_pinned_target(
        validated.host_validation,
        allow_private=allow_private,
        allowed_scopes=allowed_scopes,
        resolver_fn=resolver_fn,
    )


def validate_redirect_in_scope(
    redirect_url: str,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
) -> ValidatedWebTarget:
    """Verify an observed redirect URL stays strictly inside authorized scope."""
    return validate_scan_url(
        redirect_url,
        allow_private=allow_private,
        allowed_scopes=allowed_scopes,
        resolver_fn=resolver_fn,
    )


def validate_local_input_file(
    file_path: str,
    *,
    field_name: str = "input_file",
    max_bytes: int = 20_000_000,
    allowed_extensions: Sequence[str] | None = None,
    forbid_chars: str = "",
) -> str:
    """Validate that a local input file exists, is not a symlink, and is within size limits."""
    if not isinstance(file_path, str) or not file_path or file_path.strip() != file_path:
        raise ValueError(f"{field_name} must be a non-empty file path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in file_path):
        raise ValueError(f"{field_name} contains invalid control characters.")
    if forbid_chars and any(ch in file_path for ch in forbid_chars):
        raise ValueError(f"{field_name} contains disallowed delimiter characters.")
    if ".." in Path(file_path).parts:
        raise ValueError(f"{field_name} cannot contain '..' traversal segments.")

    path = Path(file_path)
    if path.is_symlink():
        raise ValueError(f"{field_name} cannot be a symbolic link.")
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"{field_name} does not exist or is not a regular file: {file_path}")
    resolved = str(path.resolve())
    if allowed_extensions is not None:
        lower_ext = path.suffix.lower()
        if lower_ext not in {ext.lower() for ext in allowed_extensions}:
            raise ValueError(f"{field_name} extension {lower_ext!r} is not allowed.")
    size = os.path.getsize(resolved)
    if size <= 0 or size > max_bytes:
        raise ValueError(f"{field_name} size ({size} bytes) must be between 1 and {max_bytes} bytes.")
    return resolved


__all__ = [
    "ValidatedWebTarget",
    "validate_local_input_file",
    "validate_redirect_in_scope",
    "validate_scan_url",
    "verify_pinned_web_target",
]
