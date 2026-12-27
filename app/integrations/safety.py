"""Target scope validation and bounded POSIX process-group execution.

External-tool execution intentionally fails closed on non-POSIX systems until a
tested whole-process-tree termination implementation is available there.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import ipaddress
import os
import re
import selectors
import signal
import socket
import subprocess
import tempfile
import threading
import time
import warnings
from hashlib import sha256

_MAX_CIDR_HOSTS = 256
_MAX_SCAN_TIMEOUT = 300.0
_MIN_SCAN_TIMEOUT = 1.0
_MIN_REMAINING_TIMEOUT = 0.01
_MAX_OUTPUT_BYTES = 2_000_000
_MIN_OUTPUT_BYTES = 1024
_POSIX_PROCESS_GROUPS = (os.name == "posix")
_IPV4_MAPPED_V6_NET = ipaddress.IPv6Network("::ffff:0:0/96")

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

_ALWAYS_BLOCKED_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),       # Unspecified / "this" network
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.IPv4Network("224.0.0.0/4"),     # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),     # Reserved / future use
    ipaddress.IPv4Network("255.255.255.255/32"),
)

_ALWAYS_BLOCKED_V6 = (
    ipaddress.IPv6Network("::/128"),          # Unspecified
    ipaddress.IPv6Network("fe80::/10"),       # Link-local
    ipaddress.IPv6Network("ff00::/8"),        # Multicast
)

_PRIVATE_OR_INTERNAL_V4 = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),   # CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),     # Loopback
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),   # Benchmarking
)

_PRIVATE_OR_INTERNAL_V6 = (
    ipaddress.IPv6Network("::1/128"),         # Loopback
    ipaddress.IPv6Network("fc00::/7"),        # Unique local addresses
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
ResolverFn = Callable[[str], Sequence[str]]


class ApprovalRequiredError(PermissionError):
    """Raised when external tool execution lacks explicit user approval."""


class ScanTimeoutError(TimeoutError):
    """Raised when an external scan subprocess exceeds its allowed timeout."""


class OutputLimitExceededError(ValueError):
    """Raised when an external scan subprocess exceeds bounded output limits."""

    def __init__(self, message: str, *, captured_bytes: int) -> None:
        super().__init__(message)
        self.captured_bytes = captured_bytes


class ScanCancelledError(RuntimeError):
    """Raised when a running or queued external scan is cancelled."""


class UnsupportedPlatformError(RuntimeError):
    """Raised when safe process-tree cleanup is unavailable on this platform."""


class ProcessCleanupError(RuntimeError):
    """Raised when a child process group could not be terminated or reaped cleanly."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """Validated and scope-checked scan target with pinned execution targets."""

    raw_target: str
    target_kind: str  # "ip" | "cidr" | "hostname"
    resolved_ips: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    is_private: bool
    has_ipv6: bool


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Bounded result from an approved subprocess execution."""

    argv: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes


_EXECUTION_APPROVAL_ISSUER = object()


class ExecutionApproval:
    """Single-use permission bound to one command and its execution limits."""

    __slots__ = (
        "_argv_digest", "_timeout", "_max_output_bytes", "_context_digest",
        "_allow_subsecond", "_used", "_lock", "_issuer",
    )

    def __init__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        max_output_bytes: int,
        context_digest: str,
        _issuer: object,
        allow_subsecond: bool = False,
    ) -> None:
        if _issuer is not _EXECUTION_APPROVAL_ISSUER:
            raise TypeError("Execution approvals can only be issued after request approval.")
        object.__setattr__(self, "_argv_digest", _argv_fingerprint(argv))
        object.__setattr__(self, "_timeout", float(timeout))
        object.__setattr__(self, "_max_output_bytes", int(max_output_bytes))
        object.__setattr__(self, "_context_digest", context_digest)
        object.__setattr__(self, "_allow_subsecond", bool(allow_subsecond))
        object.__setattr__(self, "_used", False)
        object.__setattr__(self, "_lock", threading.Lock())
        object.__setattr__(self, "_issuer", _issuer)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Execution approval fields are immutable after issuance.")

    def consume(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        max_output_bytes: int,
        context_digest: str,
    ) -> None:
        lock = getattr(self, "_lock", None)
        if not isinstance(lock, type(threading.Lock())):
            raise ApprovalRequiredError("Execution approval is invalid or was already used.")
        with lock:
            try:
                matches = (
                    type(self) is ExecutionApproval
                    and self._issuer is _EXECUTION_APPROVAL_ISSUER
                    and isinstance(self._argv_digest, str)
                    and self._argv_digest == _argv_fingerprint(argv)
                    and isinstance(self._timeout, float)
                    and self._timeout == float(timeout)
                    and isinstance(self._max_output_bytes, int)
                    and not isinstance(self._max_output_bytes, bool)
                    and self._max_output_bytes == int(max_output_bytes)
                    and isinstance(self._context_digest, str)
                    and self._context_digest == context_digest
                    and isinstance(self._allow_subsecond, bool)
                    and isinstance(self._used, bool)
                    and isinstance(self._lock, type(threading.Lock()))
                )
            except (AttributeError, TypeError, ValueError):
                matches = False
            if not matches or self._used:
                raise ApprovalRequiredError("Execution approval does not match this command or was already used.")
            object.__setattr__(self, "_used", True)


def _argv_fingerprint(argv: Sequence[str]) -> str:
    return sha256("\0".join(argv).encode("utf-8")).hexdigest()


def _issue_execution_approval(
    argv: Sequence[str],
    *,
    timeout: float,
    max_output_bytes: int,
    context_digest: str,
    allow_subsecond: bool = False,
) -> ExecutionApproval:
    """Internal issuer used by an adapter only after its typed request is approved."""
    return ExecutionApproval(
        argv,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        context_digest=context_digest,
        _issuer=_EXECUTION_APPROVAL_ISSUER,
        allow_subsecond=allow_subsecond,
    )


def ensure_process_tree_support() -> None:
    """Fail closed unless POSIX process groups are available and supported."""
    if not _POSIX_PROCESS_GROUPS:
        raise UnsupportedPlatformError(
            "Safe external-tool execution currently supports POSIX process groups only."
        )


def _is_always_blocked_ip(ip_obj: IPAddress) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return _is_always_blocked_ip(mapped)
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        return True
    nets = _ALWAYS_BLOCKED_V4 if ip_obj.version == 4 else _ALWAYS_BLOCKED_V6
    return any(ip_obj in net for net in nets)


def _is_private_or_internal_ip(ip_obj: IPAddress) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        return _is_private_or_internal_ip(mapped)
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or not ip_obj.is_global:
        return True
    nets = _PRIVATE_OR_INTERNAL_V4 if ip_obj.version == 4 else _PRIVATE_OR_INTERNAL_V6
    return any(ip_obj in net for net in nets)


def _network_overlaps_any(net: IPNetwork, candidates: tuple[IPNetwork, ...]) -> bool:
    return any(net.version == c.version and net.overlaps(c) for c in candidates)


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    stripped = host[:-1] if host.endswith(".") else host
    if not stripped:
        return False
    labels = stripped.split(".")
    return all(_HOSTNAME_LABEL_RE.match(label) for label in labels)


def _default_resolve_host(host: str) -> list[str]:
    try:
        addr_info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve hostname {host!r}: {exc}") from exc

    ips: list[str] = []
    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0].split("%")[0]
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise ValueError(f"No IP addresses resolved for hostname {host!r}.")
    return ips


def _parse_allowed_scopes(
    allowed_scopes: Sequence[str] | None,
) -> tuple[list[IPNetwork], list[str]]:
    scope_nets: list[IPNetwork] = []
    scope_hosts: list[str] = []
    if not allowed_scopes:
        return scope_nets, scope_hosts

    for raw_entry in allowed_scopes:
        entry = raw_entry.strip()
        if not entry or any(ch.isspace() or ord(ch) < 32 for ch in entry):
            raise ValueError(f"Invalid scope entry: {raw_entry!r}")
        if entry.startswith("-"):
            raise ValueError(f"Invalid scope entry starting with '-': {raw_entry!r}")
        try:
            net = ipaddress.ip_network(entry, strict=False)
            scope_nets.append(net)
            continue
        except ValueError:
            pass
        host_norm = entry.rstrip(".").lower()
        if not _is_valid_hostname(host_norm):
            raise ValueError(f"Invalid scope entry (expected IP, CIDR, or hostname): {raw_entry!r}")
        scope_hosts.append(host_norm)

    return scope_nets, scope_hosts


def _ip_in_scope_nets(ip_obj: IPAddress, scope_nets: Sequence[IPNetwork]) -> bool:
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None and _ip_in_scope_nets(mapped, scope_nets):
        return True
    return any(ip_obj.version == net.version and ip_obj in net for net in scope_nets)


def _mapped_ipv4_network(net: IPNetwork) -> ipaddress.IPv4Network | None:
    """Return the embedded IPv4Network if an IPv6 CIDR lies inside ::ffff:0:0/96."""
    if net.version != 6 or net.prefixlen < 96 or not net.subnet_of(_IPV4_MAPPED_V6_NET):
        return None
    v4_start = int(net.network_address) & 0xFFFFFFFF
    return ipaddress.IPv4Network((v4_start, net.prefixlen - 96), strict=False)


def _net_in_scope_nets(net: IPNetwork, scope_nets: Sequence[IPNetwork]) -> bool:
    if any(net.version == s.version and net.subnet_of(s) for s in scope_nets):
        return True
    mapped = _mapped_ipv4_network(net)
    if mapped is not None:
        return any(s.version == 4 and mapped.subnet_of(s) for s in scope_nets)
    return False


def _validate_resolved_ips(
    raw_ips: Sequence[str],
    *,
    allow_private: bool,
    scope_nets: Sequence[IPNetwork],
    host_authorized_by_name: bool,
    has_scope_restriction: bool,
) -> tuple[tuple[IPAddress, ...], bool]:
    if not raw_ips:
        raise ValueError("Target did not resolve to any IP addresses.")

    parsed_ips: list[IPAddress] = []
    seen: set[str] = set()
    for raw in raw_ips:
        ip_str = str(raw).split("%")[0].strip()
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError(f"Invalid resolved IP address {raw!r}.") from exc
        if str(ip_obj) not in seen:
            seen.add(str(ip_obj))
            parsed_ips.append(ip_obj)

    for ip_obj in parsed_ips:
        if _is_always_blocked_ip(ip_obj):
            raise ValueError(f"Blocked non-routable/link-local/multicast IP address: {ip_obj}")

    private_flags = [_is_private_or_internal_ip(ip_obj) for ip_obj in parsed_ips]
    if any(private_flags) and not all(private_flags):
        raise ValueError(
            "Rejected mixed public and private/internal DNS response for target."
        )

    is_private = all(private_flags)
    if is_private:
        if not allow_private or not has_scope_restriction:
            raise ValueError(
                "Private, loopback, and internal targets require explicit authorization "
                "(both allow_private=True and matching allowed_scopes)."
            )
        for ip_obj in parsed_ips:
            if not (host_authorized_by_name or _ip_in_scope_nets(ip_obj, scope_nets)):
                raise ValueError(
                    f"Private/internal IP {ip_obj} is outside authorized allowed_scopes."
                )
    elif has_scope_restriction:
        for ip_obj in parsed_ips:
            if not (host_authorized_by_name or _ip_in_scope_nets(ip_obj, scope_nets)):
                raise ValueError(f"Target IP {ip_obj} is outside authorized allowed_scopes.")

    return tuple(parsed_ips), is_private


def validate_scan_target(
    target: str,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
) -> ValidatedTarget:
    """
    Validate scan target syntax, bounds, authorization scope, and DNS resolution.

    Never passes raw hostnames back for independent tool DNS resolution: hostnames
    are resolved here, checked for mixed/unsafe answers, and pinned to validated IPs.
    """
    if not isinstance(target, str):
        raise ValueError("Target must be a string.")
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")
    if cleaned != target or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Target contains invalid whitespace or control characters.")
    if cleaned.startswith("-"):
        raise ValueError("Target cannot start with '-' (option injection rejected).")
    if any(sym in cleaned for sym in ("://", "/", "@", "\\", ";", "&", "|", "`", "$", ",")):
        # Allow '/' only for valid CIDR notation below.
        if "/" not in cleaned or any(sym in cleaned for sym in ("://", "@", "\\", ";", "&", "|", "`", "$", ",")):
            raise ValueError(f"Target contains disallowed URL or shell syntax: {target!r}")

    scope_nets, scope_hosts = _parse_allowed_scopes(allowed_scopes)
    has_scope_restriction = bool(scope_nets or scope_hosts)
    if not has_scope_restriction:
        raise ValueError("An explicit matching allowed scope is required for every active scan target.")

    # 1. Single IP address
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_always_blocked_ip(ip_obj):
            raise ValueError(f"Blocked non-routable/link-local/multicast IP address: {ip_obj}")
        is_private = _is_private_or_internal_ip(ip_obj)
        if is_private:
            if not allow_private or not scope_nets or not _ip_in_scope_nets(ip_obj, scope_nets):
                raise ValueError(
                    "Private, loopback, and internal targets require explicit authorization "
                    "(both allow_private=True and matching IP/CIDR in allowed_scopes)."
                )
        elif not _ip_in_scope_nets(ip_obj, scope_nets):
            raise ValueError(f"Target IP {ip_obj} is outside authorized allowed_scopes.")

        ip_str = str(ip_obj)
        return ValidatedTarget(
            raw_target=cleaned,
            target_kind="ip",
            resolved_ips=(ip_str,),
            pinned_targets=(ip_str,),
            is_private=is_private,
            has_ipv6=ip_obj.version == 6,
        )

    # 2. Bounded CIDR range
    if "/" in cleaned:
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR target {target!r}: {exc}") from exc

        if net.num_addresses > _MAX_CIDR_HOSTS:
            raise ValueError(
                f"CIDR target {net} ({net.num_addresses} addresses) exceeds maximum "
                f"allowed scope size ({_MAX_CIDR_HOSTS} addresses)."
            )

        blocked_nets = _ALWAYS_BLOCKED_V4 if net.version == 4 else _ALWAYS_BLOCKED_V6
        if (
            net.is_link_local
            or net.is_multicast
            or net.is_unspecified
            or _network_overlaps_any(net, blocked_nets)
        ):
            raise ValueError(f"Blocked CIDR target overlapping reserved/link-local/multicast range: {net}")

        mapped_v4 = _mapped_ipv4_network(net)
        if net.version == 6 and net.prefixlen < 96 and net.overlaps(_IPV4_MAPPED_V6_NET):
            raise ValueError(f"Blocked CIDR target spanning IPv4-mapped reserved ranges: {net}")
        if mapped_v4 is not None and (
            mapped_v4.is_link_local
            or mapped_v4.is_multicast
            or mapped_v4.is_unspecified
            or _network_overlaps_any(mapped_v4, _ALWAYS_BLOCKED_V4)
        ):
            raise ValueError(f"Blocked IPv4-mapped CIDR overlapping reserved/link-local/multicast range: {net}")

        priv_nets = _PRIVATE_OR_INTERNAL_V4 if net.version == 4 else _PRIVATE_OR_INTERNAL_V6
        is_private = (
            not net.is_global
            or net.is_private
            or net.is_loopback
            or net.is_reserved
            or _network_overlaps_any(net, priv_nets)
            or (
                mapped_v4 is not None
                and (
                    not mapped_v4.is_global
                    or mapped_v4.is_private
                    or mapped_v4.is_loopback
                    or mapped_v4.is_reserved
                    or _network_overlaps_any(mapped_v4, _PRIVATE_OR_INTERNAL_V4)
                )
            )
        )

        # Reject CIDRs that span both private/internal and public address space.
        if is_private and (net.is_global or (mapped_v4 is not None and mapped_v4.is_global)):
            raise ValueError(f"Rejected mixed public and private CIDR target: {net}")

        if is_private:
            if not allow_private or not scope_nets or not _net_in_scope_nets(net, scope_nets):
                raise ValueError(
                    "Private, loopback, and internal CIDR targets require explicit authorization "
                    "(both allow_private=True and matching CIDR in allowed_scopes)."
                )
        elif not _net_in_scope_nets(net, scope_nets):
            raise ValueError(f"CIDR target {net} is outside authorized allowed_scopes.")

        net_str = str(net)
        return ValidatedTarget(
            raw_target=cleaned,
            target_kind="cidr",
            resolved_ips=(str(net.network_address),),
            pinned_targets=(net_str,),
            is_private=is_private,
            has_ipv6=net.version == 6,
        )

    # 3. Hostname (resolve all IPs, reject unsafe/mixed, pin validated IP)
    if not _is_valid_hostname(cleaned):
        raise ValueError(f"Invalid target hostname or IP: {target!r}")

    lower_host = cleaned.rstrip(".").lower()
    if lower_host == "metadata.google.internal" or lower_host.endswith(".metadata.google.internal"):
        raise ValueError(f"Blocked cloud metadata hostname: {cleaned}")

    host_authorized_by_name = lower_host in scope_hosts
    resolve = _default_resolve_host if resolver_fn is None else resolver_fn
    raw_ips = list(resolve(cleaned))
    parsed_ips, is_private = _validate_resolved_ips(
        raw_ips,
        allow_private=allow_private,
        scope_nets=scope_nets,
        host_authorized_by_name=host_authorized_by_name,
        has_scope_restriction=has_scope_restriction,
    )

    # Pin every validated answer. The adapter runs IPv4 and IPv6 in separate
    # Nmap invocations because Nmap's -6 switch is family-specific.
    pinned = tuple(str(ip) for ip in parsed_ips)

    return ValidatedTarget(
        raw_target=cleaned,
        target_kind="hostname",
        resolved_ips=tuple(str(ip) for ip in parsed_ips),
        pinned_targets=pinned,
        is_private=is_private,
        has_ipv6=any(ip.version == 6 for ip in parsed_ips),
    )


def verify_pinned_target(
    validated: ValidatedTarget,
    *,
    allow_private: bool = False,
    allowed_scopes: Sequence[str] | None = None,
    resolver_fn: ResolverFn | None = None,
) -> None:
    """
    Re-verify hostname DNS resolution immediately prior to process execution
    to detect DNS rebinding between validation/approval and execution.
    """
    if validated.target_kind != "hostname":
        return

    rechecked = validate_scan_target(
        validated.raw_target,
        allow_private=allow_private,
        allowed_scopes=allowed_scopes,
        resolver_fn=resolver_fn,
    )
    if set(rechecked.resolved_ips) != set(validated.resolved_ips):
        raise ValueError(
            f"DNS rebinding detected for {validated.raw_target!r}: "
            f"resolved IPs changed from {validated.resolved_ips} to {rechecked.resolved_ips}."
        )


def _sanitized_subprocess_env() -> dict[str, str]:
    """Build a minimal environment so secrets and proxy variables do not leak to scanners."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
    }


def _terminate_process(proc: subprocess.Popen[bytes]) -> str | None:
    """Terminate the POSIX process group, escalating even if its leader exits.

    Returns a diagnostic message if termination or reaping fails; returns ``None``
    when the child and its process group have exited or been reaped.
    """
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int) or pid <= 0:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=0.5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except (OSError, subprocess.TimeoutExpired):
                return "Failed to terminate or reap mocked subprocess."
        return None

    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        # Continue to reap the direct child even if group signalling fails.
        pass

    grace_deadline = time.monotonic() + 0.5
    while time.monotonic() < grace_deadline:
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            break
        except OSError:
            break

        if proc.poll() is None:
            try:
                proc.wait(timeout=min(0.05, grace_deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        else:
            time.sleep(0.01)

    # Always escalate the group, not only when the direct child timed out.
    killpg_error: OSError | None = None
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        killpg_error = exc

    if proc.poll() is None:
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            return f"Child process {pid} survived SIGKILL wait timeout."

    if proc.poll() is None:
        return f"Child process {pid} could not be reaped."
    if killpg_error is not None:
        return f"Process group {pid} SIGKILL failed: {killpg_error}"
    return None


def run_tool_command(
    argv: Sequence[str],
    *,
    timeout: float = 60.0,
    max_output_bytes: int = _MAX_OUTPUT_BYTES,
    approval: ExecutionApproval | None = None,
    approval_context_digest: str = "",
    cancellation_event: threading.Event | None = None,
) -> CommandResult:
    """
    Execute an external tool command with argument arrays, explicit approval,
    wall-clock timeout, and streaming bounded output collection.
    """
    ensure_process_tree_support()
    if cancellation_event is not None and cancellation_event.is_set():
        raise ScanCancelledError("Scan cancelled before process launch.")
    if not argv:
        raise ValueError("Command argument array cannot be empty.")
    cmd = list(argv)
    for arg in cmd:
        if not isinstance(arg, str) or not arg or "\x00" in arg:
            raise ValueError("All command arguments must be non-empty strings without NUL bytes.")

    if type(approval) is not ExecutionApproval:
        raise ApprovalRequiredError("A typed, request-bound execution approval is required.")

    min_timeout = _MIN_REMAINING_TIMEOUT if getattr(approval, "_allow_subsecond", False) else _MIN_SCAN_TIMEOUT
    if isinstance(timeout, bool) or not (min_timeout <= float(timeout) <= _MAX_SCAN_TIMEOUT):
        raise ValueError(
            f"Timeout must be between {min_timeout} and {_MAX_SCAN_TIMEOUT} seconds."
        )
    if isinstance(max_output_bytes, bool) or not (_MIN_OUTPUT_BYTES <= int(max_output_bytes) <= 10_000_000):
        raise ValueError("max_output_bytes must be between 1024 and 10000000 bytes.")

    approval.consume(
        cmd,
        timeout=float(timeout),
        max_output_bytes=int(max_output_bytes),
        context_digest=approval_context_digest,
    )

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        start_new_session=True,
        env=_sanitized_subprocess_env(),
        cwd=tempfile.gettempdir(),
    )

    sel: selectors.BaseSelector | None = None
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    deadline = time.monotonic() + float(timeout)

    process_completed = False
    cleanup_error: str | None = None

    def terminate_group() -> str | None:
        nonlocal cleanup_error
        if cleanup_error is None:
            cleanup_error = _terminate_process(proc)
        return cleanup_error

    raised_exc: BaseException | None = None
    try:
        sel = selectors.DefaultSelector()
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")

        while sel.get_map():
            if cancellation_event is not None and cancellation_event.is_set():
                raise ScanCancelledError("Scan cancelled while process was running.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScanTimeoutError(f"Command exceeded timeout of {timeout}s.")

            events = sel.select(timeout=min(remaining, 0.25))
            if not events:
                continue

            for key, _ in events:
                while True:
                    try:
                        chunk = os.read(key.fd, 16384)
                    except BlockingIOError:
                        break
                    if not chunk:
                        sel.unregister(key.fileobj)
                        break

                    captured = len(stdout_buf) + len(stderr_buf)
                    remaining_output = int(max_output_bytes) - captured
                    if remaining_output <= 0:
                        raise OutputLimitExceededError(
                            f"Subprocess output reached limit ({max_output_bytes} bytes); process terminated.",
                            captured_bytes=captured,
                        )
                    kept_chunk = chunk[:remaining_output]
                    if key.data == "stdout":
                        stdout_buf.extend(kept_chunk)
                    else:
                        stderr_buf.extend(kept_chunk)

                    captured += len(kept_chunk)
                    if len(kept_chunk) != len(chunk) or captured >= int(max_output_bytes):
                        raise OutputLimitExceededError(
                            f"Subprocess output reached limit ({max_output_bytes} bytes); process terminated.",
                            captured_bytes=captured,
                        )

        while True:
            if cancellation_event is not None and cancellation_event.is_set():
                raise ScanCancelledError("Scan cancelled while process was running.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScanTimeoutError(f"Command exceeded timeout of {timeout}s.")
            try:
                returncode = proc.wait(timeout=min(remaining, 0.1))
                process_completed = True
                break
            except subprocess.TimeoutExpired:
                continue

        return CommandResult(
            argv=tuple(cmd),
            returncode=returncode,
            stdout=bytes(stdout_buf),
            stderr=bytes(stderr_buf),
        )
    except BaseException as exc:
        raised_exc = exc
        raise
    finally:
        if not process_completed:
            err = terminate_group()
            if err is not None:
                if raised_exc is not None:
                    setattr(raised_exc, "cleanup_error", err)
                    warnings.warn(err, RuntimeWarning, stacklevel=2)
                else:
                    raise ProcessCleanupError(err)
        if sel is not None:
            sel.close()
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


__all__ = [
    "ApprovalRequiredError",
    "CommandResult",
    "OutputLimitExceededError",
    "ProcessCleanupError",
    "ResolverFn",
    "ScanCancelledError",
    "ScanTimeoutError",
    "UnsupportedPlatformError",
    "ValidatedTarget",
    "run_tool_command",
    "validate_scan_target",
    "verify_pinned_target",
]
