"""Non-privileged Masscan planning; this module never executes Masscan.

Plans are previews, not authorization. The future broker must reconstruct and
independently validate the canonical document and signed human authorization.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import ipaddress
from itertools import islice
import json
import os
import re
import shutil
import uuid
from typing import Any, Protocol

from app.integrations.discovery import WhichLookup
from app.integrations.masscan_authorization import (
    EngagementAuthorizationEngine,
    PortPermission,
    ValidatedEngagement,
    canonical_json_bytes,
)
from app.integrations.safety import ResolverFn, ValidatedTarget, validate_scan_target

DEFAULT_RATE_PPS = 100
MAX_RATE_PPS = 100
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_OUTPUT_BYTES = 2_000_000
MAX_TARGETS = 256
MAX_PORTS = 1024
MAX_TARGET_PORT_PAIRS = 65_536
MAX_EXCLUSIONS = 256
MASSCAN_VERSION = "1.3.2"
PLAN_SCHEMA_VERSION = 1
MOUNT_POLICY_ID = "masscan-bwrap-v1-unverified"
ENVIRONMENT_POLICY_ID = "masscan-env-v1-unverified"
CAPABILITY_PROFILE_ID = "masscan-cap-net-raw-v1-unverified"
OUTPUT_POLICY_ID = "masscan-json-v1-unverified"
RUNTIME_MANIFEST_ID = "masscan-runtime-unverified"
BROKER_IDENTITY_ID = "cryptohunter-masscan-broker-v1-unverified"
# Display-only preview identity used when no Masscan binary is installed. It is
# never a verified executable identity: version_source marks it unresolved and
# execution_eligible stays False, so the broker can never accept it for launch.
UNRESOLVED_VERSION_SOURCE = "preview_default_unresolved_binary"
UNVERIFIED_VERSION_SOURCE = "preview_default_unverified_version"
UNRESOLVED_MASSCAN_PATH = "/usr/bin/masscan"
UNRESOLVED_MASSCAN_SHA256 = hashlib.sha256(b"cryptohunter-unresolved-masscan-preview-v1").hexdigest()
SANDBOX_OUTPUT_PATH = "/run/cryptohunter-masscan/results.json"

_PORT_RE = re.compile(r"^[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*$")
_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,31}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x1b]")


class CapabilitySafety(str, Enum):
    SAFE = "safe"
    ADVANCED = "advanced_validated"
    RESTRICTED = "restricted_owner_approval"
    PROHIBITED = "prohibited"


class CapabilityStatus(str, Enum):
    DOCUMENTED = "documented"
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    UNSUPPORTED = "unsupported"
    PROHIBITED = "prohibited"


@dataclass(frozen=True, slots=True)
class MasscanCapability:
    name: str
    native_option: str
    parameter_schema: str
    supported_versions: tuple[str, ...]
    documentation_reference: str
    verification_status: CapabilityStatus
    safety: CapabilitySafety
    validation_id: str
    requires_additional_approval: bool = False

    def is_verified_for(self, version: str) -> bool:
        return self.verification_status is CapabilityStatus.VERIFIED and version in self.supported_versions


# Documentation claims are exact-version scoped. None is marked VERIFIED here:
# this checkout has no approved executable-level capability verification.
MASSCAN_CAPABILITIES: tuple[MasscanCapability, ...] = (
    MasscanCapability("targets", "<IP|RANGE>", "tuple[validated_numeric_target,...]", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 manual: target specification", CapabilityStatus.DOCUMENTED,
                      CapabilitySafety.SAFE, "numeric_targets_v1"),
    MasscanCapability("ports", "--ports", "tuple[PortPermission,...]", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 manual: -p/--ports", CapabilityStatus.DOCUMENTED,
                      CapabilitySafety.SAFE, "explicit_ports_v1"),
    MasscanCapability("rate", "--rate", "integer[1..100]", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 manual: --rate", CapabilityStatus.DOCUMENTED,
                      CapabilitySafety.SAFE, "rate_ceiling_100_v1"),
    MasscanCapability("adapter", "--adapter", "validated_interface_name", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 manual: --adapter", CapabilityStatus.UNVERIFIED,
                      CapabilitySafety.ADVANCED, "interface_allowlist_v1"),
    MasscanCapability("exclude", "--exclude", "tuple[numeric_ip_or_cidr,...]", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 manual: --exclude", CapabilityStatus.UNVERIFIED,
                      CapabilitySafety.ADVANCED, "scope_bound_exclusions_v1"),
    MasscanCapability("json_output", "-oJ", "broker_managed_json_destination", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 manual: JSON output", CapabilityStatus.UNVERIFIED,
                      CapabilitySafety.SAFE, "fixed_json_output_v1"),
    MasscanCapability("randomized_order", "built-in", "intrinsic", (MASSCAN_VERSION,),
                      "Masscan 1.3.2 behavior; cannot be disabled by this adapter", CapabilityStatus.DOCUMENTED,
                      CapabilitySafety.SAFE, "intrinsic_order_v1"),
    MasscanCapability("banners", "--banners", "prohibited", (),
                      "Not enabled by CH-ADR-MASSCAN-002 initial policy", CapabilityStatus.PROHIBITED,
                      CapabilitySafety.PROHIBITED, "deny_v1"),
    MasscanCapability("source_ip", "--source-ip", "prohibited", (),
                      "CH-ADR-MASSCAN-002 prohibition", CapabilityStatus.PROHIBITED,
                      CapabilitySafety.PROHIBITED, "deny_v1"),
    MasscanCapability("source_port", "--source-port", "prohibited", (),
                      "CH-ADR-MASSCAN-002 prohibition", CapabilityStatus.PROHIBITED,
                      CapabilitySafety.PROHIBITED, "deny_v1"),
    MasscanCapability("spoof_mac", "--spoof-mac", "prohibited", (),
                      "CH-ADR-MASSCAN-002 prohibition", CapabilityStatus.PROHIBITED,
                      CapabilitySafety.PROHIBITED, "deny_v1"),
    MasscanCapability("configuration", "--conf", "prohibited", (),
                      "CH-ADR-MASSCAN-002 configuration isolation policy", CapabilityStatus.PROHIBITED,
                      CapabilitySafety.PROHIBITED, "deny_v1"),
    MasscanCapability("resume", "--resume", "prohibited", (),
                      "CH-ADR-MASSCAN-002 fresh execution authorization policy", CapabilityStatus.PROHIBITED,
                      CapabilitySafety.PROHIBITED, "deny_v1"),
)

# Backward-compatible alias retained for existing integration imports.
CapabilityVerificationStatus = CapabilityStatus


def capability_supported(capability: MasscanCapability, version: str) -> bool:
    """True only after exact-version verification, never by version ordering."""
    return capability.is_verified_for(version)


def capability_documented(capability: MasscanCapability, version: str) -> bool:
    return (
        capability.verification_status in {CapabilityStatus.DOCUMENTED, CapabilityStatus.VERIFIED}
        and version in capability.supported_versions
    )


class MasscanBrokerUnavailableError(RuntimeError):
    """Raised because active Masscan is disabled until separate authorization."""


@dataclass(frozen=True, slots=True)
class MasscanPort:
    protocol: str
    first: int
    last: int

    def __post_init__(self) -> None:
        if self.protocol not in {"tcp", "udp"}:
            raise ValueError("Masscan protocol must be tcp or udp.")
        if any(isinstance(item, bool) or not isinstance(item, int) for item in (self.first, self.last)):
            raise ValueError("Port boundaries must be integers.")
        if not 1 <= self.first <= self.last <= 65535:
            raise ValueError("Invalid Masscan port range.")

    @property
    def count(self) -> int:
        return self.last - self.first + 1

    def native_spec(self) -> str:
        span = str(self.first) if self.first == self.last else f"{self.first}-{self.last}"
        return span if self.protocol == "tcp" else f"U:{span}"

    def as_canonical_object(self) -> dict[str, Any]:
        return {"first": self.first, "last": self.last, "protocol": self.protocol}


@dataclass(frozen=True, slots=True)
class MasscanExecutionPlan:
    """Immutable preview plan; it is never sufficient authorization to execute."""

    schema_version: int
    request_id: str
    engagement_id: str | None
    authorization_reference: str | None
    engagement_type: str | None
    authorization_status: str
    target_labels: tuple[str, ...]
    target_bindings: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]
    authorized_scopes: tuple[str, ...]
    objective: str
    resolved_ips: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    allow_private: bool
    ports: tuple[MasscanPort, ...]
    rate_pps: int
    timeout_milliseconds: int
    max_output_bytes: int
    interface: str | None
    exclusions: tuple[str, ...]
    masscan_path_preview: str
    masscan_version: str
    masscan_sha256: str
    executable_manifest_id: str
    runtime_manifest_id: str
    broker_identity_id: str
    mount_policy_id: str
    environment_policy_id: str
    capability_profile_id: str
    output_policy_id: str
    selected_capabilities: tuple[str, ...]
    version_source: str
    randomized_host_order: bool = True

    def __post_init__(self) -> None:
        if self.schema_version != PLAN_SCHEMA_VERSION:
            raise ValueError("Unsupported Masscan plan schema version.")
        for name in (
            "target_labels", "target_bindings", "authorized_scopes", "resolved_ips", "pinned_targets",
            "ports", "exclusions", "selected_capabilities",
        ):
            if not isinstance(getattr(self, name), tuple):
                raise TypeError(f"{name} must be an immutable tuple.")
        if any(not isinstance(port, MasscanPort) for port in self.ports):
            raise TypeError("ports must contain immutable MasscanPort values.")
        if not isinstance(self.request_id, str) or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", self.request_id):
            raise ValueError("request_id must be a canonical UUID.")
        for name in (
            "target_labels", "authorized_scopes", "resolved_ips", "pinned_targets", "exclusions",
            "selected_capabilities",
        ):
            values = getattr(self, name)
            if any(not isinstance(item, str) or not item or _CONTROL_RE.search(item) for item in values):
                raise ValueError(f"{name} must contain safe non-empty strings.")
        if not isinstance(self.allow_private, bool) or not isinstance(self.randomized_host_order, bool):
            raise ValueError("Plan policy flags must be booleans.")
        if len(self.target_bindings) != len(self.target_labels):
            raise ValueError("Target bindings must correspond one-to-one with target labels.")
        if not self.authorized_scopes or len(self.authorized_scopes) > 256:
            raise ValueError("Plan requires bounded explicit authorized scopes.")
        from app.integrations.safety import _parse_allowed_scopes

        scope_nets, scope_hosts = _parse_allowed_scopes(self.authorized_scopes)
        approved_targets = {ipaddress.ip_network(item, strict=False) for item in self.pinned_targets}
        if not approved_targets or len(approved_targets) > MAX_TARGETS:
            raise ValueError("Plan has an empty or excessive pinned target set.")
        bindings_by_target = {target: label for label, _resolved, pinned in self.target_bindings for target in pinned}
        if any(
            not any(target.version == scope.version and target.subnet_of(scope) for scope in scope_nets)
            and bindings_by_target.get(
                str(target.network_address) if target.prefixlen == target.max_prefixlen else str(target), ""
            ).rstrip(".").lower() not in scope_hosts
            for target in approved_targets
        ):
            raise ValueError("Pinned targets are outside the plan's numeric scope.")
        if any(not isinstance(item, str) for item in self.resolved_ips):
            raise ValueError("Resolved address evidence must contain strings.")
        if any("/" not in item and item not in self.resolved_ips for item in self.pinned_targets):
            raise ValueError("Pinned targets must be contained in resolved address evidence.")
        for binding in self.target_bindings:
            if not isinstance(binding, tuple) or len(binding) != 3:
                raise ValueError("Target bindings must be immutable 3-tuples.")
            label, resolved, pinned = binding
            if label not in self.target_labels or not isinstance(resolved, tuple) or not isinstance(pinned, tuple):
                raise ValueError("Target binding structure is invalid.")
            if not set(pinned) <= set(self.pinned_targets) or not set(resolved) <= set(self.resolved_ips):
                raise ValueError("Target binding addresses are not in the plan address set.")
            if any(ipaddress.ip_network(item, strict=False) not in approved_targets for item in pinned):
                raise ValueError("Target binding contains an unapproved pinned address.")
        if sum(_target_cardinality(target) for target in self.pinned_targets) > MAX_TARGETS:
            raise ValueError("Plan exceeds the target-address policy limit.")
        if sum(port.count for port in self.ports) > MAX_PORTS:
            raise ValueError("Plan exceeds the port-count policy limit.")
        if self.target_port_pairs > MAX_TARGET_PORT_PAIRS:
            raise ValueError("Plan exceeds the target/port combination policy limit.")
        if self.version_source == UNRESOLVED_VERSION_SOURCE:
            if self.masscan_path_preview != UNRESOLVED_MASSCAN_PATH or self.masscan_sha256 != UNRESOLVED_MASSCAN_SHA256:
                raise ValueError("Unresolved preview executable identity is invalid.")
        elif not isinstance(self.masscan_path_preview, str) or not os.path.isabs(self.masscan_path_preview):
            raise ValueError("Preview executable path must be absolute.")
        if self.masscan_version != MASSCAN_VERSION or not all(isinstance(value, str) and value for value in (
            self.executable_manifest_id, self.runtime_manifest_id, self.mount_policy_id,
            self.broker_identity_id, self.environment_policy_id, self.capability_profile_id,
            self.output_policy_id, self.version_source,
        )):
            raise ValueError("Plan tool or policy manifest identity is invalid.")
        if isinstance(self.rate_pps, bool) or not isinstance(self.rate_pps, int) or not 1 <= self.rate_pps <= MAX_RATE_PPS:
            raise ValueError("Packet rate is outside the approved 1..100 pps policy.")
        if isinstance(self.timeout_milliseconds, bool) or not isinstance(self.timeout_milliseconds, int):
            raise ValueError("timeout_milliseconds must be an integer.")
        if not 1000 <= self.timeout_milliseconds <= int(MAX_TIMEOUT_SECONDS * 1000):
            raise ValueError("Timeout is outside policy.")
        if isinstance(self.max_output_bytes, bool) or not isinstance(self.max_output_bytes, int):
            raise ValueError("max_output_bytes must be an integer.")
        if not 1024 <= self.max_output_bytes <= DEFAULT_MAX_OUTPUT_BYTES:
            raise ValueError("Output limit is outside policy.")
        if not self.target_labels or not self.pinned_targets or not self.ports:
            raise ValueError("Plan requires targets and explicit ports.")
        if _CONTROL_RE.search(self.objective):
            raise ValueError("Objective contains terminal or control characters.")
        if self.version_source != UNRESOLVED_VERSION_SOURCE and (
            not self.masscan_sha256 or not re.fullmatch(r"[0-9a-f]{64}", self.masscan_sha256)
        ):
            raise ValueError("Masscan SHA-256 identity is invalid.")

    @property
    def timeout_seconds(self) -> float:
        return self.timeout_milliseconds / 1000

    @property
    def port_count(self) -> int:
        return sum(port.count for port in self.ports)

    @property
    def target_port_pairs(self) -> int:
        return sum(_target_cardinality(target) for target in self.pinned_targets) * self.port_count

    @property
    def ports_spec(self) -> str:
        return ",".join(port.native_spec() for port in self.ports)

    @property
    def execution_eligible(self) -> bool:
        # No executable, runtime, Bubblewrap, capability, approval, or broker
        # verification has been completed in this non-privileged checkout.
        return False

    def masscan_argv(self) -> tuple[str, ...]:
        """Display-only preview. The future broker must reconstruct its argv."""
        argv = [
            self.masscan_path_preview,
            "--rate", str(self.rate_pps),
            "--ports", self.ports_spec,
            "-oJ", SANDBOX_OUTPUT_PATH,
        ]
        if self.interface is not None:
            argv.extend(("--adapter", self.interface))
        if self.exclusions:
            argv.extend(("--exclude", ",".join(self.exclusions)))
        argv.extend(("--wait", "1", *self.pinned_targets))
        return tuple(argv)

    def canonical_object(self) -> dict[str, Any]:
        """Security-relevant plan fields in a stable, JSON-compatible schema."""
        return {
            "allow_private": self.allow_private,
            "authorization_reference": self.authorization_reference,
            "authorization_status": self.authorization_status,
            "authorized_scopes": list(self.authorized_scopes),
            "broker_identity_id": self.broker_identity_id,
            "capability_profile_id": self.capability_profile_id,
            "engagement_id": self.engagement_id,
            "engagement_type": self.engagement_type,
            "environment_policy_id": self.environment_policy_id,
            "exclusions": list(self.exclusions),
            "executable_manifest": {
                "manifest_id": self.executable_manifest_id,
                "sha256": self.masscan_sha256,
                "version": self.masscan_version,
                "version_source": self.version_source,
            },
            "interface": self.interface,
            "mount_policy_id": self.mount_policy_id,
            "objective": self.objective,
            "output_limit_bytes": self.max_output_bytes,
            "output_policy_id": self.output_policy_id,
            "ports": [port.as_canonical_object() for port in self.ports],
            "randomized_host_order": self.randomized_host_order,
            "rate_pps": self.rate_pps,
            "request_id": self.request_id,
            "resolved_ips": list(self.resolved_ips),
            "runtime_manifest_id": self.runtime_manifest_id,
            "schema_version": self.schema_version,
            "selected_capabilities": list(self.selected_capabilities),
            "target_bindings": [
                {"label": label, "pinned_targets": list(pinned), "resolved_ips": list(resolved)}
                for label, resolved, pinned in self.target_bindings
            ],
            "target_labels": list(self.target_labels),
            "timeout_milliseconds": self.timeout_milliseconds,
            "pinned_targets": list(self.pinned_targets),
        }

    def canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.canonical_object())

    def fingerprint(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class MasscanApprovalRequest:
    """Display model only; no authority is implied by this object."""

    plan: MasscanExecutionPlan
    display_fields: tuple[tuple[str, str], ...]

    def fingerprint(self) -> str:
        return hashlib.sha256(canonical_json_bytes({
            "plan_digest": self.plan.fingerprint(),
            "display_fields": [list(item) for item in self.display_fields],
        })).hexdigest()


class MasscanBroker(Protocol):
    """Future fixed broker interface; implementations are not present here."""

    def available(self) -> bool: ...

    def execute(self, plan: MasscanExecutionPlan, signed_authorization: bytes) -> bytes: ...


class UnavailableMasscanBroker:
    """Fail-closed placeholder; it never starts subprocesses."""

    def available(self) -> bool:
        return False

    def execute(self, plan: MasscanExecutionPlan, signed_authorization: bytes) -> bytes:
        raise MasscanBrokerUnavailableError("Active Masscan is disabled; no privileged broker is installed.")


def parse_masscan_ports(specification: str, *, protocol: str = "tcp") -> tuple[MasscanPort, ...]:
    if protocol not in {"tcp", "udp"}:
        raise ValueError("Masscan protocol must be tcp or udp.")
    if not isinstance(specification, str) or not specification or len(specification) > 8192 or specification.strip() != specification:
        raise ValueError("An explicit non-empty port selection is required.")
    if not _PORT_RE.fullmatch(specification):
        raise ValueError("Invalid port selection; use numbers or ascending ranges separated by commas.")
    ports: list[MasscanPort] = []
    for segment in specification.split(","):
        pieces = segment.split("-", 1)
        first = int(pieces[0])
        last = int(pieces[1]) if len(pieces) == 2 else first
        ports.append(MasscanPort(protocol, first, last))
    if sum(item.count for item in ports) > MAX_PORTS:
        raise ValueError(f"Port selection exceeds the {MAX_PORTS}-port policy limit.")
    normalized = sorted(ports, key=lambda item: (item.first, item.last))
    if any(current.first <= previous.last for previous, current in zip(normalized, normalized[1:])):
        raise ValueError("Port selections cannot overlap or duplicate ports.")
    return tuple(ports)


def _target_cardinality(target: str) -> int:
    try:
        return ipaddress.ip_network(target, strict=False).num_addresses
    except ValueError:
        ipaddress.ip_address(target)
        return 1


def _installed_dpkg_masscan_version(status_path: str = "/var/lib/dpkg/status") -> str | None:
    try:
        with open(status_path, "r", encoding="utf-8") as status_file:
            paragraphs = status_file.read(8_000_000).split("\n\n")
    except OSError:
        return None
    for paragraph in paragraphs:
        fields: dict[str, str] = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ": " in line:
                key, value = line.split(": ", 1)
                fields[key] = value
        if fields.get("Package") == "masscan" and fields.get("Status") == "install ok installed":
            match = re.search(r"(?:^|:)(\d+\.\d+(?:\.\d+)?)(?:[+~.-]|$)", fields.get("Version", ""))
            return match.group(1) if match else None
    return None


def _snap_string_sequence(value: Sequence[str] | None, field_name: str, *, required: bool = False) -> tuple[str, ...]:
    if value is None:
        if required:
            raise ValueError(f"{field_name} is required.")
        return ()
    if isinstance(value, (str, bytes)):
        raise ValueError(f"{field_name} must be a sequence of strings, not a string.")
    if not isinstance(value, Sequence):
        raise ValueError(f"{field_name} must be a finite sequence.")
    maximum = MAX_TARGETS if field_name == "targets" else MAX_EXCLUSIONS if field_name == "exclusions" else 256
    if len(value) > maximum:
        raise ValueError(f"{field_name} exceeds its sequence limit.")
    snapshot = tuple(islice(iter(value), maximum + 1))
    if len(snapshot) > maximum:
        raise ValueError(f"{field_name} exceeds its sequence limit.")
    if any(not isinstance(item, str) for item in snapshot):
        raise ValueError(f"{field_name} must contain only strings.")
    return snapshot


def build_masscan_plan(
    targets: Sequence[str],
    *,
    allowed_scopes: Sequence[str] | None = None,
    objective: str,
    ports: str,
    protocol: str = "tcp",
    rate_pps: int = DEFAULT_RATE_PPS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    allow_private: bool | None = None,
    interface: str | None = None,
    exclusions: Sequence[str] = (),
    engagement: ValidatedEngagement | None = None,
    request_id: str | None = None,
    version: str | None = None,
    version_status_path: str = "/var/lib/dpkg/status",
    which_fn: WhichLookup | None = None,
    resolver_fn: ResolverFn | None = None,
    preview_unresolved: bool = False,
) -> MasscanExecutionPlan:
    """Validate immutable snapshots and return a non-authorizing preview plan.

    ``preview_unresolved`` allows a display-only plan on a host where Masscan is
    not installed: the executable identity is then an explicit unresolved
    sentinel rather than a verified binary. Such a plan is never execution
    eligible and must never be submitted to the broker.
    """
    # Snapshot every caller-owned sequence before any validation or binding.
    target_snapshot = _snap_string_sequence(targets, "targets", required=True)
    scope_input = _snap_string_sequence(allowed_scopes, "allowed_scopes")
    exclusion_input = _snap_string_sequence(exclusions, "exclusions")
    if engagement is not None:
        from app.integrations.masscan_authorization import ValidatedEngagement, is_validated_engagement

        if not isinstance(engagement, ValidatedEngagement) or not is_validated_engagement(engagement):
            raise PermissionError("Engagement must be loaded from the trusted authorization engine.")
        if scope_input and scope_input != engagement.authorized_scopes:
            raise ValueError("Caller scope differs from the trusted engagement scope.")
        scopes = tuple(engagement.authorized_scopes)
        engagement_private = engagement.allow_private_targets
        if allow_private is True and not engagement_private:
            raise PermissionError("Engagement does not permit private targets.")
        private_allowed = engagement_private if allow_private is None else allow_private and engagement_private
        objective_snapshot = objective.strip() if isinstance(objective, str) else objective
        port_selection = parse_masscan_ports(ports, protocol=protocol)
        permissions = tuple(PortPermission(item.protocol, item.first, item.last) for item in port_selection)
        EngagementAuthorizationEngine.validate_plan_permissions(
            engagement,
            protocol=protocol,
            ports=permissions,
            objective=objective_snapshot,
        )
        exclusion_input = tuple(dict.fromkeys((*engagement.exclusions, *exclusion_input)))
        engagement_id = engagement.engagement_id
        authorization_reference = engagement.authorization_reference
        engagement_type = engagement.engagement_type.value
        authorization_status = "engagement_record_validated_human_approval_required"
    else:
        scopes = scope_input
        private_allowed = bool(allow_private)
        objective_snapshot = objective.strip() if isinstance(objective, str) else objective
        port_selection = parse_masscan_ports(ports, protocol=protocol)
        engagement_id = None
        authorization_reference = None
        engagement_type = None
        authorization_status = "unverified_caller_scope_preview_only"

    if not target_snapshot or len(target_snapshot) > MAX_TARGETS:
        raise ValueError(f"Provide between 1 and {MAX_TARGETS} explicit targets.")
    if not scopes:
        raise ValueError("An explicit matching authorization scope is required.")
    if not isinstance(objective_snapshot, str) or not objective_snapshot or len(objective_snapshot) > 512:
        raise ValueError("An explicit testing objective of 1..512 characters is required.")
    if _CONTROL_RE.search(objective_snapshot):
        raise ValueError("Objective cannot contain terminal or control characters.")
    if isinstance(rate_pps, bool) or not isinstance(rate_pps, int) or not 1 <= rate_pps <= MAX_RATE_PPS:
        raise ValueError(f"Packet rate must be an integer between 1 and {MAX_RATE_PPS} pps.")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError("Timeout must be numeric.")
    timeout_value = float(timeout_seconds)
    if not 1 <= timeout_value <= MAX_TIMEOUT_SECONDS:
        raise ValueError(f"Timeout must be between 1 and {MAX_TIMEOUT_SECONDS:g} seconds.")
    timeout_milliseconds = round(timeout_value * 1000)
    if timeout_milliseconds / 1000 != timeout_value:
        raise ValueError("Timeout precision must not exceed milliseconds.")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int):
        raise ValueError("Output limit must be an integer.")
    if not 1024 <= max_output_bytes <= DEFAULT_MAX_OUTPUT_BYTES:
        raise ValueError(f"Output limit must be between 1024 and {DEFAULT_MAX_OUTPUT_BYTES} bytes.")
    if protocol not in {"tcp", "udp"}:
        raise ValueError("Masscan protocol must be tcp or udp.")
    if interface is not None and (not isinstance(interface, str) or not _INTERFACE_RE.fullmatch(interface)):
        raise ValueError("Invalid Masscan interface name.")
    if len(exclusion_input) > MAX_EXCLUSIONS:
        raise ValueError(f"At most {MAX_EXCLUSIONS} exclusions are allowed.")

    detected_version = _installed_dpkg_masscan_version(version_status_path) if version is None else version
    version_from_metadata = detected_version is not None
    if detected_version is None:
        if not preview_unresolved:
            raise ValueError("Unable to verify Masscan version from package metadata.")
        detected_version = MASSCAN_VERSION
    if detected_version != MASSCAN_VERSION:
        raise ValueError(f"Unsupported Masscan version {detected_version!r}.")


    validated: list[ValidatedTarget] = []
    for target in target_snapshot:
        validated.append(validate_scan_target(
            target,
            allow_private=private_allowed,
            allowed_scopes=scopes,
            resolver_fn=resolver_fn,
        ))
    total_targets = sum(_target_cardinality(target) for item in validated for target in item.pinned_targets)
    if total_targets > MAX_TARGETS:
        raise ValueError(f"Resolved target set exceeds the {MAX_TARGETS}-address policy limit.")
    pinned_targets = tuple(dict.fromkeys(target for item in validated for target in item.pinned_targets))
    resolved_ips = tuple(dict.fromkeys(address for item in validated for address in item.resolved_ips))
    target_bindings = tuple(
        (label, item.resolved_ips, item.pinned_targets)
        for label, item in zip(target_snapshot, validated, strict=True)
    )
    target_port_pairs = sum(_target_cardinality(target) for target in pinned_targets) * sum(p.count for p in port_selection)
    if target_port_pairs > MAX_TARGET_PORT_PAIRS:
        raise ValueError(f"Target/port combination count exceeds {MAX_TARGET_PORT_PAIRS}.")

    validated_exclusions: list[str] = []
    for exclusion in exclusion_input:
        checked = validate_scan_target(
            exclusion,
            allow_private=private_allowed,
            allowed_scopes=scopes,
            resolver_fn=resolver_fn,
        )
        if checked.target_kind == "hostname":
            raise ValueError("Exclusions must be numeric IP addresses or bounded CIDRs.")
        for excluded in checked.pinned_targets:
            candidate = ipaddress.ip_network(excluded, strict=False)
            target_nets = [ipaddress.ip_network(target, strict=False) for target in pinned_targets]
            if not any(candidate.version == net.version and candidate.subnet_of(net) for net in target_nets):
                # Engagement-level exclusions may be outside the requested set,
                # but still must be within authorized engagement scope.
                if engagement is None or excluded not in engagement.exclusions:
                    raise ValueError("Requested exclusion must be within the requested target set.")
            validated_exclusions.append(excluded)

    lookup = shutil.which if which_fn is None else which_fn
    executable = lookup("masscan")
    if executable:
        masscan_path, binary_sha256 = _validate_executable_preview(executable)
    elif preview_unresolved:
        masscan_path, binary_sha256 = UNRESOLVED_MASSCAN_PATH, UNRESOLVED_MASSCAN_SHA256
    else:
        raise FileNotFoundError("Masscan executable not found in PATH.")
    if version is not None:
        version_source = "injected_preview_value"
    elif version_from_metadata:
        version_source = "dpkg_metadata_not_binary_verified"
    elif masscan_path == UNRESOLVED_MASSCAN_PATH and binary_sha256 == UNRESOLVED_MASSCAN_SHA256:
        version_source = UNRESOLVED_VERSION_SOURCE
    else:
        version_source = UNVERIFIED_VERSION_SOURCE
    selected = ["targets", "ports", "rate", "json_output", "randomized_order"]
    if interface is not None:
        selected.append("adapter")
    if validated_exclusions:
        selected.append("exclude")

    identifier = str(uuid.uuid4()) if request_id is None else request_id
    if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}", identifier):
        raise ValueError("request_id must be a UUID string.")
    return MasscanExecutionPlan(
        schema_version=PLAN_SCHEMA_VERSION,
        request_id=identifier.lower(),
        engagement_id=engagement_id,
        authorization_reference=authorization_reference,
        engagement_type=engagement_type,
        authorization_status=authorization_status,
        target_labels=target_snapshot,
        target_bindings=target_bindings,
        authorized_scopes=scopes,
        objective=objective_snapshot,
        resolved_ips=resolved_ips,
        pinned_targets=pinned_targets,
        allow_private=private_allowed,
        ports=port_selection,
        rate_pps=rate_pps,
        timeout_milliseconds=timeout_milliseconds,
        max_output_bytes=max_output_bytes,
        interface=interface,
        exclusions=tuple(dict.fromkeys(validated_exclusions)),
        masscan_path_preview=masscan_path,
        masscan_version=detected_version,
        masscan_sha256=binary_sha256,
        executable_manifest_id=f"masscan-{detected_version}-sha256:{binary_sha256}",
        runtime_manifest_id=RUNTIME_MANIFEST_ID,
        broker_identity_id=BROKER_IDENTITY_ID,
        mount_policy_id=MOUNT_POLICY_ID,
        environment_policy_id=ENVIRONMENT_POLICY_ID,
        capability_profile_id=CAPABILITY_PROFILE_ID,
        output_policy_id=OUTPUT_POLICY_ID,
        selected_capabilities=tuple(selected),
        version_source=version_source,
    )


def _validate_executable_preview(path: str) -> tuple[str, str]:
    if not isinstance(path, str) or not os.path.isabs(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise FileNotFoundError("Masscan preview must resolve to an absolute executable file.")
    digest = hashlib.sha256()
    with open(path, "rb") as binary:
        for chunk in iter(lambda: binary.read(128 * 1024), b""):
            digest.update(chunk)
    return os.path.realpath(path), digest.hexdigest()


def verify_plan_dns(plan: MasscanExecutionPlan, *, resolver_fn: ResolverFn | None = None) -> None:
    """Reverify hostname resolution; the future broker must repeat this itself."""
    for label, expected_ips, expected_pinned in plan.target_bindings:
        target = validate_scan_target(
            label,
            allow_private=plan.allow_private,
            allowed_scopes=plan.authorized_scopes,
            resolver_fn=resolver_fn,
        )
        if target.resolved_ips != expected_ips or target.pinned_targets != expected_pinned:
            raise ValueError(f"DNS rebinding or address-order change detected for {label!r}.")


def require_broker() -> MasscanBroker:
    raise MasscanBrokerUnavailableError(
        "Active Masscan is disabled: the approved privileged broker and human authorization service are unavailable."
    )


__all__ = [
    "CapabilitySafety", "CapabilityStatus", "CapabilityVerificationStatus", "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_RATE_PPS", "MASSCAN_CAPABILITIES", "MASSCAN_VERSION", "MAX_RATE_PPS",
    "MasscanApprovalRequest", "MasscanBrokerUnavailableError", "MasscanCapability",
    "MasscanExecutionPlan", "MasscanPort", "build_masscan_plan", "capability_documented",
    "capability_supported", "parse_masscan_ports", "require_broker", "verify_plan_dns",
    "UNRESOLVED_MASSCAN_PATH", "UNRESOLVED_MASSCAN_SHA256", "UNRESOLVED_VERSION_SOURCE",
    "UNVERIFIED_VERSION_SOURCE",
]
