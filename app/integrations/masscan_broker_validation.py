"""Non-launching broker-side Masscan request reconstruction and policy checks.

This module is suitable for use by a future broker, but contains no socket
server, subprocess, privilege transition, or scanner invocation. The required
root-owned policy file is intentionally absent in this checkout.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
import re
import stat
from types import MappingProxyType
from typing import Any, Mapping
import uuid

from app.integrations.masscan_authorization import canonical_json_bytes

BROKER_POLICY_PATH = "/etc/cryptohunter/masscan-broker-policy.json"
MAX_POLICY_BYTES = 65_536
_TOP_FIELDS = {
    "allow_private", "authorization_reference", "authorization_status", "authorized_scopes",
    "broker_identity_id", "capability_profile_id", "engagement_id", "engagement_type",
    "environment_policy_id", "exclusions", "executable_manifest", "interface", "mount_policy_id",
    "objective", "output_limit_bytes", "output_policy_id", "ports", "randomized_host_order",
    "rate_pps", "request_id", "resolved_ips", "runtime_manifest_id", "schema_version",
    "selected_capabilities", "target_bindings", "target_labels", "timeout_milliseconds", "pinned_targets",
}


class BrokerPlanError(PermissionError):
    """Request cannot be reconstructed or does not match trusted broker policy."""


@dataclass(frozen=True, slots=True)
class _BrokerPolicy:
    executable_manifest: tuple[tuple[str, Any], ...]
    runtime_manifest_id: str
    broker_identity_id: str
    mount_policy_id: str
    environment_policy_id: str
    capability_profile_id: str
    output_policy_id: str
    verified_capabilities: frozenset[str]


@dataclass(frozen=True, slots=True)
class ReconstructedMasscanPlan:
    """Validated typed plan values; caller authorization text is informational only."""

    request_id: str
    engagement_id: str
    authorization_reference: str
    engagement_type: str
    caller_authorization_status: str
    target_labels: tuple[str, ...]
    target_bindings: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]
    authorized_scopes: tuple[str, ...]
    exclusions: tuple[str, ...]
    pinned_targets: tuple[str, ...]
    resolved_ips: tuple[str, ...]
    protocols_and_ports: tuple[tuple[str, int, int], ...]
    rate_pps: int
    timeout_milliseconds: int
    output_limit_bytes: int
    objective: str
    selected_capabilities: tuple[str, ...]
    canonical_document: Mapping[str, Any]
    fingerprint: str

    @property
    def authorization_verified(self) -> bool:
        # Engagement authorization and human approval are separate broker gates.
        return False

    @property
    def execution_eligible(self) -> bool:
        return False


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field.")
        result[key] = value
    return result


def load_protected_broker_policy() -> _BrokerPolicy:
    """Load policy only from a fixed root-owned, non-writable path."""
    try:
        parent = os.stat(os.path.dirname(BROKER_POLICY_PATH), follow_symlinks=False)
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
            raise BrokerPlanError("Broker policy directory ownership or permissions are unsafe.")
        fd = os.open(BROKER_POLICY_PATH, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise BrokerPlanError("Broker policy file ownership or permissions are unsafe.")
            if not 0 < info.st_size <= MAX_POLICY_BYTES:
                raise BrokerPlanError("Broker policy file size is outside policy.")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_POLICY_BYTES + 1)
        finally:
            os.close(fd)
    except OSError as exc:
        raise BrokerPlanError("Protected broker policy is unavailable.") from exc
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        fields = {
            "schema_version", "executable_manifest", "runtime_manifest_id", "broker_identity_id",
            "mount_policy_id", "environment_policy_id", "capability_profile_id", "output_policy_id",
            "verified_capabilities",
        }
        if not isinstance(obj, dict) or set(obj) != fields or obj["schema_version"] != 1:
            raise ValueError("Invalid broker policy schema.")
        manifest = obj["executable_manifest"]
        if not isinstance(manifest, dict) or set(manifest) != {"manifest_id", "sha256", "version", "version_source"}:
            raise ValueError("Invalid executable manifest schema.")
        caps = obj["verified_capabilities"]
        if not isinstance(caps, list) or len(caps) > 64 or any(not isinstance(cap, str) for cap in caps):
            raise ValueError("Invalid verified capability set.")
        return _BrokerPolicy(
            executable_manifest=tuple(sorted(manifest.items())),
            runtime_manifest_id=_safe_string(obj["runtime_manifest_id"], "runtime manifest"),
            broker_identity_id=_safe_string(obj["broker_identity_id"], "broker identity"),
            mount_policy_id=_safe_string(obj["mount_policy_id"], "mount policy"),
            environment_policy_id=_safe_string(obj["environment_policy_id"], "environment policy"),
            capability_profile_id=_safe_string(obj["capability_profile_id"], "capability profile"),
            output_policy_id=_safe_string(obj["output_policy_id"], "output policy"),
            verified_capabilities=frozenset(caps),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise BrokerPlanError("Protected broker policy is malformed.") from exc


def _safe_string(value: Any, name: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValueError(f"Invalid {name}.")
    return value


def reconstruct_masscan_plan(document: Mapping[str, Any], expected_fingerprint: str) -> ReconstructedMasscanPlan:
    """Rebuild and validate a request against protected policy; never trusts argv/status."""
    policy = load_protected_broker_policy()
    if type(document) is not dict or set(document) != _TOP_FIELDS:
        raise BrokerPlanError("Plan has unknown or missing top-level fields.")
    try:
        # Snapshot untrusted input once; every validation and hash below uses only this
        # JSON round-trip, never the caller's potentially mutable mapping.
        document = json.loads(canonical_json_bytes(document).decode("ascii"), object_pairs_hook=_unique_object)
        if set(document) != _TOP_FIELDS:
            raise ValueError("Plan fields changed during snapshot.")
        if isinstance(document["schema_version"], bool) or document["schema_version"] != 1:
            raise ValueError("Unsupported plan schema.")
        request_id = _safe_string(document["request_id"], "request ID", 36)
        uuid.UUID(request_id)
        engagement_id = _safe_string(document["engagement_id"], "engagement ID")
        authorization_reference = _safe_string(document["authorization_reference"], "authorization reference")
        engagement_type = document["engagement_type"]
        if engagement_type not in {"laboratory", "client"}:
            raise ValueError("Invalid engagement type.")
        # Never use caller status as proof. Retain only as signed display metadata.
        caller_status = _safe_string(document["authorization_status"], "caller authorization status")
        manifest = document["executable_manifest"]
        if not isinstance(manifest, dict) or set(manifest) != {"manifest_id", "sha256", "version", "version_source"}:
            raise ValueError("Invalid executable manifest.")
        if tuple(sorted(manifest.items())) != policy.executable_manifest:
            raise ValueError("Executable identity differs from protected broker policy.")
        for field, expected in (
            ("runtime_manifest_id", policy.runtime_manifest_id), ("broker_identity_id", policy.broker_identity_id),
            ("mount_policy_id", policy.mount_policy_id), ("environment_policy_id", policy.environment_policy_id),
            ("capability_profile_id", policy.capability_profile_id), ("output_policy_id", policy.output_policy_id),
        ):
            if document[field] != expected:
                raise ValueError(f"{field} differs from protected broker policy.")
        capabilities = _string_tuple(document["selected_capabilities"], "selected capabilities", 64)
        if len(set(capabilities)) != len(capabilities) or not set(capabilities) <= policy.verified_capabilities:
            raise ValueError("Plan selects a missing, unverified, or duplicate capability.")
        targets = _string_tuple(document["pinned_targets"], "pinned targets", 256)
        scopes = _string_tuple(document["authorized_scopes"], "authorized scopes", 256)
        exclusions = _string_tuple(document["exclusions"], "exclusions", 256)
        resolved = _string_tuple(document["resolved_ips"], "resolved addresses", 256)
        labels = _string_tuple(document["target_labels"], "target labels", 256)
        if not targets or not scopes or not labels:
            raise ValueError("Targets, scopes, and labels are required.")
        if len(set(targets)) != len(targets):
            raise ValueError("Pinned targets must be unique.")
        for address in resolved:
            ipaddress.ip_address(address)
        if any("/" not in value for value in scopes):
            raise ValueError("Broker scope entries must be numeric IP addresses or CIDRs.")
        networks = tuple(ipaddress.ip_network(value, strict=False) for value in scopes)
        parsed_targets = tuple(ipaddress.ip_network(value, strict=False) for value in targets)
        parsed_exclusions = tuple(ipaddress.ip_network(value, strict=False) for value in exclusions)
        from app.integrations.safety import validate_scan_target

        for target in parsed_targets:
            validate_scan_target(str(target), allow_private=document["allow_private"], allowed_scopes=scopes)
            if not any(target.version == scope.version and target.subnet_of(scope) for scope in networks):
                raise ValueError("Pinned target is outside numeric authorized scope.")
            if any(target.version == exclusion.version and target.overlaps(exclusion)
                   for exclusion in parsed_exclusions):
                raise ValueError("Pinned target intersects an authorized exclusion.")
        for exclusion in parsed_exclusions:
            if not any(exclusion.version == scope.version and exclusion.subnet_of(scope) for scope in networks):
                raise ValueError("Exclusion is outside numeric scope.")
        if not isinstance(document["target_bindings"], list) or len(document["target_bindings"]) != len(labels):
            raise ValueError("Target binding count does not match labels.")
        bindings = []
        bound_labels: set[str] = set()
        bound_targets: set[str] = set()
        bound_addresses: set[str] = set()
        for item in document["target_bindings"]:
            if not isinstance(item, dict) or set(item) != {"label", "pinned_targets", "resolved_ips"}:
                raise ValueError("Target binding has unknown or missing fields.")
            label = _safe_string(item["label"], "target label")
            pinned = _string_tuple(item["pinned_targets"], "binding targets", 256)
            addresses = _string_tuple(item["resolved_ips"], "binding addresses", 256)
            if (label not in labels or label in bound_labels or not pinned
                    or not set(pinned) <= set(targets) or not set(addresses) <= set(resolved)):
                raise ValueError("Target binding does not match the plan address set.")
            for address in addresses:
                ipaddress.ip_address(address)
            for pinned_target in pinned:
                ipaddress.ip_network(pinned_target, strict=False)
            bound_labels.add(label)
            bound_targets.update(pinned)
            bound_addresses.update(addresses)
            bindings.append((label, addresses, pinned))
        if bound_labels != set(labels) or bound_targets != set(targets) or bound_addresses != set(resolved):
            raise ValueError("Target bindings do not exactly reconstruct the approved address sets.")
        ports_doc = document["ports"]
        if not isinstance(ports_doc, list) or not 1 <= len(ports_doc) <= 1024:
            raise ValueError("Explicit ports are missing or excessive.")
        ports = []
        for item in ports_doc:
            if not isinstance(item, dict) or set(item) != {"first", "last", "protocol"}:
                raise ValueError("Port record has unknown or missing fields.")
            protocol, first, last = item["protocol"], item["first"], item["last"]
            if (not isinstance(protocol, str) or protocol not in {"tcp", "udp"} or isinstance(first, bool)
                    or isinstance(last, bool) or not isinstance(first, int) or not isinstance(last, int)
                    or not 1 <= first <= last <= 65535):
                raise ValueError("Port record is invalid.")
            ports.append((protocol, first, last))
        if sum(last - first + 1 for _protocol, first, last in ports) > 1024:
            raise ValueError("Selected ports exceed policy.")
        if sum(network.num_addresses for network in parsed_targets) > 256:
            raise ValueError("Target address count exceeds policy.")
        if sum(network.num_addresses for network in parsed_targets) * sum(
            last - first + 1 for _protocol, first, last in ports
        ) > 65_536:
            raise ValueError("Target/port combination count exceeds policy.")
        rate = document["rate_pps"]
        timeout = document["timeout_milliseconds"]
        output_limit = document["output_limit_bytes"]
        if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 100:
            raise ValueError("Rate exceeds broker policy.")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1000 <= timeout <= 300_000:
            raise ValueError("Timeout exceeds broker policy.")
        if isinstance(output_limit, bool) or not isinstance(output_limit, int) or not 1024 <= output_limit <= 2_000_000:
            raise ValueError("Output limit exceeds broker policy.")
        if not isinstance(document["allow_private"], bool) or not isinstance(document["randomized_host_order"], bool):
            raise ValueError("Plan policy flags must be booleans.")
        if not document["randomized_host_order"]:
            raise ValueError("Masscan intrinsic host ordering cannot be disabled by this integration.")
        objective = _safe_string(document["objective"], "objective", 512)
        interface = document["interface"]
        if interface is not None:
            interface = _safe_string(interface, "interface", 32)
            if "adapter" not in capabilities:
                raise ValueError("Interface setting is missing verified adapter capability authorization.")
        if exclusions and "exclude" not in capabilities:
            raise ValueError("Exclusions require the verified exclude capability.")
        if not {"targets", "ports", "rate", "json_output", "randomized_order"} <= set(capabilities):
            raise ValueError("Plan omits a required verified native capability.")
        if len(set(labels)) != len(labels):
            raise ValueError("Target labels must be unique.")
        canonical = dict(document)
        calculated = hashlib.sha256(canonical_json_bytes(canonical)).hexdigest()
        if (not isinstance(expected_fingerprint, str)
                or not re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint)
                or calculated != expected_fingerprint):
            raise ValueError("Canonical plan fingerprint mismatch.")
        return ReconstructedMasscanPlan(
            request_id, engagement_id, authorization_reference, engagement_type, caller_status, labels,
            tuple(bindings), scopes, exclusions, targets, resolved, tuple(ports), rate, timeout,
            output_limit, objective, capabilities, _deep_freeze(canonical), calculated,
        )
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise BrokerPlanError("Masscan plan failed strict broker reconstruction.") from exc


def _string_tuple(value: Any, name: str, maximum: int) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{name} must be a bounded array.")
    return tuple(_safe_string(item, name) for item in value)


def _deep_freeze(value: Any) -> Any:
    """Snapshot nested data so post-validation caller mutation cannot alter it."""
    if isinstance(value, dict):
        return MappingProxyType({key: _deep_freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_deep_freeze(item) for item in value)
    return value


__all__ = ["BrokerPlanError", "ReconstructedMasscanPlan", "reconstruct_masscan_plan"]
