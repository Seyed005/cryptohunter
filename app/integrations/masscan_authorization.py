"""Non-privileged engagement and signed-approval interfaces for Masscan.

This module does not establish that a client document is authentic, operate a
production approval service, or provide a durable trusted nonce store. Those
are deployment services; the broker must verify authorization independently.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import base64
import binascii
import json
import os
import stat
import re
import threading
import time
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TRUST_BUNDLE_PATH = "/etc/cryptohunter/masscan-trust.json"
MAX_TRUST_BUNDLE_BYTES = 65_536
MAX_CLOCK_SKEW_SECONDS = 30
MAX_AUTHORIZATION_LIFETIME_SECONDS = 300


class EngagementType(str, Enum):
    LABORATORY = "laboratory"
    CLIENT = "client"


class EngagementStatus(str, Enum):
    AUTHORIZED = "authorized"
    REVOKED = "revoked"
    DRAFT = "draft"


@dataclass(frozen=True, slots=True)
class PortPermission:
    protocol: str
    first: int
    last: int

    def __post_init__(self) -> None:
        if self.protocol not in {"tcp", "udp"}:
            raise ValueError("Engagement port protocol must be tcp or udp.")
        if isinstance(self.first, bool) or isinstance(self.last, bool):
            raise ValueError("Engagement ports must be integers.")
        if not isinstance(self.first, int) or not isinstance(self.last, int):
            raise ValueError("Engagement ports must be integers.")
        if not 1 <= self.first <= self.last <= 65535:
            raise ValueError("Engagement port range is invalid.")


@dataclass(frozen=True, slots=True)
class EngagementAuthorizationRecord:
    """Data returned by a trusted engagement registry; construction is not proof."""

    engagement_id: str
    engagement_type: EngagementType
    authorization_reference: str
    authorized_scopes: tuple[str, ...]
    exclusions: tuple[str, ...]
    allowed_protocols: tuple[str, ...]
    allowed_ports: tuple[PortPermission, ...]
    permitted_objectives: tuple[str, ...]
    valid_from: int
    expires_at: int
    status: EngagementStatus
    lab_description: str | None = None
    client_reference: str | None = None
    authorization_document_reference: str | None = None
    allow_private_targets: bool = False

    def __post_init__(self) -> None:
        for name in ("engagement_id", "authorization_reference"):
            value = getattr(self, name)
            _require_safe_text(value, name, 256)
        if not isinstance(self.engagement_type, EngagementType):
            raise ValueError("Invalid engagement type.")
        if not isinstance(self.status, EngagementStatus):
            raise ValueError("Invalid engagement status.")
        if not isinstance(self.allow_private_targets, bool):
            raise ValueError("allow_private_targets must be boolean.")
        for name in ("authorized_scopes", "exclusions", "allowed_protocols", "permitted_objectives"):
            value = getattr(self, name)
            if not isinstance(value, tuple) or any(not isinstance(item, str) for item in value):
                raise ValueError(f"{name} must be an immutable tuple of strings.")
        if not self.authorized_scopes:
            raise ValueError("Engagement must define explicit authorized scopes.")
        if not self.allowed_ports:
            raise ValueError("Engagement must define explicit permitted ports.")
        if not self.permitted_objectives:
            raise ValueError("Engagement must define permitted objectives.")
        if not set(self.allowed_protocols) <= {"tcp", "udp"} or not self.allowed_protocols:
            raise ValueError("Engagement protocols must explicitly include tcp and/or udp.")
        if isinstance(self.valid_from, bool) or not isinstance(self.valid_from, int):
            raise ValueError("valid_from must be an integer Unix timestamp.")
        if isinstance(self.expires_at, bool) or not isinstance(self.expires_at, int):
            raise ValueError("expires_at must be an integer Unix timestamp.")
        if self.expires_at <= self.valid_from:
            raise ValueError("Engagement expiry must follow its start time.")
        if self.engagement_type is EngagementType.LABORATORY:
            _require_safe_text(self.lab_description, "lab_description", 512)
            if self.client_reference is not None or self.authorization_document_reference is not None:
                raise ValueError("Laboratory records cannot inherit client authorization fields.")
        else:
            _require_safe_text(self.client_reference, "client_reference", 256)
            _require_safe_text(
                self.authorization_document_reference,
                "authorization_document_reference",
                512,
            )
            if self.lab_description is not None:
                raise ValueError("Client records cannot inherit laboratory authorization fields.")


def _engagement_payload(record: EngagementAuthorizationRecord) -> dict[str, Any]:
    return {
        "engagement_id": record.engagement_id,
        "engagement_type": record.engagement_type.value,
        "authorization_reference": record.authorization_reference,
        "authorized_scopes": list(record.authorized_scopes),
        "exclusions": list(record.exclusions),
        "allowed_protocols": list(record.allowed_protocols),
        "allowed_ports": [asdict(item) for item in record.allowed_ports],
        "permitted_objectives": list(record.permitted_objectives),
        "valid_from": record.valid_from,
        "expires_at": record.expires_at,
        "status": record.status.value,
        "lab_description": record.lab_description,
        "client_reference": record.client_reference,
        "authorization_document_reference": record.authorization_document_reference,
        "allow_private_targets": record.allow_private_targets,
    }


def encode_signed_engagement_record(
    record: EngagementAuthorizationRecord, *, issuer_id: str, key_id: str, signature: bytes
) -> bytes:
    """Encode an already-signed record; this helper does not establish trust."""
    if not isinstance(record, EngagementAuthorizationRecord) or not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("A typed engagement record and Ed25519 signature are required.")
    signed = {"issuer_id": issuer_id, "key_id": key_id, "payload": _engagement_payload(record)}
    return canonical_json_bytes({**signed, "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")})


def _verify_signed_engagement_record(data: bytes) -> EngagementAuthorizationRecord:
    if not isinstance(data, bytes) or not data or len(data) > 65_536:
        raise PermissionError("Signed engagement record is empty or oversized.")
    current = int(time.time())
    try:
        envelope = json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)
        if not isinstance(envelope, dict) or set(envelope) != {"issuer_id", "key_id", "payload", "signature"}:
            raise ValueError("Invalid signed engagement envelope.")
        issuer = _require_safe_text(envelope["issuer_id"], "issuer_id", 128)
        key_id = _require_safe_text(envelope["key_id"], "key_id", 128)
        payload = envelope["payload"]
        expected = {
            "engagement_id", "engagement_type", "authorization_reference", "authorized_scopes", "exclusions",
            "allowed_protocols", "allowed_ports", "permitted_objectives", "valid_from", "expires_at", "status",
            "lab_description", "client_reference", "authorization_document_reference", "allow_private_targets",
        }
        if not isinstance(payload, dict) or set(payload) != expected:
            raise ValueError("Invalid engagement record fields.")
        encoded_signature = envelope["signature"]
        if not isinstance(encoded_signature, str) or len(encoded_signature) > 128:
            raise ValueError("Invalid engagement signature.")
        signature = base64.b64decode(encoded_signature + "=" * (-len(encoded_signature) % 4), altchars=b"-_", validate=True)
        trust_key = _resolve_trusted_key(issuer, key_id, current)
        trust_key.verify(signature, canonical_json_bytes({"issuer_id": issuer, "key_id": key_id, "payload": payload}))
        if not isinstance(payload["allowed_ports"], list):
            raise ValueError("Engagement allowed_ports must be an array.")
        permissions = []
        for item in payload["allowed_ports"]:
            if not isinstance(item, dict) or set(item) != {"protocol", "first", "last"}:
                raise ValueError("Engagement port permission schema is invalid.")
            permissions.append(PortPermission(**item))
        for name in ("authorized_scopes", "exclusions", "allowed_protocols", "permitted_objectives"):
            if not isinstance(payload[name], list):
                raise ValueError(f"Engagement {name} must be an array.")
        return EngagementAuthorizationRecord(
            engagement_id=payload["engagement_id"],
            engagement_type=EngagementType(payload["engagement_type"]),
            authorization_reference=payload["authorization_reference"],
            authorized_scopes=tuple(payload["authorized_scopes"]),
            exclusions=tuple(payload["exclusions"]),
            allowed_protocols=tuple(payload["allowed_protocols"]),
            allowed_ports=tuple(permissions),
            permitted_objectives=tuple(payload["permitted_objectives"]),
            valid_from=payload["valid_from"], expires_at=payload["expires_at"],
            status=EngagementStatus(payload["status"]),
            lab_description=payload["lab_description"], client_reference=payload["client_reference"],
            authorization_document_reference=payload["authorization_document_reference"],
            allow_private_targets=payload["allow_private_targets"],
        )
    except (InvalidSignature, ValueError, TypeError, KeyError, UnicodeDecodeError, json.JSONDecodeError,
            binascii.Error, RecursionError) as exc:
        raise PermissionError("Signed engagement record is invalid or untrusted.") from exc


def _require_safe_text(value: object, field_name: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"{field_name} must contain 1..{maximum} characters.")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{field_name} cannot contain control characters.")
    return value


class UntrustedEngagementSource(Protocol):
    """Returns signed bytes; implementing this protocol does not grant trust."""

    def get_signed_engagement(self, engagement_id: str) -> bytes | None: ...


@dataclass(frozen=True, slots=True)
class _TrustedIssuerKey:
    issuer_id: str
    key_id: str
    public_key: Ed25519PublicKey
    not_before: int
    not_after: int
    state: str


class TrustedKeyConfigurationError(PermissionError):
    """Protected broker trust configuration is missing or invalid."""


def _parse_trust_bundle(data: bytes) -> dict[tuple[str, str], _TrustedIssuerKey]:
    if not isinstance(data, bytes) or not data or len(data) > MAX_TRUST_BUNDLE_BYTES:
        raise TrustedKeyConfigurationError("Trust bundle is empty or oversized.")
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)
        if not isinstance(obj, dict) or set(obj) != {"schema_version", "keys"}:
            raise ValueError("Invalid trust bundle fields.")
        if isinstance(obj["schema_version"], bool) or obj["schema_version"] != 1:
            raise ValueError("Unsupported trust bundle schema.")
        keys = obj["keys"]
        if not isinstance(keys, list) or not 1 <= len(keys) <= 64:
            raise ValueError("Trust bundle key count is invalid.")
        parsed: dict[tuple[str, str], _TrustedIssuerKey] = {}
        for item in keys:
            if not isinstance(item, dict) or set(item) != {
                "issuer_id", "key_id", "public_key", "not_before", "not_after", "state", "purpose"
            }:
                raise ValueError("Trust bundle key entry has unknown or missing fields.")
            if item["purpose"] != "masscan_execution_approval":
                raise ValueError("Trust key purpose is not Masscan execution approval.")
            issuer = _require_safe_text(item["issuer_id"], "issuer_id", 128)
            key_id = _require_safe_text(item["key_id"], "key_id", 128)
            state = item["state"]
            start, end = item["not_before"], item["not_after"]
            if state not in {"active", "revoked"}:
                raise ValueError("Trust key state must be active or revoked.")
            if any(isinstance(v, bool) or not isinstance(v, int) for v in (start, end)) or end <= start:
                raise ValueError("Trust key validity interval is invalid.")
            encoded = item["public_key"]
            if not isinstance(encoded, str):
                raise ValueError("Trust key must be base64 text.")
            raw_key = base64.b64decode(encoded, validate=True)
            if len(raw_key) != 32:
                raise ValueError("Ed25519 public key must be 32 bytes.")
            identity = (issuer, key_id)
            if identity in parsed:
                raise ValueError("Trust bundle contains duplicate issuer/key IDs.")
            parsed[identity] = _TrustedIssuerKey(
                issuer, key_id, Ed25519PublicKey.from_public_bytes(raw_key), start, end, state
            )
        return parsed
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError, binascii.Error, RecursionError) as exc:
        raise TrustedKeyConfigurationError("Trust bundle is malformed or invalid.") from exc


def load_protected_trust_bundle() -> dict[tuple[str, str], _TrustedIssuerKey]:
    """Load fixed-path broker trust configuration; never accept caller paths/keys."""
    try:
        parent = os.stat(os.path.dirname(TRUST_BUNDLE_PATH), follow_symlinks=False)
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
            raise TrustedKeyConfigurationError("Trust bundle directory ownership or mode is unsafe.")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(TRUST_BUNDLE_PATH, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise TrustedKeyConfigurationError("Trust bundle file ownership or mode is unsafe.")
            if info.st_size <= 0 or info.st_size > MAX_TRUST_BUNDLE_BYTES:
                raise TrustedKeyConfigurationError("Trust bundle file size is outside policy.")
            with os.fdopen(fd, "rb", closefd=False) as source:
                data = source.read(MAX_TRUST_BUNDLE_BYTES + 1)
        finally:
            os.close(fd)
    except OSError as exc:
        raise TrustedKeyConfigurationError("Protected trust bundle is unavailable.") from exc
    return _parse_trust_bundle(data)


def _resolve_trusted_key(issuer_id: str, key_id: str, now: int) -> Ed25519PublicKey:
    entry = load_protected_trust_bundle().get((issuer_id, key_id))
    if entry is None or entry.state != "active" or not entry.not_before <= now < entry.not_after:
        raise AuthorizationVerificationError("Signing key is unknown, revoked, or outside its validity period.")
    return entry.public_key


@dataclass(frozen=True, slots=True)
class ValidatedEngagement:
    """Validated engagement snapshot, not a cryptographic authorization token."""

    engagement_id: str
    engagement_type: EngagementType
    authorization_reference: str
    authorized_scopes: tuple[str, ...]
    exclusions: tuple[str, ...]
    allowed_protocols: tuple[str, ...]
    allowed_ports: tuple[PortPermission, ...]
    permitted_objectives: tuple[str, ...]
    valid_until: int
    allow_private_targets: bool
    _issuer: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._issuer is not _ENGAGEMENT_VALIDATOR_ISSUER:
            raise TypeError("Validated engagements must come from EngagementAuthorizationEngine.")


_ENGAGEMENT_VALIDATOR_ISSUER = object()


def is_validated_engagement(value: object) -> bool:
    """Identify an engine-issued in-process snapshot; this is not broker proof."""
    return isinstance(value, ValidatedEngagement) and value._issuer is _ENGAGEMENT_VALIDATOR_ISSUER


class EngagementAuthorizationEngine:
    """Verifies signed records from an untrusted source against protected broker keys."""

    def __init__(self, source: UntrustedEngagementSource) -> None:
        self._source = source

    def load_validated(self, engagement_id: str) -> ValidatedEngagement:
        _require_safe_text(engagement_id, "engagement_id", 256)
        signed_record = self._source.get_signed_engagement(engagement_id)
        if signed_record is None:
            raise PermissionError("Engagement authorization was not found.")
        record = _verify_signed_engagement_record(signed_record)
        if record.engagement_id != engagement_id:
            raise PermissionError("Signed engagement identity does not match the request.")
        if record.status is not EngagementStatus.AUTHORIZED:
            raise PermissionError("Engagement is not authorized.")
        current_time = int(time.time())
        if current_time < record.valid_from or current_time >= record.expires_at:
            raise PermissionError("Engagement authorization is not currently valid.")
        # Validate every scope and exclusion before making a snapshot available.
        from app.integrations.safety import _parse_allowed_scopes

        scope_nets, _scope_hosts = _parse_allowed_scopes(record.authorized_scopes)
        exclusion_nets, exclusion_hosts = _parse_allowed_scopes(record.exclusions) if record.exclusions else ([], [])
        if exclusion_hosts:
            raise ValueError("Engagement exclusions must be numeric addresses or CIDRs.")
        if not isinstance(record.allowed_ports, tuple) or any(
            not isinstance(port, PortPermission) for port in record.allowed_ports
        ):
            raise ValueError("Engagement port permissions must be typed immutable values.")
        if len(record.authorized_scopes) > 256 or len(record.exclusions) > 256:
            raise ValueError("Engagement scope data exceeds policy limits.")
        for excluded in exclusion_nets:
            if not any(
                excluded.version == scope.version and excluded.subnet_of(scope)
                for scope in scope_nets
            ):
                raise ValueError("Engagement exclusion must be contained within authorized scope.")
        return ValidatedEngagement(
            engagement_id=record.engagement_id,
            engagement_type=record.engagement_type,
            authorization_reference=record.authorization_reference,
            authorized_scopes=tuple(record.authorized_scopes),
            exclusions=tuple(record.exclusions),
            allowed_protocols=tuple(record.allowed_protocols),
            allowed_ports=tuple(record.allowed_ports),
            permitted_objectives=tuple(record.permitted_objectives),
            valid_until=record.expires_at,
            allow_private_targets=record.allow_private_targets,
            _issuer=_ENGAGEMENT_VALIDATOR_ISSUER,
        )

    @staticmethod
    def validate_plan_permissions(
        engagement: ValidatedEngagement,
        *,
        protocol: str,
        ports: tuple[PortPermission, ...],
        objective: str,
    ) -> None:
        if engagement._issuer is not _ENGAGEMENT_VALIDATOR_ISSUER:
            raise PermissionError("Engagement context is invalid.")
        current_time = int(time.time())
        if current_time >= engagement.valid_until:
            raise PermissionError("Engagement authorization expired before plan creation.")
        if protocol not in engagement.allowed_protocols:
            raise PermissionError("Protocol is not permitted by this engagement.")
        if objective not in engagement.permitted_objectives:
            raise PermissionError("Objective is not permitted by this engagement.")
        for requested in ports:
            if not any(
                permitted.protocol == requested.protocol
                and permitted.first <= requested.first
                and requested.last <= permitted.last
                for permitted in engagement.allowed_ports
            ):
                raise PermissionError("Requested ports exceed engagement authorization.")


@dataclass(frozen=True, slots=True)
class AuthorizationClaims:
    schema_version: int
    approval_id: str
    request_id: str
    nonce: str
    issuer_id: str
    key_id: str
    human_actor_id: str
    issued_at: int
    expires_at: int
    plan_digest: str
    engagement_id: str
    authorization_reference: str

    def __post_init__(self) -> None:
        if isinstance(self.schema_version, bool) or self.schema_version != 1:
            raise ValueError("Unsupported authorization schema version.")
        for name in (
            "approval_id", "request_id", "nonce", "issuer_id", "key_id", "human_actor_id",
            "plan_digest", "engagement_id", "authorization_reference",
        ):
            _require_safe_text(getattr(self, name), name, 512)
        if not re.fullmatch(r"[0-9a-f]{64}", self.plan_digest):
            raise ValueError("plan_digest must be a lowercase SHA-256 hex digest.")
        uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
        if not re.fullmatch(uuid_pattern, self.request_id) or not re.fullmatch(uuid_pattern, self.approval_id):
            raise ValueError("Approval and request identifiers must be canonical UUIDs.")
        if not re.fullmatch(r"[0-9a-f]{64}", self.nonce):
            raise ValueError("Authorization nonce must contain 256 bits of lowercase hexadecimal entropy.")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (self.issued_at, self.expires_at)):
            raise ValueError("Authorization timestamps must be integer Unix seconds.")
        if self.expires_at <= self.issued_at:
            raise ValueError("Authorization expiry must follow issuance.")
        if self.issued_at < 0:
            raise ValueError("Authorization issuance time cannot be negative.")


def canonical_json_bytes(value: Any) -> bytes:
    """Canonical form: UTF-8 JSON, NFC-independent ASCII escaping, sorted keys,
    compact separators, no NaN/Infinity, and no Python object representations.
    All signed plan strings are normalized to their canonical validated forms.
    """
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def claims_signing_bytes(claims: AuthorizationClaims) -> bytes:
    return canonical_json_bytes(asdict(claims))


def encode_signed_authorization(claims: AuthorizationClaims, signature: bytes) -> bytes:
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Ed25519 signature must be exactly 64 bytes.")
    envelope = {
        "payload": asdict(claims),
        "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
    }
    return canonical_json_bytes(envelope)


class AuthorizationClaimStore(Protocol):
    """Atomic durable claim store required by a production broker."""

    def claim_once(self, approval_id: str, nonce: str, expires_at: int) -> bool: ...


class InMemoryClaimStore:
    """Test-only atomic store. It is not durable or suitable for production."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._approval_ids: set[str] = set()
        self._nonces: set[str] = set()

    def claim_once(self, approval_id: str, nonce: str, expires_at: int) -> bool:
        del expires_at
        with self._lock:
            if approval_id in self._approval_ids or nonce in self._nonces:
                return False
            self._approval_ids.add(approval_id)
            self._nonces.add(nonce)
            return True


class AuthorizationVerificationError(PermissionError):
    """Signed approval is invalid, expired, mismatched, or already consumed."""


def verify_and_claim_authorization(
    token: bytes,
    *,
    claim_store: AuthorizationClaimStore,
    expected_plan_digest: str,
    expected_engagement_id: str,
    expected_authorization_reference: str,
    expected_request_id: str,
) -> AuthorizationClaims:
    """Verify human-service Ed25519 signature and atomically consume approval.

    This is a verifier interface. No private signing key or production claim
    store is provided by CryptoHunter's unprivileged application.
    """
    if not isinstance(token, bytes) or len(token) > 16_384:
        raise AuthorizationVerificationError("Authorization token is invalid or oversized.")
    current = int(time.time())
    try:
        envelope = json.loads(token, object_pairs_hook=_unique_object, parse_constant=_reject_json_constant)
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}:
            raise ValueError("Unexpected token envelope.")
        payload = envelope["payload"]
        if not isinstance(payload, dict) or set(payload) != set(AuthorizationClaims.__dataclass_fields__):
            raise ValueError("Unexpected authorization claims.")
        claims = AuthorizationClaims(**payload)
        encoded_signature = envelope["signature"]
        if not isinstance(encoded_signature, str) or len(encoded_signature) > 128:
            raise ValueError("Invalid signature encoding.")
        signature = base64.b64decode(
            encoded_signature + "=" * (-len(encoded_signature) % 4), altchars=b"-_", validate=True
        )
        if len(signature) != 64:
            raise ValueError("Invalid Ed25519 signature length.")
        trusted_key = _resolve_trusted_key(claims.issuer_id, claims.key_id, current)
        trusted_key.verify(signature, claims_signing_bytes(claims))
    except (InvalidSignature, TypeError, ValueError, binascii.Error, KeyError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise AuthorizationVerificationError("Authorization signature or schema is invalid.") from exc

    if claims.request_id != expected_request_id:
        raise AuthorizationVerificationError("Authorization request ID does not match.")
    if claims.plan_digest != expected_plan_digest:
        raise AuthorizationVerificationError("Authorization does not match the canonical plan.")
    if claims.engagement_id != expected_engagement_id:
        raise AuthorizationVerificationError("Authorization engagement does not match.")
    if claims.authorization_reference != expected_authorization_reference:
        raise AuthorizationVerificationError("Authorization reference does not match.")
    if claims.issued_at > current + MAX_CLOCK_SKEW_SECONDS or claims.expires_at <= current:
        raise AuthorizationVerificationError("Authorization is not currently valid.")
    if claims.expires_at - claims.issued_at > MAX_AUTHORIZATION_LIFETIME_SECONDS:
        raise AuthorizationVerificationError("Authorization lifetime exceeds policy.")
    if not claim_store.claim_once(claims.approval_id, claims.nonce, claims.expires_at):
        raise AuthorizationVerificationError("Authorization was already consumed.")
    return claims


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value}.")


__all__ = [
    "AuthorizationClaimStore",
    "AuthorizationClaims",
    "AuthorizationVerificationError",
    "EngagementAuthorizationEngine",
    "EngagementAuthorizationRecord",
    "UntrustedEngagementSource",
    "EngagementStatus",
    "EngagementType",
    "InMemoryClaimStore",
    "PortPermission",
    "ValidatedEngagement",
    "canonical_json_bytes",
    "claims_signing_bytes",
    "encode_signed_authorization",
    "encode_signed_engagement_record",
    "is_validated_engagement",
    "verify_and_claim_authorization",
    "load_protected_trust_bundle",
    "TrustedKeyConfigurationError",
]
