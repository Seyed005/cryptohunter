"""Unprivileged client-side protocol for the future Masscan broker.

There is deliberately no server, worker, subprocess, systemd, Bubblewrap, or
privileged installation code in this module. The root-owned socket is absent,
so normal use fails closed at connect time.
"""

from __future__ import annotations

from array import array
import binascii
from dataclasses import dataclass
import base64
import grp
import hashlib
import json
from collections.abc import Mapping
from types import MappingProxyType
import math
import os
import re
import socket
import stat
import struct
import time
from typing import Any, Callable
import uuid

from app.integrations.masscan_adapter import MasscanExecutionPlan
from app.integrations.masscan_authorization import canonical_json_bytes

BROKER_SOCKET_PATH = "/run/cryptohunter/masscan.sock"
IPC_SCHEMA_VERSION = 1
MAX_PACKET_BYTES = 60 * 1024
MAX_REQUEST_BYTES = MAX_PACKET_BYTES
MAX_RESPONSE_BYTES = 2_000_000
_CHUNK_HEADER = struct.Struct("!4s16s16sHH32s")
_CHUNK_MAGIC = b"CHM1"
MAX_CHUNK_PAYLOAD_BYTES = MAX_PACKET_BYTES - _CHUNK_HEADER.size
MAX_RESPONSE_CHUNKS = math.ceil(MAX_RESPONSE_BYTES / MAX_CHUNK_PAYLOAD_BYTES)
BROKER_SOCKET_GROUP_NAME = "cryptohunter-broker"
BROKER_SOCKET_MODE = 0o660
BROKER_PEER_UID = 0
_REQUEST_FIELDS = {"authorization_token", "plan", "plan_digest", "request_id", "schema_version"}
_PLAN_FIELDS = {
    "allow_private", "authorization_reference", "authorization_status", "authorized_scopes", "broker_identity_id",
    "capability_profile_id", "engagement_id", "engagement_type", "environment_policy_id",
    "executable_manifest", "exclusions", "interface", "mount_policy_id", "objective",
    "output_limit_bytes", "output_policy_id", "pinned_targets", "ports", "randomized_host_order",
    "rate_pps", "request_id", "resolved_ips", "runtime_manifest_id", "schema_version",
    "selected_capabilities", "target_bindings", "target_labels", "timeout_milliseconds",
}


class BrokerProtocolError(ValueError):
    """Malformed, unauthenticated, oversized, or unexpected broker message."""


def validate_broker_endpoint(socket_stat: os.stat_result, parent_stat: os.stat_result, peer: tuple[int, int, int]) -> None:
    """Verify root-owned socket metadata and root peer credentials before token send."""
    try:
        expected_gid = grp.getgrnam(BROKER_SOCKET_GROUP_NAME).gr_gid
    except KeyError as exc:
        raise BrokerProtocolError("Dedicated broker client group is not configured.") from exc
    if not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid != 0 or parent_stat.st_mode & 0o022:
        raise BrokerProtocolError("Broker socket directory ownership or permissions are unsafe.")
    if (not stat.S_ISSOCK(socket_stat.st_mode) or socket_stat.st_uid != 0
            or socket_stat.st_gid != expected_gid or stat.S_IMODE(socket_stat.st_mode) != BROKER_SOCKET_MODE):
        raise BrokerProtocolError("Broker socket ownership or permissions do not match policy.")
    if len(peer) != 3 or peer[1] != BROKER_PEER_UID:
        raise BrokerProtocolError("Connected broker peer is not root-owned.")


@dataclass(frozen=True, slots=True)
class ResponseChunk:
    request_id: str
    response_id: str
    index: int
    total: int
    digest: bytes
    payload: bytes

    def encode(self) -> bytes:
        try:
            request = uuid.UUID(self.request_id).bytes
            response = uuid.UUID(self.response_id).bytes
        except (ValueError, AttributeError) as exc:
            raise BrokerProtocolError("Chunk request/response IDs must be UUIDs.") from exc
        if (isinstance(self.index, bool) or not isinstance(self.index, int) or
                isinstance(self.total, bool) or not isinstance(self.total, int) or
                not 1 <= self.total <= MAX_RESPONSE_CHUNKS or not 0 <= self.index < self.total):
            raise BrokerProtocolError("Chunk sequence metadata is invalid.")
        if not isinstance(self.digest, bytes) or len(self.digest) != 32:
            raise BrokerProtocolError("Chunk response digest must be SHA-256.")
        if not isinstance(self.payload, bytes) or len(self.payload) > MAX_CHUNK_PAYLOAD_BYTES:
            raise BrokerProtocolError("Chunk payload exceeds the packet limit.")
        packet = _CHUNK_HEADER.pack(_CHUNK_MAGIC, request, response, self.index, self.total, self.digest) + self.payload
        if len(packet) > MAX_PACKET_BYTES:
            raise BrokerProtocolError("Chunk packet exceeds the absolute packet limit.")
        return packet

    @classmethod
    def decode(cls, packet: bytes) -> "ResponseChunk":
        if not isinstance(packet, bytes) or not _CHUNK_HEADER.size <= len(packet) <= MAX_PACKET_BYTES:
            raise BrokerProtocolError("Chunk packet is empty or oversized.")
        magic, request, response, index, total, digest = _CHUNK_HEADER.unpack(packet[:_CHUNK_HEADER.size])
        if magic != _CHUNK_MAGIC or not 1 <= total <= MAX_RESPONSE_CHUNKS or index >= total:
            raise BrokerProtocolError("Chunk frame header is invalid.")
        return cls(str(uuid.UUID(bytes=request)), str(uuid.UUID(bytes=response)), index, total, digest,
                   packet[_CHUNK_HEADER.size:])


def assemble_response_chunks(chunks: Any, *, expected_request_id: str) -> tuple[str, bytes]:
    """Assemble ordered bounded chunks and verify request binding and aggregate digest."""
    packets = iter(chunks)
    output = bytearray()
    response_id: str | None = None
    expected_total: int | None = None
    expected_digest: bytes | None = None
    for expected_index, raw_packet in enumerate(packets):
        if expected_index >= MAX_RESPONSE_CHUNKS:
            raise BrokerProtocolError("Response contains too many chunks.")
        chunk = ResponseChunk.decode(raw_packet)
        if chunk.request_id != expected_request_id:
            raise BrokerProtocolError("Response chunk belongs to a different request.")
        if chunk.index != expected_index:
            raise BrokerProtocolError("Response chunks are missing, duplicated, or reordered.")
        if expected_index == 0:
            response_id, expected_total, expected_digest = chunk.response_id, chunk.total, chunk.digest
        elif (chunk.response_id != response_id or chunk.total != expected_total or chunk.digest != expected_digest):
            raise BrokerProtocolError("Response chunk metadata changed mid-stream.")
        if len(output) + len(chunk.payload) > MAX_RESPONSE_BYTES:
            raise BrokerProtocolError("Aggregate broker response exceeds its absolute limit.")
        output.extend(chunk.payload)
        if expected_index + 1 == expected_total:
            break
    if expected_total is None or len(output) == 0 and expected_total != 1:
        raise BrokerProtocolError("Response chunk sequence is incomplete.")
    if expected_index + 1 != expected_total:
        raise BrokerProtocolError("Response is missing one or more chunks.")
    if hashlib.sha256(output).digest() != expected_digest:
        raise BrokerProtocolError("Aggregate response digest mismatch.")
    try:
        next(packets)
    except StopIteration:
        pass
    else:
        raise BrokerProtocolError("Unexpected extra response chunks.")
    assert response_id is not None
    return response_id, bytes(output)


@dataclass(frozen=True, slots=True)
class BrokerRequest:
    request_id: str
    plan: Mapping[str, Any]
    plan_digest: str
    authorization_token: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str) or not isinstance(self.plan_digest, str):
            raise BrokerProtocolError("Broker request identifiers must be strings.")
        if not isinstance(self.authorization_token, bytes) or not self.authorization_token:
            raise BrokerProtocolError("Broker request requires an opaque authorization token.")
        object.__setattr__(self, "plan", _freeze(self.plan))

    @classmethod
    def from_plan(cls, plan: MasscanExecutionPlan, authorization_token: bytes) -> "BrokerRequest":
        if not isinstance(plan, MasscanExecutionPlan):
            raise TypeError("Broker requests require a typed MasscanExecutionPlan.")
        if not isinstance(authorization_token, bytes) or not authorization_token or len(authorization_token) > 16_384:
            raise BrokerProtocolError("A signed human authorization token is required.")
        if plan.engagement_id is None or plan.authorization_reference is None:
            raise BrokerProtocolError("Caller-supplied preview scopes are not engagement authorization.")
        if plan.authorization_status.startswith("unverified"):
            raise BrokerProtocolError("An unverified preview plan cannot be submitted for execution.")
        raise BrokerProtocolError(
            "Active requests are disabled until executable, runtime, capability and broker policies are verified."
        )

    def to_bytes(self) -> bytes:
        _validate_plan_document(self.plan, self.request_id, self.plan_digest)
        payload = {
            "authorization_token": base64.urlsafe_b64encode(self.authorization_token).decode("ascii").rstrip("="),
            "plan": _thaw(self.plan),
            "plan_digest": self.plan_digest,
            "request_id": self.request_id,
            "schema_version": IPC_SCHEMA_VERSION,
        }
        encoded = canonical_json_bytes(payload)
        if len(encoded) > MAX_REQUEST_BYTES:
            raise BrokerProtocolError("Broker request exceeds the protocol size limit.")
        return encoded

    @classmethod
    def from_bytes(cls, data: bytes) -> "BrokerRequest":
        if not isinstance(data, bytes) or not data or len(data) > MAX_REQUEST_BYTES:
            raise BrokerProtocolError("Broker request is empty or oversized.")
        try:
            payload = json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise BrokerProtocolError("Broker request is malformed JSON.") from exc
        if not isinstance(payload, dict) or set(payload) != _REQUEST_FIELDS:
            raise BrokerProtocolError("Broker request has unknown or missing fields.")
        if isinstance(payload["schema_version"], bool) or payload["schema_version"] != IPC_SCHEMA_VERSION:
            raise BrokerProtocolError("Unsupported broker protocol version.")
        request_id = payload["request_id"]
        digest = payload["plan_digest"]
        token_value = payload["authorization_token"]
        if not isinstance(request_id, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", request_id
        ):
            raise BrokerProtocolError("Invalid request identifier.")
        if not isinstance(digest, str) or len(digest) != 64:
            raise BrokerProtocolError("Invalid plan digest.")
        if not isinstance(token_value, str) or len(token_value) > 22_000:
            raise BrokerProtocolError("Invalid authorization token encoding.")
        try:
            token = base64.b64decode(token_value + "=" * (-len(token_value) % 4), altchars=b"-_", validate=True)
        except (ValueError, binascii.Error) as exc:
            raise BrokerProtocolError("Invalid authorization token encoding.") from exc
        if not token or len(token) > 16_384:
            raise BrokerProtocolError("Invalid authorization token size.")
        plan_document = payload["plan"]
        _validate_plan_document(plan_document, request_id, digest)
        return cls(request_id, plan_document, digest, token)


@dataclass(frozen=True, slots=True)
class BrokerResponse:
    request_id: str
    status: str
    result: dict[str, Any]


class MasscanBrokerClient:
    """Fixed-path AF_UNIX/SOCK_SEQPACKET client; there is no arbitrary endpoint."""

    def __init__(self, *, timeout_seconds: float = 5.0,
                 socket_factory: Callable[..., socket.socket] = socket.socket) -> None:
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise ValueError("Broker client timeout must be numeric.")
        if not 0.1 <= float(timeout_seconds) <= 30.0:
            raise ValueError("Broker client timeout must be between 0.1 and 30 seconds.")
        self._timeout = float(timeout_seconds)
        self._socket_factory = socket_factory

    def submit(self, request: BrokerRequest) -> BrokerResponse:
        if not isinstance(request, BrokerRequest):
            raise TypeError("Broker client accepts only BrokerRequest values.")
        packet = request.to_bytes()
        connection = self._socket_factory(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            connection.settimeout(self._timeout)
            connection.connect(BROKER_SOCKET_PATH)
            socket_info = os.lstat(BROKER_SOCKET_PATH)
            parent_info = os.stat(os.path.dirname(BROKER_SOCKET_PATH), follow_symlinks=False)
            credential_size = struct.calcsize("3i")
            credentials = struct.unpack(
                "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credential_size)
            )
            validate_broker_endpoint(socket_info, parent_info, credentials)
            sent = connection.send(packet)
            if sent != len(packet):
                raise BrokerProtocolError("Incomplete broker request packet.")
            response = _receive_chunked_response(
                connection, expected_request_id=request.request_id, timeout_seconds=self._timeout
            )
            return parse_broker_response(response, expected_request_id=request.request_id)
        finally:
            connection.close()


def parse_broker_response(data: bytes, *, expected_request_id: str) -> BrokerResponse:
    if not isinstance(data, bytes) or not data or len(data) > MAX_RESPONSE_BYTES:
        raise BrokerProtocolError("Broker response is empty or oversized.")
    try:
        payload = json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise BrokerProtocolError("Broker response is malformed JSON.") from exc
    if not isinstance(payload, dict) or set(payload) != {"request_id", "result", "status", "schema_version"}:
        raise BrokerProtocolError("Broker response has unknown or missing fields.")
    if (isinstance(payload["schema_version"], bool) or payload["schema_version"] != IPC_SCHEMA_VERSION
            or payload["request_id"] != expected_request_id):
        raise BrokerProtocolError("Broker response version or request ID does not match.")
    if not isinstance(payload["status"], str) or payload["status"] not in {
        "completed", "denied", "failed", "cancelled", "timed_out"
    }:
        raise BrokerProtocolError("Broker returned an unknown status.")
    if not isinstance(payload["result"], dict):
        raise BrokerProtocolError("Broker response result must be an object.")
    return BrokerResponse(payload["request_id"], payload["status"], payload["result"])


def _receive_packet_without_fds(connection: socket.socket) -> bytes:
    data, ancillary, flags, _address = connection.recvmsg(
        MAX_PACKET_BYTES + 1,
        socket.CMSG_SPACE(16 * array("i").itemsize),
    )
    received_fds: list[int] = []
    for level, kind, content in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors = array("i")
            usable = len(content) - (len(content) % descriptors.itemsize)
            descriptors.frombytes(content[:usable])
            received_fds.extend(descriptors)
    for descriptor in received_fds:
        try:
            import os
            os.close(descriptor)
        except OSError:
            pass
    if received_fds or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise BrokerProtocolError("Truncated response or unexpected ancillary file descriptor.")
    return data


def _receive_chunked_response(
    connection: socket.socket, *, expected_request_id: str, timeout_seconds: float
) -> bytes:
    deadline = time.monotonic() + timeout_seconds
    packets: list[bytes] = []
    expected_total: int | None = None
    while len(packets) <= MAX_RESPONSE_CHUNKS:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Broker response exceeded its absolute deadline.")
        connection.settimeout(remaining)
        packet = _receive_packet_without_fds(connection)
        if packet == b"":
            break
        chunk = ResponseChunk.decode(packet)
        if expected_total is None:
            expected_total = chunk.total
        packets.append(packet)
        if len(packets) > expected_total:
            raise BrokerProtocolError("Broker sent extra response chunks.")
    if expected_total is None:
        raise BrokerProtocolError("Broker closed without a response.")
    if len(packets) != expected_total:
        raise BrokerProtocolError("Broker closed before all response chunks arrived.")
    # One request per connection: the broker must close after its response. The loop
    # above accepts EOF only after the complete declared chunk count.
    if packet != b"":
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Broker did not close the response connection before deadline.")
        connection.settimeout(remaining)
        if _receive_packet_without_fds(connection) != b"":
            raise BrokerProtocolError("Broker sent data after the declared response.")
    _response_id, assembled = assemble_response_chunks(packets, expected_request_id=expected_request_id)
    return assembled


def _validate_plan_document(plan: object, request_id: str, expected_digest: str) -> None:
    if not isinstance(plan, Mapping) or set(plan) != _PLAN_FIELDS:
        raise BrokerProtocolError("Canonical plan has unknown or missing fields.")
    if (isinstance(plan.get("schema_version"), bool) or plan.get("schema_version") != 1
            or plan.get("request_id") != request_id):
        raise BrokerProtocolError("Canonical plan schema or request ID is invalid.")
    authorization_status = plan.get("authorization_status")
    if not isinstance(authorization_status, str):
        raise BrokerProtocolError("Plan authorization status must be text.")
    if authorization_status.startswith("unverified"):
        raise BrokerProtocolError("Unverified preview plans cannot be submitted.")
    rate = plan.get("rate_pps")
    if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 100:
        raise BrokerProtocolError("Plan rate exceeds the 100 pps ceiling.")
    ports_value = plan.get("ports")
    if not isinstance(ports_value, (list, tuple)) or not ports_value:
        raise BrokerProtocolError("Plan requires explicit port selections.")
    targets_value = plan.get("pinned_targets")
    if not isinstance(targets_value, (list, tuple)) or not targets_value:
        raise BrokerProtocolError("Plan requires pinned numeric targets.")
    thawed = _thaw(plan)
    _validate_plan_values(thawed)
    calculated = hashlib.sha256(canonical_json_bytes(thawed)).hexdigest()
    if calculated != expected_digest:
        raise BrokerProtocolError("Canonical plan digest mismatch.")


def _validate_plan_values(plan: Mapping[str, Any]) -> None:
    if not isinstance(plan.get("authorization_status"), str) or not plan["authorization_status"].startswith(
        "engagement_record_validated"
    ):
        raise BrokerProtocolError("Plan is not bound to a validated engagement record.")
    if not isinstance(plan.get("engagement_id"), str) or not plan["engagement_id"]:
        raise BrokerProtocolError("Plan requires an engagement identifier.")
    engagement_type = plan.get("engagement_type")
    if not isinstance(engagement_type, str) or engagement_type not in {"laboratory", "client"}:
        raise BrokerProtocolError("Plan requires an explicit laboratory or client context.")
    timeout = plan.get("timeout_milliseconds")
    output_limit = plan.get("output_limit_bytes")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1000 <= timeout <= 300_000:
        raise BrokerProtocolError("Plan timeout is outside policy.")
    if isinstance(output_limit, bool) or not isinstance(output_limit, int) or not 1024 <= output_limit <= 2_000_000:
        raise BrokerProtocolError("Plan output limit is outside policy.")
    if not isinstance(plan.get("pinned_targets"), list) or len(plan["pinned_targets"]) > 256:
        raise BrokerProtocolError("Plan target set is invalid.")
    try:
        for target in plan["pinned_targets"]:
            if not isinstance(target, str):
                raise ValueError
            import ipaddress
            ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise BrokerProtocolError("Plan targets must be numeric pinned IPs or CIDRs.") from exc
    ports = plan["ports"]
    if not isinstance(ports, list) or not 1 <= len(ports) <= 1024:
        raise BrokerProtocolError("Plan ports must be explicit and bounded.")
    for port in ports:
        if not isinstance(port, dict) or set(port) != {"first", "last", "protocol"}:
            raise BrokerProtocolError("Plan port selection has an invalid schema.")
        first, last, protocol = port["first"], port["last"], port["protocol"]
        if (not isinstance(protocol, str) or protocol not in {"tcp", "udp"}
                or isinstance(first, bool) or isinstance(last, bool)
                or not isinstance(first, int) or not isinstance(last, int) or not 1 <= first <= last <= 65535):
            raise BrokerProtocolError("Plan port selection is invalid.")


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value}.")


__all__ = [
    "BROKER_SOCKET_PATH", "BrokerProtocolError", "BrokerRequest", "BrokerResponse",
    "MasscanBrokerClient", "parse_broker_response",
]
