import json
import os
import subprocess
import sys
from dataclasses import replace

import pytest

from app.cli import main
from app.integrations.masscan_adapter import (
    MASSCAN_CAPABILITIES,
    MAX_RATE_PPS,
    CapabilitySafety,
    MasscanBrokerUnavailableError,
    build_masscan_plan,
    capability_supported,
    capability_documented,
    parse_masscan_ports,
    require_broker,
    verify_plan_dns,
)
from app.integrations.masscan_parser import parse_masscan_json


PUBLIC_V4 = "93.184.216.34"
PUBLIC_SCOPE = "93.184.216.34/32"


@pytest.fixture
def fake_masscan(tmp_path):
    executable = tmp_path / "masscan"
    executable.write_bytes(b"#!/bin/sh\nexit 99\n")
    executable.chmod(0o700)
    return executable


def make_plan(fake_masscan, **overrides):
    options = {
        "targets": [PUBLIC_V4],
        "allowed_scopes": [PUBLIC_SCOPE],
        "objective": "Authorized inventory of exposed web ports",
        "ports": "80,443",
        "which_fn": lambda _name: str(fake_masscan),
        "version": "1.3.2",
        "request_id": "8a6f3aa0-b185-45f0-b0d9-e59e0d3b19e1",
    }
    options.update(overrides)
    return build_masscan_plan(**options)


def make_validated_lab():
    import app.integrations.masscan_authorization as auth
    from app.integrations.masscan_authorization import (
        EngagementAuthorizationEngine, EngagementAuthorizationRecord,
        EngagementStatus, EngagementType, PortPermission, canonical_json_bytes,
    )

    now = int(__import__("time").time())
    record = EngagementAuthorizationRecord(
        engagement_id="lab-1", engagement_type=EngagementType.LABORATORY,
        authorization_reference="lab-authorization-1", authorized_scopes=(PUBLIC_SCOPE,),
        exclusions=(), allowed_protocols=("tcp",), allowed_ports=(PortPermission("tcp", 80, 443),),
        permitted_objectives=("Authorized inventory of exposed web ports",), valid_from=now - 10,
        expires_at=now + 3600, status=EngagementStatus.AUTHORIZED,
        lab_description="Controlled test lab", allow_private_targets=False,
    )

    payload = auth._engagement_payload(record)
    envelope = _signed_engagement_bytes(record)

    class Source:
        def get_signed_engagement(self, engagement_id):
            return envelope if engagement_id == record.engagement_id else None

    return EngagementAuthorizationEngine(Source()).load_validated("lab-1")


def _signed_engagement_bytes(record):
    import base64
    import app.integrations.masscan_authorization as auth
    payload = auth._engagement_payload(record)
    signed_data = {"issuer_id": "test-authority", "key_id": "test-key-v1", "payload": payload}
    signature = _TEST_PRIVATE_KEY.sign(auth.canonical_json_bytes(signed_data))
    return auth.canonical_json_bytes({
        **signed_data,
        "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
    })


from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _TestEd25519PrivateKey
_TEST_PRIVATE_KEY = _TestEd25519PrivateKey.generate()


@pytest.fixture(autouse=True)
def _test_only_trust_bundle(monkeypatch):
    import app.integrations.masscan_authorization as auth
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    public_bytes = _TEST_PRIVATE_KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key = auth._TrustedIssuerKey(
        issuer_id="test-authority", key_id="test-key-v1",
        public_key=auth.Ed25519PublicKey.from_public_bytes(public_bytes),
        not_before=0, not_after=4_000_000_000, state="active",
    )
    monkeypatch.setattr(auth, "load_protected_trust_bundle", lambda: {(key.issuer_id, key.key_id): key})


class MockBrokerFixture:
    """Protocol test double. It verifies gates and never starts a process."""

    def __init__(self, *, claim_store, peer_uid=1000,
                 namespace_verified=True, audit_available=True):
        self.claim_store = claim_store
        self.peer_uid = peer_uid
        self.namespace_verified = namespace_verified
        self.audit_available = audit_available
        self.process_launch_count = 0

    def handle(self, packet, *, peer_uid):
        from app.integrations.masscan_authorization import verify_and_claim_authorization
        from app.integrations.masscan_broker_protocol import BrokerRequest

        if peer_uid != self.peer_uid:
            return "denied"
        request = BrokerRequest.from_bytes(packet)
        plan = request.plan
        try:
            verify_and_claim_authorization(
                request.authorization_token,
                claim_store=self.claim_store,
                expected_plan_digest=request.plan_digest,
                expected_engagement_id=plan["engagement_id"],
                expected_authorization_reference=plan["authorization_reference"],
                expected_request_id=request.request_id,
            )
        except PermissionError:
            return "denied"
        if not self.audit_available or not self.namespace_verified:
            return "failed"
        # A test double never claims to have run Masscan.
        return "authorized_for_mock_only"


def test_capability_registry_is_versioned_and_classified():
    by_name = {capability.name: capability for capability in MASSCAN_CAPABILITIES}
    assert not capability_supported(by_name["ports"], "1.3.2")
    assert capability_documented(by_name["ports"], "1.3.2")
    assert not capability_supported(by_name["ports"], "1.4.0")
    assert not capability_supported(by_name["ports"], "0.9.9")
    assert by_name["banners"].safety is CapabilitySafety.PROHIBITED
    assert by_name["banners"].requires_additional_approval is False
    assert by_name["source_ip"].safety is CapabilitySafety.PROHIBITED
    assert by_name["source_port"].safety is CapabilitySafety.PROHIBITED
    assert by_name["spoof_mac"].safety is CapabilitySafety.PROHIBITED
    assert by_name["configuration"].safety is CapabilitySafety.PROHIBITED
    assert by_name["randomized_order"].safety is CapabilitySafety.SAFE


def test_ports_validate_tcp_udp_ranges_and_reject_broad_or_invalid_values():
    tcp = parse_masscan_ports("22,80-82", protocol="tcp")
    udp = parse_masscan_ports("53,161", protocol="udp")
    assert [item.native_spec() for item in tcp] == ["22", "80-82"]
    assert [item.native_spec() for item in udp] == ["U:53", "U:161"]
    for ports, protocol in (
        ("", "tcp"),
        ("0", "tcp"),
        ("65536", "tcp"),
        ("80-22", "tcp"),
        ("80,,81", "tcp"),
        ("1-65535", "tcp"),
        ("80,80", "tcp"),
        ("53", "sctp"),
    ):
        with pytest.raises(ValueError):
            parse_masscan_ports(ports, protocol=protocol)


def test_plan_pins_numeric_targets_and_binds_all_policy_fields(fake_masscan):
    plan = make_plan(fake_masscan)
    argv = plan.masscan_argv()
    assert plan.masscan_path_preview == str(fake_masscan.resolve())
    assert plan.masscan_sha256
    assert plan.masscan_version == "1.3.2"
    assert plan.resolved_ips == (PUBLIC_V4,)
    assert plan.pinned_targets == (PUBLIC_V4,)
    assert plan.rate_pps == 100 == MAX_RATE_PPS
    assert plan.ports_spec == "80,443"
    assert plan.execution_eligible is False
    assert plan.randomized_host_order is True
    assert str(argv[-1]) == PUBLIC_V4
    assert "authorized" not in " ".join(argv)
    assert plan.fingerprint() == make_plan(fake_masscan).fingerprint()
    assert replace(plan, rate_pps=99).fingerprint() != plan.fingerprint()
    assert replace(plan, authorized_scopes=("93.184.216.0/24",)).fingerprint() != plan.fingerprint()


def test_plan_never_passes_hostname_to_masscan_and_rechecks_dns(fake_masscan):
    answer = [PUBLIC_V4]

    def resolver(_name):
        return answer

    plan = make_plan(
        fake_masscan,
        targets=["scanner.example"],
        allowed_scopes=["scanner.example"],
        resolver_fn=resolver,
    )
    assert "scanner.example" not in plan.masscan_argv()
    assert plan.pinned_targets == (PUBLIC_V4,)
    verify_plan_dns(plan, resolver_fn=resolver)
    answer[:] = ["93.184.216.35"]
    with pytest.raises(ValueError, match="DNS rebinding"):
        verify_plan_dns(plan, resolver_fn=resolver)


def test_dual_stack_targets_are_validated_and_pinned(fake_masscan):
    plan = make_plan(
        fake_masscan,
        targets=[PUBLIC_V4, "2606:2800:220:1::1"],
        allowed_scopes=[PUBLIC_SCOPE, "2606:2800:220:1::1/128"],
    )
    assert plan.pinned_targets == (PUBLIC_V4, "2606:2800:220:1::1")
    assert plan.masscan_argv()[-2:] == (PUBLIC_V4, "2606:2800:220:1::1")


def test_scope_private_target_and_range_limits_are_enforced(fake_masscan):
    with pytest.raises(ValueError, match="scope"):
        make_plan(fake_masscan, allowed_scopes=[])
    with pytest.raises(ValueError, match="outside authorized"):
        make_plan(fake_masscan, allowed_scopes=["93.184.216.33/32"])
    with pytest.raises(ValueError, match="Private"):
        make_plan(fake_masscan, targets=["192.168.1.7"], allowed_scopes=["192.168.1.0/24"])
    private_plan = make_plan(
        fake_masscan,
        targets=["192.168.1.7"],
        allowed_scopes=["192.168.1.0/24"],
        allow_private=True,
    )
    assert private_plan.pinned_targets == ("192.168.1.7",)
    for target, scope in (
        ("0.0.0.0", "0.0.0.0/0"),
        ("224.0.0.1", "224.0.0.0/24"),
        ("169.254.169.254", "169.254.0.0/16"),
        ("93.184.216.0/16", "93.184.0.0/16"),
    ):
        with pytest.raises(ValueError):
            make_plan(fake_masscan, targets=[target], allowed_scopes=[scope], allow_private=True)


def test_mixed_or_out_of_scope_dns_answers_are_rejected(fake_masscan):
    with pytest.raises(ValueError, match="mixed public and private"):
        make_plan(
            fake_masscan,
            targets=["scanner.example"],
            allowed_scopes=["scanner.example"],
            resolver_fn=lambda _name: [PUBLIC_V4, "192.168.1.10"],
        )
    with pytest.raises(ValueError, match="outside authorized"):
        make_plan(
            fake_masscan,
            targets=["scanner.example"],
            allowed_scopes=[PUBLIC_SCOPE],
            resolver_fn=lambda _name: ["93.184.216.35"],
        )


def test_rates_limits_objective_and_executable_are_validated(fake_masscan):
    for rate in (0, -1, 101, True, 100.0):
        with pytest.raises(ValueError, match="rate"):
            make_plan(fake_masscan, rate_pps=rate)
    with pytest.raises(ValueError, match="objective"):
        make_plan(fake_masscan, objective=" ")
    with pytest.raises(ValueError, match="Timeout"):
        make_plan(fake_masscan, timeout_seconds=301)
    with pytest.raises(ValueError, match="Output limit"):
        make_plan(fake_masscan, max_output_bytes=2_000_001)
    with pytest.raises(FileNotFoundError):
        make_plan(fake_masscan, which_fn=lambda _name: "/tmp/not-an-executable")
    with pytest.raises(FileNotFoundError):
        make_plan(fake_masscan, which_fn=lambda _name: None)
    with pytest.raises(ValueError, match="version"):
        make_plan(fake_masscan, version="1.2.9")


def test_combinations_and_exclusions_are_bounded_and_scoped(fake_masscan):
    with pytest.raises(ValueError, match="combination"):
        make_plan(
            fake_masscan,
            targets=["192.0.2.0/24"],
            allowed_scopes=["192.0.2.0/24"],
            allow_private=True,
            ports="1-257",
        )
    plan = make_plan(fake_masscan, exclusions=["93.184.216.34"])
    assert plan.exclusions == (PUBLIC_V4,)
    with pytest.raises(ValueError, match="outside authorized"):
        make_plan(fake_masscan, exclusions=["93.184.216.35"])


def test_missing_broker_fails_closed_and_never_launches_masscan(monkeypatch, fake_masscan):
    launched = []

    def fail_popen(*_args, **_kwargs):
        launched.append(True)
        raise AssertionError("Masscan must not launch without the trusted broker")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    plan = make_plan(fake_masscan)
    with pytest.raises(MasscanBrokerUnavailableError, match="disabled"):
        require_broker()
    with pytest.raises(MasscanBrokerUnavailableError, match="disabled"):
        require_broker().execute(plan, plan.fingerprint())
    assert launched == []


MASSCAN_SAMPLE = [
    {
        "ip": "93.184.216.34",
        "timestamp": "2026-12-10T10:00:00.0000000+0000",
        "ports": [
            {"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 57},
            {"port": 53, "proto": "udp", "status": "open|filtered"},
        ],
    },
    {"ip": "2606:2800:220:1::1", "ports": [{"port": 443, "proto": "tcp", "status": "open"}]},
]


def test_parser_normalizes_ipv4_ipv6_tcp_udp_and_deduplicates():
    raw = json.dumps(MASSCAN_SAMPLE + [MASSCAN_SAMPLE[0]])
    parsed = parse_masscan_json(
        raw,
        scan_id="scan-123",
        target="approved-scope",
        authorization_id="approval-1",
        approved_addresses=["93.184.216.34", "2606:2800:220:1::1"],
        approved_ports=[("tcp", 80, 80), ("tcp", 443, 443), ("udp", 53, 53)],
    )
    assert parsed["summary"] == {"hosts_in_output": 3, "unique_observations": 3, "open_ports": 2}
    assert parsed["observations"][0]["address"] == "93.184.216.34"
    assert parsed["observations"][1]["protocol"] == "udp"
    assert parsed["observations"][2]["address"] == "2606:2800:220:1::1"
    assert parsed["observations"][0]["timestamp"] == MASSCAN_SAMPLE[0]["timestamp"]
    assert all(item["source_tool"] == "masscan" and not item["is_vulnerability"] for item in parsed["observations"])


def test_parser_accepts_empty_output_and_rejects_bad_json_shapes():
    empty = parse_masscan_json("[]", scan_id="id", target=PUBLIC_V4, authorization_id="approval", approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)])
    assert empty["observations"] == []
    for value in (
        "",
        "{broken",
        "{}",
        "[null]",
        '[{"ip":"not-an-ip","ports":[]}]',
        '[{"ip":"93.184.216.35","ports":[]}]',
        '[{"ip":"93.184.216.34"}]',
        '[{"ip":"93.184.216.34","ports":[{"port":0,"proto":"tcp","status":"open"}]}]',
        '[{"ip":"93.184.216.34","ports":[{"port":80,"proto":"icmp","status":"open"}]}]',
        '[{"ip":"93.184.216.34","ports":[{"port":80,"proto":"tcp","status":"confirmed-vulnerable"}]}]',
    ):
        with pytest.raises(ValueError):
            parse_masscan_json(value, scan_id="id", target=PUBLIC_V4, authorization_id="approval", approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)])


def test_parser_enforces_size_count_and_field_bounds():
    with pytest.raises(ValueError, match="byte"):
        parse_masscan_json("[]", scan_id="id", target=PUBLIC_V4, authorization_id="approval", approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)], max_bytes=1)
    with pytest.raises(ValueError, match="record limit"):
        parse_masscan_json("[{},{}]", scan_id="id", target=PUBLIC_V4, authorization_id="approval", approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)], max_records=1)
    long_reason = json.dumps([{"ip": PUBLIC_V4, "ports": [{"port": 80, "proto": "tcp", "status": "open", "reason": "x" * 257}]}])
    with pytest.raises(ValueError, match="reason"):
        parse_masscan_json(long_reason, scan_id="id", target=PUBLIC_V4, authorization_id="approval", approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)])


def test_parser_rejects_duplicate_keys_unapproved_ports_and_cidr_authority():
    options = dict(
        scan_id="id", target=PUBLIC_V4, authorization_id="approval",
        approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)],
    )
    with pytest.raises(ValueError, match="Malformed"):
        parse_masscan_json('[{"ip":"93.184.216.34","ip":"93.184.216.34","ports":[]}]', **options)
    with pytest.raises(ValueError, match="outside the approved plan"):
        parse_masscan_json('[{"ip":"93.184.216.34","ports":[{"port":81,"proto":"tcp","status":"open"}]}]', **options)
    with pytest.raises(ValueError, match="Invalid approved pinned target"):
        parse_masscan_json("[]", **{**options, "approved_addresses": ["93.184.216.0/24"]})


def test_parser_rejects_non_utf8_conflicting_duplicate_and_invalid_timestamps():
    options = dict(
        scan_id="id", target=PUBLIC_V4, authorization_id="approval",
        approved_addresses=[PUBLIC_V4], approved_ports=[("tcp", 80, 80)],
    )
    with pytest.raises(ValueError, match="UTF-8"):
        parse_masscan_json("[]".encode("utf-16"), **options)
    conflicting = json.dumps([
        {"ip": PUBLIC_V4, "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},
        {"ip": PUBLIC_V4, "ports": [{"port": 80, "proto": "tcp", "status": "closed"}]},
    ])
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        parse_masscan_json(conflicting, **options)
    for timestamp in (-1, "not-a-timestamp"):
        raw = json.dumps([{"ip": PUBLIC_V4, "timestamp": timestamp, "ports": []}])
        with pytest.raises(ValueError, match="timestamp"):
            parse_masscan_json(raw, **options)
    for field, value in (("proto", []), ("status", [])):
        port = {"port": 80, "proto": "tcp", "status": "open"}
        port[field] = value
        raw = json.dumps([{"ip": PUBLIC_V4, "ports": [port]}])
        with pytest.raises(ValueError):
            parse_masscan_json(raw, **options)
    with pytest.raises(ValueError, match="at most 256"):
        parse_masscan_json("[]", **{**options, "approved_addresses": [PUBLIC_V4] * 257})


def test_parser_timestamp_iso8601_compatibility_and_strict_rejection():
    options = dict(
        scan_id="id",
        target=PUBLIC_V4,
        authorization_id="approval",
        approved_addresses=[PUBLIC_V4],
        approved_ports=[("tcp", 80, 80)],
    )
    valid_timestamps = (
        "2026-12-10T10:00:00.0000000+0000",
        "2026-12-10T10:00:00.1234567+0000",
        "2026-12-10T10:00:00.123456+00:00",
        "2026-12-10T10:00:00",
        "2026-12-10T10:00:00Z",
        "2026-12-10t10:00:00.1234567z",
        "2026-12-10T10:00:00-0530",
        "2026-12-10T10:00:00+05:30",
        "2026-12-10 10:00:00+0000",
    )
    for ts in valid_timestamps:
        raw = json.dumps([{"ip": PUBLIC_V4, "timestamp": ts, "ports": [{"port": 80, "proto": "tcp", "status": "open"}]}])
        parsed = parse_masscan_json(raw, **options)
        assert parsed["observations"][0]["timestamp"] == ts

    invalid_timestamps = (
        "2026-02-30T10:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-12-10T25:00:00Z",
        "2026-12-10T10:60:00Z",
        "2026-12-10T10:00:60Z",
        "2026-12-10T10:00:00+2500",
        "2026-12-10T10:00:00+25:00",
        "2026-12-10T10:00:00+0060",
        "2026-12-10T10:00:00+00:60",
        "2026-12-10T10:00:00+24:00",
        "2026-12-10T10:00",
        "2026-12-10T10:00Z",
        "2026-12-10",
        "2026-12-10T10:00:00.",
        "2026-12-10T10:00:00Z+00:00",
        "2026-12-10T10:00:00\n",
        "not-a-timestamp",
        "2026-12-10T10:00:00." + ("0" * 240) + "Z",
    )
    for bad_ts in invalid_timestamps:
        raw = json.dumps([{"ip": PUBLIC_V4, "timestamp": bad_ts, "ports": []}])
        with pytest.raises(ValueError, match="timestamp"):
            parse_masscan_json(raw, **options)


def test_plan_snapshots_mutable_sequences_and_fingerprint_binds_policy(fake_masscan):
    targets = [PUBLIC_V4]
    scopes = [PUBLIC_SCOPE]
    exclusions = []
    plan = make_plan(fake_masscan, targets=targets, allowed_scopes=scopes, exclusions=exclusions)
    targets.append("93.184.216.35")
    scopes[0] = "0.0.0.0/0"
    exclusions.append(PUBLIC_V4)
    assert plan.target_labels == (PUBLIC_V4,)
    assert plan.authorized_scopes == (PUBLIC_SCOPE,)
    assert plan.exclusions == ()
    altered = replace(plan, output_policy_id="another-output-policy")
    assert altered.fingerprint() != plan.fingerprint()


def test_plan_is_display_only_and_cli_human_preview_discloses_that(monkeypatch, capsys, fake_masscan):
    monkeypatch.setattr("app.integrations.masscan_adapter._installed_dpkg_masscan_version", lambda *_a, **_k: "1.3.2")
    monkeypatch.setattr("app.integrations.masscan_adapter.shutil.which", lambda _name: str(fake_masscan))
    monkeypatch.setattr("sys.argv", [
        "cryptohunter", "masscan", PUBLIC_V4, "--scope", PUBLIC_SCOPE,
        "--objective", "Inventory", "--ports", "80", "--plan-only",
    ])
    assert main() == 0
    output = capsys.readouterr().out
    assert "NON-AUTHORIZING PREVIEW" in output
    assert "not established" in output


def test_authorization_claims_are_signed_expiring_plan_bound_and_single_use(monkeypatch):
    import dataclasses
    import app.integrations.masscan_authorization as auth
    from app.integrations.masscan_authorization import (
        AuthorizationClaims, AuthorizationVerificationError, InMemoryClaimStore,
        claims_signing_bytes, encode_signed_authorization, verify_and_claim_authorization,
    )

    monkeypatch.setattr(auth.time, "time", lambda: 150)

    claims = AuthorizationClaims(
        schema_version=1, approval_id="b9c74da5-a0e0-4050-95ad-218fb9fcf036",
        request_id="6c086a7c-6077-4d86-a26f-ea90d297de23", nonce="a" * 64,
        issuer_id="test-authority", key_id="test-key-v1", human_actor_id="operator-1", issued_at=100,
        expires_at=200, plan_digest="a" * 64, engagement_id="lab-1", authorization_reference="auth-1",
    )
    token = encode_signed_authorization(claims, _TEST_PRIVATE_KEY.sign(claims_signing_bytes(claims)))
    store = InMemoryClaimStore()
    verified = verify_and_claim_authorization(
        token, claim_store=store, expected_plan_digest="a" * 64,
        expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
        expected_request_id="6c086a7c-6077-4d86-a26f-ea90d297de23",
    )
    assert verified == claims
    with pytest.raises(AuthorizationVerificationError, match="canonical plan"):
        verify_and_claim_authorization(
            token, claim_store=InMemoryClaimStore(), expected_plan_digest="b" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id="6c086a7c-6077-4d86-a26f-ea90d297de23",
        )
    with pytest.raises(AuthorizationVerificationError, match="consumed"):
        verify_and_claim_authorization(
            token, claim_store=store, expected_plan_digest="a" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id="6c086a7c-6077-4d86-a26f-ea90d297de23",
        )
    with pytest.raises(AuthorizationVerificationError, match="request ID"):
        verify_and_claim_authorization(
            token, claim_store=InMemoryClaimStore(), expected_plan_digest="a" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id="different",
        )
    monkeypatch.setattr(auth.time, "time", lambda: 200)
    with pytest.raises(AuthorizationVerificationError, match="currently valid"):
        verify_and_claim_authorization(
            token, claim_store=InMemoryClaimStore(), expected_plan_digest="a" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id="6c086a7c-6077-4d86-a26f-ea90d297de23",
        )

    wrong_issuer = dataclasses.replace(claims, issuer_id="unknown-issuer", approval_id="f03cfeaa-02ec-4954-b22e-987bb1e0e834")
    wrong_issuer_token = encode_signed_authorization(
        wrong_issuer, _TEST_PRIVATE_KEY.sign(claims_signing_bytes(wrong_issuer))
    )
    with pytest.raises(AuthorizationVerificationError, match="unknown, revoked"):
        verify_and_claim_authorization(
            wrong_issuer_token, claim_store=InMemoryClaimStore(), expected_plan_digest="a" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id=claims.request_id,
        )
    unknown_key = dataclasses.replace(claims, key_id="unlisted-key", approval_id="503a86b3-59f5-40ea-a161-f3c91b49886c")
    unknown_token = encode_signed_authorization(unknown_key, _TEST_PRIVATE_KEY.sign(claims_signing_bytes(unknown_key)))
    with pytest.raises(AuthorizationVerificationError, match="unknown, revoked"):
        verify_and_claim_authorization(
            unknown_token, claim_store=InMemoryClaimStore(), expected_plan_digest="a" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id=claims.request_id,
        )
    revoked = auth._TrustedIssuerKey("test-authority", "test-key-v1", _TEST_PRIVATE_KEY.public_key(), 0, 1000, "revoked")
    monkeypatch.setattr(auth, "load_protected_trust_bundle", lambda: {(revoked.issuer_id, revoked.key_id): revoked})
    with pytest.raises(AuthorizationVerificationError, match="unknown, revoked"):
        verify_and_claim_authorization(
            token, claim_store=InMemoryClaimStore(), expected_plan_digest="a" * 64,
            expected_engagement_id="lab-1", expected_authorization_reference="auth-1",
            expected_request_id=claims.request_id,
        )


def test_claim_store_prevents_approval_or_nonce_reuse_and_concurrent_replay():
    from concurrent.futures import ThreadPoolExecutor
    from app.integrations.masscan_authorization import InMemoryClaimStore

    store = InMemoryClaimStore()
    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(
            lambda _index: store.claim_once("approval", "nonce", 200), range(64)
        ))
    assert sum(outcomes) == 1
    assert store.claim_once("approval", "different-nonce", 200) is False
    assert store.claim_once("different-approval", "nonce", 200) is False


def test_signed_engagement_source_rejects_forged_stale_revoked_and_expanded_records():
    from app.integrations.masscan_authorization import (
        EngagementAuthorizationEngine, EngagementAuthorizationRecord,
        EngagementStatus, EngagementType, PortPermission,
    )

    import time
    now = int(time.time())
    base = EngagementAuthorizationRecord(
        engagement_id="client-1", engagement_type=EngagementType.CLIENT,
        authorization_reference="signed-client-record-1", authorized_scopes=(PUBLIC_SCOPE,),
        exclusions=(), allowed_protocols=("tcp",), allowed_ports=(PortPermission("tcp", 80, 443),),
        permitted_objectives=("Authorized client inventory",), valid_from=now - 60,
        expires_at=now + 60, status=EngagementStatus.AUTHORIZED,
        client_reference="Example Client", authorization_document_reference="evidence://auth/1",
    )

    class Source:
        record = base

        def get_signed_engagement(self, engagement_id):
            return _signed_engagement_bytes(self.record) if engagement_id == self.record.engagement_id else None

    source = Source()
    engine = EngagementAuthorizationEngine(source)
    validated = engine.load_validated("client-1")
    assert validated.engagement_type is EngagementType.CLIENT
    source.record = replace(base, expires_at=now)
    with pytest.raises(PermissionError, match="not currently valid"):
        engine.load_validated("client-1")
    source.record = replace(base, status=EngagementStatus.REVOKED)
    with pytest.raises(PermissionError, match="not authorized"):
        engine.load_validated("client-1")
    source.record = replace(base, exclusions=("93.184.216.35/32",))
    with pytest.raises(ValueError, match="contained within authorized scope"):
        engine.load_validated("client-1")
    source.get_signed_engagement = lambda _engagement_id: b'{"engagement_id":"client-1"}'
    with pytest.raises(PermissionError, match="invalid or untrusted"):
        engine.load_validated("client-1")


def test_plan_rejects_engagement_permission_expansion(fake_masscan):
    engagement = make_validated_lab()
    with pytest.raises(PermissionError, match="exceed engagement"):
        make_plan(fake_masscan, engagement=engagement, ports="22")
    with pytest.raises(PermissionError, match="not permitted"):
        make_plan(fake_masscan, engagement=engagement, objective="Different objective")


def test_broker_protocol_is_strict_and_never_runs_executable(fake_masscan):
    import hashlib
    from app.integrations.masscan_broker_protocol import BrokerProtocolError, BrokerRequest

    plan = make_plan(fake_masscan, engagement=make_validated_lab())
    with pytest.raises(BrokerProtocolError, match="disabled"):
        BrokerRequest.from_plan(plan, b"signed-token")
    request = BrokerRequest(plan.request_id, plan.canonical_object(), plan.fingerprint(), b"signed-token")
    encoded = request.to_bytes()
    decoded = BrokerRequest.from_bytes(encoded)
    assert decoded.request_id == plan.request_id
    assert decoded.plan_digest == plan.fingerprint()
    malformed = json.loads(encoded)
    malformed["unexpected"] = True
    with pytest.raises(BrokerProtocolError, match="unknown or missing"):
        BrokerRequest.from_bytes(json.dumps(malformed).encode())
    with pytest.raises(TypeError):
        request.plan["objective"] = "mutated after plan creation"
    assert BrokerRequest.from_bytes(encoded).to_bytes() == encoded
    with pytest.raises(BrokerProtocolError, match="oversized"):
        BrokerRequest.from_bytes(b" " * 65_537)
    with pytest.raises(BrokerProtocolError, match="malformed JSON"):
        BrokerRequest.from_bytes(b'{"schema_version":1,"schema_version":1}')
    assert hashlib.sha256(plan.canonical_bytes()).hexdigest() == plan.fingerprint()


def test_broker_response_requires_request_binding_and_known_schema():
    from app.integrations.masscan_broker_protocol import BrokerProtocolError, parse_broker_response

    good = b'{"request_id":"request-1","result":{},"status":"completed","schema_version":1}'
    # The UUID restriction applies to requests; responses are correlated to the caller's request ID.
    assert parse_broker_response(good, expected_request_id="request-1").status == "completed"
    for payload in (
        b'{"request_id":"other","result":{},"status":"completed","schema_version":1}',
        b'{"request_id":"request-1","result":{},"status":"unknown","schema_version":1}',
        b'{"request_id":"request-1","result":{},"status":"completed","schema_version":1,"extra":0}',
        b'{"request_id":"request-1","request_id":"request-1","result":{},"status":"completed","schema_version":1}',
        b'{"request_id":"request-1","result":{},"status":[],"schema_version":1}',
    ):
        with pytest.raises(BrokerProtocolError):
            parse_broker_response(payload, expected_request_id="request-1")


def test_bounded_response_chunk_framing_detects_order_gaps_duplicates_tampering_and_overflow():
    import hashlib
    import uuid
    from app.integrations.masscan_broker_protocol import (
        MAX_CHUNK_PAYLOAD_BYTES, MAX_PACKET_BYTES, MAX_RESPONSE_BYTES, MAX_RESPONSE_CHUNKS,
        BrokerProtocolError, ResponseChunk, assemble_response_chunks,
    )

    request_id, response_id = str(uuid.uuid4()), str(uuid.uuid4())
    body = b'{"request_id":"' + request_id.encode() + b'","result":{}}'
    pieces = [body[:8], body[8:19], body[19:]]
    digest = hashlib.sha256(body).digest()
    packets = [ResponseChunk(request_id, response_id, i, len(pieces), digest, piece).encode()
               for i, piece in enumerate(pieces)]
    assert assemble_response_chunks(packets, expected_request_id=request_id) == (response_id, body)
    for sequence in (packets[:2], [packets[1], packets[0], packets[2]],
                     [packets[0], packets[0], packets[2]]):
        with pytest.raises(BrokerProtocolError):
            assemble_response_chunks(sequence, expected_request_id=request_id)
    altered = ResponseChunk(request_id, response_id, 1, 3, digest, b"tampered").encode()
    with pytest.raises(BrokerProtocolError, match="digest"):
        assemble_response_chunks([packets[0], altered, packets[2]], expected_request_id=request_id)
    with pytest.raises(BrokerProtocolError, match="different request"):
        assemble_response_chunks(packets, expected_request_id=str(uuid.uuid4()))
    with pytest.raises(BrokerProtocolError, match="packet limit"):
        ResponseChunk(request_id, response_id, 0, 1, digest, b"x" * (MAX_PACKET_BYTES + 1)).encode()
    full_chunk_count = MAX_RESPONSE_CHUNKS
    too_large = b"x" * (MAX_CHUNK_PAYLOAD_BYTES * full_chunk_count)
    all_digest = hashlib.sha256(too_large).digest()
    oversized = [ResponseChunk(
        request_id, response_id, i, full_chunk_count, all_digest,
        too_large[i * MAX_CHUNK_PAYLOAD_BYTES:(i + 1) * MAX_CHUNK_PAYLOAD_BYTES],
    ).encode() for i in range(full_chunk_count)]
    assert len(too_large) > MAX_RESPONSE_BYTES
    with pytest.raises(BrokerProtocolError, match="Aggregate"):
        assemble_response_chunks(oversized, expected_request_id=request_id)


def test_broker_endpoint_identity_is_checked_before_authorization_send(monkeypatch, fake_masscan):
    import os
    import stat
    import app.integrations.masscan_broker_protocol as protocol
    from app.integrations.masscan_broker_protocol import BrokerProtocolError, BrokerRequest

    plan = make_plan(fake_masscan, engagement=make_validated_lab())
    request = BrokerRequest(plan.request_id, plan.canonical_object(), plan.fingerprint(), b"signed-human-token")
    expected_gid = 4711
    monkeypatch.setattr(protocol.grp, "getgrnam", lambda _name: type("Group", (), {"gr_gid": expected_gid})())

    def stat_result(mode, uid, gid):
        return os.stat_result((mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))

    monkeypatch.setattr(protocol.os, "lstat", lambda _path: stat_result(stat.S_IFSOCK | 0o660, 0, expected_gid))
    monkeypatch.setattr(protocol.os, "stat", lambda *_a, **_k: stat_result(stat.S_IFDIR | 0o750, 0, 0))
    sent = []

    class FakeSocket:
        def settimeout(self, _timeout): pass
        def connect(self, _path): pass
        def getsockopt(self, _level, _option, _size): return __import__("struct").pack("3i", 123, 1000, 1000)
        def send(self, packet): sent.append(packet); return len(packet)
        def close(self): pass

    client = protocol.MasscanBrokerClient(socket_factory=lambda *_a: FakeSocket())
    with pytest.raises(BrokerProtocolError, match="peer"):
        client.submit(request)
    assert sent == []


def test_strict_broker_reconstruction_uses_protected_policy_and_ignores_caller_authority(fake_masscan, monkeypatch):
    import hashlib
    import app.integrations.masscan_broker_validation as validation
    from app.integrations.masscan_authorization import canonical_json_bytes
    from app.integrations.masscan_broker_validation import BrokerPlanError, _BrokerPolicy, reconstruct_masscan_plan

    plan = make_plan(fake_masscan)
    document = plan.canonical_object()
    document.update({
        "engagement_id": "lab-synthetic", "authorization_reference": "ref-synthetic",
        "engagement_type": "laboratory", "authorization_status": "plugin-says-approved",
    })
    manifest = tuple(sorted(document["executable_manifest"].items()))
    policy = _BrokerPolicy(
        executable_manifest=manifest,
        runtime_manifest_id=document["runtime_manifest_id"],
        broker_identity_id=document["broker_identity_id"],
        mount_policy_id=document["mount_policy_id"],
        environment_policy_id=document["environment_policy_id"],
        capability_profile_id=document["capability_profile_id"],
        output_policy_id=document["output_policy_id"],
        verified_capabilities=frozenset(document["selected_capabilities"]),
    )
    monkeypatch.setattr(validation, "load_protected_broker_policy", lambda: policy)
    digest = hashlib.sha256(canonical_json_bytes(document)).hexdigest()
    rebuilt = reconstruct_masscan_plan(document, digest)
    assert rebuilt.fingerprint == digest
    assert rebuilt.authorization_verified is False
    assert rebuilt.execution_eligible is False
    assert rebuilt.caller_authorization_status == "plugin-says-approved"
    with pytest.raises(TypeError):
        rebuilt.canonical_document["ports"][0]["first"] = 22
    with pytest.raises(AttributeError):
        rebuilt.canonical_document["ports"].append({"protocol": "tcp", "first": 22, "last": 22})

    for mutate in (
        lambda d: d["executable_manifest"].update({"sha256": "0" * 64}),
        lambda d: d.update(runtime_manifest_id="attacker-runtime"),
        lambda d: d["executable_manifest"].update(extra="unknown"),
        lambda d: d.update(capability_status="verified"),
        lambda d: d.update(selected_capabilities=["targets", "unverified-native-option"]),
    ):
        hostile = json.loads(json.dumps(document))
        mutate(hostile)
        hostile_digest = hashlib.sha256(canonical_json_bytes(hostile)).hexdigest()
        with pytest.raises(BrokerPlanError):
            reconstruct_masscan_plan(hostile, hostile_digest)
    with pytest.raises(BrokerPlanError, match="reconstruction"):
        reconstruct_masscan_plan(document, "0" * 64)

    for mutate in (
        lambda d: d["target_bindings"][0].update(unexpected_nested=True),
        lambda d: d["target_bindings"][0].update(pinned_targets=[]),
        lambda d: d["target_bindings"][0].update(label="duplicate-or-unknown"),
    ):
        hostile = json.loads(json.dumps(document))
        mutate(hostile)
        hostile_digest = hashlib.sha256(canonical_json_bytes(hostile)).hexdigest()
        with pytest.raises(BrokerPlanError):
            reconstruct_masscan_plan(hostile, hostile_digest)


def test_test_only_mock_broker_verifies_peer_signature_replay_audit_and_isolation(fake_masscan):
    import time
    from app.integrations.masscan_authorization import (
        AuthorizationClaims, InMemoryClaimStore, claims_signing_bytes, encode_signed_authorization,
    )
    from app.integrations.masscan_broker_protocol import BrokerRequest

    plan = make_plan(fake_masscan, engagement=make_validated_lab())
    claims = AuthorizationClaims(
        schema_version=1, approval_id="b9c74da5-a0e0-4050-95ad-218fb9fcf036",
        request_id=plan.request_id, nonce="b" * 64, issuer_id="test-authority", key_id="test-key-v1",
        human_actor_id="operator-1", issued_at=int(time.time()), expires_at=int(time.time()) + 120,
        plan_digest=plan.fingerprint(), engagement_id="lab-1",
        authorization_reference="lab-authorization-1",
    )
    token = encode_signed_authorization(claims, _TEST_PRIVATE_KEY.sign(claims_signing_bytes(claims)))
    packet = BrokerRequest(plan.request_id, plan.canonical_object(), plan.fingerprint(), token).to_bytes()
    store = InMemoryClaimStore()
    broker = MockBrokerFixture(claim_store=store)
    assert broker.handle(packet, peer_uid=1000) == "authorized_for_mock_only"
    assert broker.handle(packet, peer_uid=1000) == "denied"  # replay
    assert broker.handle(packet, peer_uid=2000) == "denied"  # peer identity
    assert broker.process_launch_count == 0

    signature = bytearray(_TEST_PRIVATE_KEY.sign(claims_signing_bytes(claims)))
    signature[0] ^= 1
    altered_token = encode_signed_authorization(claims, bytes(signature))
    bad_packet = BrokerRequest(plan.request_id, plan.canonical_object(), plan.fingerprint(), altered_token).to_bytes()
    assert MockBrokerFixture(claim_store=InMemoryClaimStore()).handle(
        bad_packet, peer_uid=1000
    ) == "denied"

    unavailable = MockBrokerFixture(claim_store=InMemoryClaimStore(), audit_available=False)
    assert unavailable.handle(packet, peer_uid=1000) == "failed"
    isolation_failure = MockBrokerFixture(claim_store=InMemoryClaimStore(), namespace_verified=False)
    assert isolation_failure.handle(packet, peer_uid=1000) == "failed"
    assert unavailable.process_launch_count == isolation_failure.process_launch_count == 0


def test_cli_plan_only_displays_broker_blocker_without_spawning(monkeypatch, capsys, fake_masscan):
    def fail_popen(*_args, **_kwargs):
        raise AssertionError("plan-only must never invoke subprocesses")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    monkeypatch.setattr("app.integrations.masscan_adapter._installed_dpkg_masscan_version", lambda *_a, **_k: "1.3.2")
    monkeypatch.setattr("app.integrations.masscan_adapter.shutil.which", lambda _name: str(fake_masscan))
    monkeypatch.setattr(
        "sys.argv",
        [
            "cryptohunter", "masscan", PUBLIC_V4, "--scope", PUBLIC_SCOPE,
            "--objective", "Authorized inventory", "--ports", "80,443", "--plan-only", "--json",
        ],
    )
    assert main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["broker_available"] is False
    assert payload["execution"] == "not available; preview only"
    assert payload["rate_pps"] == 100


def test_cli_active_masscan_fails_before_approval_or_launch(monkeypatch, capsys, fake_masscan):
    launched = []

    def fail_popen(*_args, **_kwargs):
        launched.append(True)
        raise AssertionError("No Masscan subprocess may launch without broker")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    monkeypatch.setattr("app.integrations.masscan_adapter._installed_dpkg_masscan_version", lambda *_a, **_k: "1.3.2")
    monkeypatch.setattr("app.integrations.masscan_adapter.shutil.which", lambda _name: str(fake_masscan))
    monkeypatch.setattr("builtins.input", lambda: (_ for _ in ()).throw(AssertionError("No approval prompt")))
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "masscan", PUBLIC_V4, "--scope", PUBLIC_SCOPE, "--objective", "Inventory", "--ports", "443"],
    )
    assert main() == 1
    assert "privileged broker" in capsys.readouterr().err
    assert launched == []


def test_parser_records_provenance_and_detects_modified_raw_digest():
    import hashlib
    import uuid

    raw = json.dumps(MASSCAN_SAMPLE).encode("utf-8")
    parsed = parse_masscan_json(
        raw,
        scan_id="scan-prov-1",
        target="approved-scope",
        authorization_id="approval-1",
        approved_addresses=["93.184.216.34", "2606:2800:220:1::1"],
        approved_ports=[("tcp", 80, 80), ("tcp", 443, 443), ("udp", 53, 53)],
    )
    prov = parsed["provenance"]
    uuid.UUID(prov["evidence_id"])
    assert prov["source_integration"] == "masscan_parser"
    assert prov["source_tool"] == "masscan"
    assert prov["collection_timestamp"].endswith("Z")
    assert prov["source_output_sha256"] == hashlib.sha256(raw).hexdigest()
    assert prov["collection_status"] == "parsed"
    assert prov["validation_status"] == "validated_against_approved_plan"
    assert prov["immutable_storage"] is False

    modified = json.dumps([{**MASSCAN_SAMPLE[0], "ip": "93.184.216.34"}]).encode("utf-8")
    parsed_mod = parse_masscan_json(
        modified,
        scan_id="scan-prov-1",
        target="approved-scope",
        authorization_id="approval-1",
        approved_addresses=["93.184.216.34"],
        approved_ports=[("tcp", 80, 80), ("udp", 53, 53)],
    )
    assert parsed_mod["provenance"]["source_output_sha256"] != prov["source_output_sha256"]


def test_masscan_ipv4_mapped_link_local_cidr_is_rejected(fake_masscan):
    with pytest.raises(ValueError):
        make_plan(
            fake_masscan,
            targets=["::ffff:169.254.0.0/120"],
            allowed_scopes=["::ffff:169.254.0.0/112"],
            allow_private=True,
        )
