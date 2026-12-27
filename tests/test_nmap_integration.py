import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import replace

import pytest

from app.cli import main
from app.integrations import (
    ApprovalRequiredError,
    CommandResult,
    OutputLimitExceededError,
    ScanTimeoutError,
    ScanCancelledError,
    UnsupportedPlatformError,
    build_nmap_command,
    build_nmap_commands,
    parse_nmap_xml,
    run_nmap_scan,
    run_tool_command,
    validate_scan_target,
)
from app.integrations.safety import _issue_execution_approval

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="/usr/bin/nmap -n -sV -p 22,80 -oX - -- 192.168.1.10" start="1700000000" startstr="Tue Nov 14 22:13:20 2023" version="7.94">
  <host starttime="1700000000" endtime="1700000005">
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac" vendor="Acme Networking"/>
    <hostnames>
      <hostname name="lab-box.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.2p1" extrainfo="Debian" ostype="Linux" conf="10"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24.0" conf="10"/>
        <script id="http-title" output="Welcome"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15" accuracy="96"/>
    </os>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="2001:db8::2" addrtype="ipv6"/>
  </host>
  <runstats>
    <finished timestr="Tue Nov 14 22:13:25 2023" elapsed="5.12"/>
    <hosts up="1" down="1" total="2"/>
  </runstats>
</nmaprun>
"""


def _patch_popen_output(monkeypatch, stdout_bytes: bytes, stderr_bytes: bytes = b"", returncode: int = 0):
    recorded: dict = {}

    class _FakePopen:
        def __init__(self, argv, **kwargs) -> None:
            recorded["argv"] = argv
            recorded["kwargs"] = kwargs
            out_r, out_w = os.pipe()
            err_r, err_w = os.pipe()
            if stdout_bytes:
                os.write(out_w, stdout_bytes)
            os.close(out_w)
            if stderr_bytes:
                os.write(err_w, stderr_bytes)
            os.close(err_w)
            self.stdout = os.fdopen(out_r, "rb")
            self.stderr = os.fdopen(err_r, "rb")
            self._rc = returncode

        def poll(self):
            return self._rc

        def wait(self, timeout=None):
            return self._rc

        def terminate(self):
            return None

        def kill(self):
            return None

    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    return recorded


def _execution_approval(argv, *, timeout=5.0, max_output_bytes=4096, context="test-request"):
    return _issue_execution_approval(
        argv,
        timeout=timeout,
        max_output_bytes=max_output_bytes,
        context_digest=context,
    )


# --- 1. Private Target Authorization & Scope Enforcement ---
def test_private_targets_require_both_allow_private_and_allowed_scopes():
    for target in ("127.0.0.1", "10.0.0.5", "172.16.1.10", "192.168.1.50", "100.64.0.1", "::1", "fd00::1"):
        with pytest.raises(ValueError):
            validate_scan_target(target)
        # allow_private=True alone must NOT authorize unrestricted internal access
        with pytest.raises(ValueError):
            validate_scan_target(target, allow_private=True)
        # allowed_scopes without allow_private=True must also be rejected
        with pytest.raises(ValueError):
            validate_scan_target(target, allow_private=False, allowed_scopes=[target])

    # Explicit allow_private=True + matching allowed_scopes succeeds
    res_v4 = validate_scan_target("192.168.1.50", allow_private=True, allowed_scopes=["192.168.1.0/24"])
    assert res_v4.pinned_targets == ("192.168.1.50",)
    assert res_v4.is_private is True

    res_v6 = validate_scan_target("::1", allow_private=True, allowed_scopes=["::1/128"])
    assert res_v6.pinned_targets == ("::1",)
    assert res_v6.has_ipv6 is True

    # Non-matching allowed_scopes fails
    with pytest.raises(ValueError):
        validate_scan_target("192.168.2.50", allow_private=True, allowed_scopes=["192.168.1.0/24"])


def test_public_target_allowed_scopes_enforced_and_blocked_ranges_always_rejected():
    res = validate_scan_target("93.184.216.34", allowed_scopes=["93.184.216.0/24"])
    assert res.pinned_targets == ("93.184.216.34",)

    with pytest.raises(ValueError):
        validate_scan_target("93.184.216.34", allowed_scopes=["198.51.100.0/24"])

    for blocked in ("0.0.0.0", "169.254.169.254", "224.0.0.1", "fe80::1", "metadata.google.internal"):
        with pytest.raises(ValueError):
            validate_scan_target(blocked, allow_private=True, allowed_scopes=[blocked, "0.0.0.0/0", "::/0"])


def test_public_targets_require_matching_ipv4_ipv6_and_cidr_scopes():
    assert validate_scan_target(
        "93.184.216.34", allowed_scopes=["93.184.216.34/32"]
    ).pinned_targets == ("93.184.216.34",)
    assert validate_scan_target(
        "2606:2800:220:1::1", allowed_scopes=["2606:2800:220:1::1/128"]
    ).pinned_targets == ("2606:2800:220:1::1",)

    for target, scope in (
        ("93.184.216.34", "93.184.216.35/32"),
        ("2606:2800:220:1::1", "2606:2800:220:1::2/128"),
        ("93.184.217.0/25", "93.184.216.0/24"),
        ("2606:2800:220:1::/120", "2606:2800:220:1::/121"),
    ):
        with pytest.raises(ValueError, match="outside authorized allowed_scopes"):
            validate_scan_target(target, allowed_scopes=[scope])

    for target in ("93.184.216.34", "93.184.216.0/25"):
        with pytest.raises(ValueError, match="explicit matching allowed scope"):
            validate_scan_target(target)
    with pytest.raises(ValueError, match="explicit matching allowed scope"):
        validate_scan_target("public.example", resolver_fn=lambda _h: ["93.184.216.34"])


# --- 2. IPv4 / IPv6 CIDR Boundaries ---
def test_ipv4_and_ipv6_cidr_boundaries():
    # /24 (256 hosts) is allowed; /23 (512 hosts) is rejected
    ok_v4 = validate_scan_target("192.168.10.0/24", allow_private=True, allowed_scopes=["192.168.0.0/16"])
    assert ok_v4.target_kind == "cidr"
    assert ok_v4.pinned_targets == ("192.168.10.0/24",)

    with pytest.raises(ValueError, match="exceeds maximum"):
        validate_scan_target("192.168.10.0/23", allow_private=True, allowed_scopes=["192.168.0.0/16"])

    # /120 (256 hosts) is allowed; /119 (512 hosts) is rejected
    ok_v6 = validate_scan_target("2606:2800:220:1::/120", allowed_scopes=["2606:2800:220::/48"])
    assert ok_v6.target_kind == "cidr"
    assert ok_v6.has_ipv6 is True

    with pytest.raises(ValueError, match="exceeds maximum"):
        validate_scan_target("2606:2800:220:1::/119", allowed_scopes=["2606:2800:220::/48"])


# --- 3. DNS Rebinding & Mixed DNS Response Protection ---
def test_hostname_pins_validated_ips_and_rejects_mixed_dns():
    validated = validate_scan_target(
        "target.example",
        allowed_scopes=["93.184.216.0/24"],
        resolver_fn=lambda _h: ["93.184.216.34", "93.184.216.35"],
    )
    assert validated.target_kind == "hostname"
    assert validated.pinned_targets == ("93.184.216.34", "93.184.216.35")

    cmd = build_nmap_command("/usr/bin/nmap", validated, profile="quick")
    # Command pins resolved IPs and disables Nmap DNS resolution (-n)
    assert "-n" in cmd
    assert "target.example" not in cmd
    assert cmd[-2:] == ["93.184.216.34", "93.184.216.35"]

    # Dual-stack answers are validated and pinned into separate family commands.
    dual_stack = validate_scan_target(
        "dual.example",
        allowed_scopes=["2606:2800:220:1::/64", "93.184.216.0/24"],
        resolver_fn=lambda _h: ["2606:2800:220:1::1", "93.184.216.34"],
    )
    assert set(dual_stack.resolved_ips) == {"2606:2800:220:1::1", "93.184.216.34"}
    assert set(dual_stack.pinned_targets) == set(dual_stack.resolved_ips)
    dual_commands = build_nmap_commands("/usr/bin/nmap", dual_stack)
    assert len(dual_commands) == 2
    assert dual_commands[0][-1] == "93.184.216.34"
    assert "-6" not in dual_commands[0]
    assert dual_commands[1][-1] == "2606:2800:220:1::1"
    assert "-6" in dual_commands[1]
    assert all("dual.example" not in command for command in dual_commands)

    with pytest.raises(ValueError, match="outside authorized"):
        validate_scan_target(
            "partial.example",
            allowed_scopes=["93.184.216.0/24", "2606:2800:220:1::/64"],
            resolver_fn=lambda _h: ["93.184.216.34", "2606:2800:220:2::1"],
        )

    # Mixed public + private DNS response must be rejected even with allow_private=True
    with pytest.raises(ValueError, match="mixed"):
        validate_scan_target(
            "rebind.example",
            allow_private=True,
            allowed_scopes=["93.184.216.0/24", "127.0.0.0/8"],
            resolver_fn=lambda _h: ["93.184.216.34", "127.0.0.1"],
        )

    # Mixed public + metadata DNS response must be rejected
    with pytest.raises(ValueError):
        validate_scan_target(
            "meta.example",
            resolver_fn=lambda _h: ["93.184.216.34", "169.254.169.254"],
        )


def test_dns_rebinding_detected_between_approval_and_execution(monkeypatch):
    answers = iter([["93.184.216.34"], ["93.184.216.35"]])

    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Popen must not run when DNS rebinding occurs")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)

    with pytest.raises(ValueError, match="DNS rebinding detected"):
        run_nmap_scan(
            "flip.example",
            allowed_scopes=["93.184.216.0/24"],
            which_fn=lambda _name: "/usr/bin/nmap",
            resolver_fn=lambda _h: next(answers),
            approval_callback=lambda _req: True,
        )


def test_dual_stack_scan_executes_both_numeric_address_families(monkeypatch):
    calls = []
    requests = []

    def fake_run(command, **kwargs):
        calls.append(tuple(command))
        return CommandResult(tuple(command), 0, SAMPLE_NMAP_XML.encode(), b"")

    monkeypatch.setattr("app.integrations.nmap_adapter.run_tool_command", fake_run)
    result = run_nmap_scan(
        "dual.example",
        allowed_scopes=["93.184.216.0/24", "2606:2800:220:1::/64"],
        which_fn=lambda _name: "/usr/bin/nmap",
        resolver_fn=lambda _host: ["93.184.216.34", "2606:2800:220:1::1"],
        approval_callback=lambda request: requests.append(request) is None,
    )
    assert len(calls) == 2
    assert calls[0][-1] == "93.184.216.34"
    assert "-6" not in calls[0]
    assert calls[1][-1] == "2606:2800:220:1::1"
    assert "-6" in calls[1]
    assert "dual.example" not in calls[0] + calls[1]
    assert requests[0].commands == tuple(calls)
    assert result["pinned_targets"] == ["93.184.216.34", "2606:2800:220:1::1"]


# --- 4. True Subprocess Output Limits & Timeout ---
def test_real_subprocess_terminated_when_output_limit_exceeded():
    # Real child process emitting 100 KB; cap at 2048 bytes terminates it early.
    command = [sys.executable, "-c", "import sys; sys.stdout.write('X' * 100000); sys.stdout.flush()"]
    with pytest.raises(OutputLimitExceededError) as exc_info:
        run_tool_command(
            command,
            timeout=5.0,
            max_output_bytes=2048,
            approval=_execution_approval(command, timeout=5.0, max_output_bytes=2048),
            approval_context_digest="test-request",
        )
    assert exc_info.value.captured_bytes == 2048
    assert exc_info.value.captured_bytes <= 2048


@pytest.mark.parametrize("payload_size", [2048, 2049])
def test_output_limit_boundary_never_captures_more_than_configured(payload_size):
    command = [
        sys.executable,
        "-c",
        f"import sys; sys.stdout.buffer.write(b'X' * {payload_size}); sys.stdout.flush()",
    ]
    with pytest.raises(OutputLimitExceededError) as exc_info:
        run_tool_command(
            command,
            timeout=5.0,
            max_output_bytes=2048,
            approval=_execution_approval(command, timeout=5.0, max_output_bytes=2048),
            approval_context_digest="test-request",
        )
    assert exc_info.value.captured_bytes <= 2048


@pytest.mark.parametrize("payload_size", [1024, 1025])
def test_output_limit_is_strict_at_minimum_boundary(payload_size):
    command = [
        sys.executable,
        "-c",
        f"import sys; sys.stderr.buffer.write(b'E' * {payload_size}); sys.stderr.flush()",
    ]
    with pytest.raises(OutputLimitExceededError) as exc_info:
        run_tool_command(
            command,
            timeout=5.0,
            max_output_bytes=1024,
            approval=_execution_approval(command, timeout=5.0, max_output_bytes=1024),
            approval_context_digest="test-request",
        )
    assert exc_info.value.captured_bytes == 1024
    assert exc_info.value.captured_bytes <= 1024


def test_stdout_and_stderr_are_drained_concurrently_with_shared_limit():
    command = [
        sys.executable,
        "-c",
        "import os; os.write(1,b'O'*120000); os.write(2,b'E'*120000)",
    ]
    result = run_tool_command(
        command,
        timeout=5.0,
        max_output_bytes=300000,
        approval=_execution_approval(command, timeout=5.0, max_output_bytes=300000),
        approval_context_digest="test-request",
    )
    assert len(result.stdout) == 120000
    assert len(result.stderr) == 120000
    assert len(result.stdout) + len(result.stderr) <= 300000


def test_real_subprocess_timeout_enforced():
    command = [sys.executable, "-c", "import time; time.sleep(5)"]
    with pytest.raises(ScanTimeoutError):
        run_tool_command(
            command,
            timeout=1.0,
            max_output_bytes=4096,
            approval=_execution_approval(command, timeout=1.0),
            approval_context_digest="test-request",
        )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="process inspection uses /proc")
def test_timeout_kills_sigterm_ignoring_descendant(tmp_path):
    pid_file = tmp_path / "descendant.pid"
    child_code = (
        "import os,signal,sys,time; "
        "open(sys.argv[1],'w').write(str(os.getpid())); "
        "signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)"
    )
    parent_code = (
        "import subprocess,sys,time; "
        f"subprocess.Popen([sys.executable,'-c',{child_code!r},{str(pid_file)!r}]); "
        "time.sleep(30)"
    )
    command = [sys.executable, "-c", parent_code]
    with pytest.raises(ScanTimeoutError):
        run_tool_command(
            command,
            timeout=1.0,
            max_output_bytes=4096,
            approval=_execution_approval(command, timeout=1.0),
            approval_context_digest="test-request",
        )
    descendant_pid = int(pid_file.read_text())
    for _ in range(50):
        if not os.path.exists(f"/proc/{descendant_pid}"):
            break
        time.sleep(0.02)
    proc_stat = f"/proc/{descendant_pid}/stat"
    if os.path.exists(proc_stat):
        # Orphaned descendants cannot be wait()ed by this process; a zombie is
        # terminated and awaiting collection by its new parent.
        state = open(proc_stat, encoding="utf-8").read().split(") ", 1)[1][0]
        assert state == "Z"


def test_running_process_can_be_cancelled_and_reaped():
    command = [sys.executable, "-c", "import time; time.sleep(30)"]
    cancel = threading.Event()
    timer = threading.Timer(0.2, cancel.set)
    timer.start()
    try:
        with pytest.raises(ScanCancelledError):
            run_tool_command(
                command,
                timeout=5.0,
                max_output_bytes=4096,
                approval=_execution_approval(command, timeout=5.0),
                approval_context_digest="test-request",
                cancellation_event=cancel,
            )
    finally:
        timer.cancel()


def test_cancelled_queued_process_never_launches(monkeypatch):
    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Cancelled task must not launch a process")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    command = [sys.executable, "-c", "pass"]
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        run_tool_command(
            command,
            approval=_execution_approval(command),
            approval_context_digest="test-request",
            cancellation_event=cancel,
        )


def test_non_posix_execution_fails_closed(monkeypatch):
    import app.integrations.safety as safety

    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Unsupported platforms must not launch processes")

    monkeypatch.setattr(safety, "_POSIX_PROCESS_GROUPS", False)
    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    command = [sys.executable, "-c", "pass"]
    with pytest.raises(UnsupportedPlatformError, match="POSIX process groups only"):
        run_tool_command(
            command,
            approval=_execution_approval(command),
            approval_context_digest="test-request",
        )


# --- 5. Restrictive Profiles & Argument Validation ---
def test_restrictive_profiles_and_argument_validation():
    target = validate_scan_target("93.184.216.34", allowed_scopes=["93.184.216.34/32"])

    assert build_nmap_command("/usr/bin/nmap", target, profile="quick") == [
        "/usr/bin/nmap", "-n", "-F", "-oX", "-", "--", "93.184.216.34"
    ]
    assert build_nmap_command("/usr/bin/nmap", target, profile="service", ports="22,80-82", timing=3) == [
        "/usr/bin/nmap", "-n", "-sV", "-p", "22,80-82", "-T3", "-oX", "-", "--", "93.184.216.34"
    ]
    assert build_nmap_command("/usr/bin/nmap", target, profile="ping") == [
        "/usr/bin/nmap", "-n", "-sn", "-oX", "-", "--", "93.184.216.34"
    ]

    v6_target = validate_scan_target(
        "2606:2800:220:1::1", allowed_scopes=["2606:2800:220:1::1/128"]
    )
    assert "-6" in build_nmap_command("/usr/bin/nmap", v6_target, profile="quick")

    # Disallowed profile, NSE/aggressive flags, invalid ports, invalid timing, option-injection target
    with pytest.raises(ValueError):
        build_nmap_command("/usr/bin/nmap", target, profile="aggressive")
    with pytest.raises(ValueError):
        build_nmap_command("/usr/bin/nmap", target, profile="ping", ports="80")
    for bad_ports in ("80;id", "0", "65536", "100-50", "T:80", " 80"):
        with pytest.raises(ValueError):
            build_nmap_command("/usr/bin/nmap", target, profile="quick", ports=bad_ports)
    for bad_timing in (-1, 5, True):
        with pytest.raises(ValueError):
            build_nmap_command("/usr/bin/nmap", target, profile="quick", timing=bad_timing)
    for bad_target in ("-sC", "--script=vuln", "http://example.com", "1.2.3.4;id", ""):
        with pytest.raises(ValueError):
            validate_scan_target(bad_target)


# --- 6. Explicit Approval & CLI Enforcement ---
def test_run_nmap_scan_requires_explicit_approval_and_executes_without_shell(monkeypatch):
    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Popen must not run without explicit approval")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)

    with pytest.raises(ApprovalRequiredError):
        run_nmap_scan(
            "93.184.216.34",
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: "/usr/bin/nmap",
        )

    with pytest.raises(ApprovalRequiredError):
        run_nmap_scan(
            "93.184.216.34",
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: "/usr/bin/nmap",
            approval_callback=lambda _req: False,
        )

    recorded = _patch_popen_output(monkeypatch, SAMPLE_NMAP_XML.encode("utf-8"))
    seen_requests = []

    def approve(req):
        seen_requests.append(req)
        return True

    res = run_nmap_scan(
        "192.168.1.10",
        profile="service",
        ports="22,80",
        timing=2,
        allow_private=True,
        allowed_scopes=["192.168.1.0/24"],
        which_fn=lambda _n: "/usr/bin/nmap",
        approval_callback=approve,
    )
    assert len(seen_requests) == 1
    assert seen_requests[0].target == "192.168.1.10"
    assert seen_requests[0].resolved_ips == ("192.168.1.10",)
    assert seen_requests[0].profile == "service"
    assert seen_requests[0].ports == "22,80"
    assert seen_requests[0].timing == 2
    request = seen_requests[0]
    assert request.allowed_scopes == ("192.168.1.0/24",)
    assert request.pinned_targets == ("192.168.1.10",)
    assert request.timeout == 60.0
    assert request.max_output_bytes == 2_000_000
    assert len(request.commands) == 1
    original_digest = request.fingerprint()
    changed_requests = (
        replace(request, target="192.168.1.11"),
        replace(request, allowed_scopes=("192.168.2.0/24",)),
        replace(request, resolved_ips=("192.168.1.11",)),
        replace(request, pinned_targets=("192.168.1.11",)),
        replace(request, ports="23"),
        replace(request, profile="quick"),
        replace(request, timing=3),
        replace(request, timeout=30.0),
        replace(request, max_output_bytes=1_000_000),
        replace(request, commands=(("/usr/bin/nmap", "-n", "-sn", "--", "192.168.1.10"),)),
    )
    assert all(changed.fingerprint() != original_digest for changed in changed_requests)
    assert recorded["kwargs"]["shell"] is False
    assert isinstance(recorded["argv"], list)
    assert res["scan"]["summary"]["hosts_up"] == 1


def test_execution_approval_is_typed_exact_and_single_use(monkeypatch):
    command = [sys.executable, "-c", "pass"]
    grant = _execution_approval(command, timeout=2.0, max_output_bytes=4096)

    def fail_popen(*_args, **_kwargs):
        raise AssertionError("A changed command must be rejected before launch")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    with pytest.raises(ApprovalRequiredError):
        run_tool_command(
            [sys.executable, "-c", "print('modified')"],
            timeout=2.0,
            max_output_bytes=4096,
            approval=grant,
            approval_context_digest="test-request",
        )
    with pytest.raises(ApprovalRequiredError):
        run_tool_command(
            command,
            timeout=3.0,
            max_output_bytes=4096,
            approval=grant,
            approval_context_digest="test-request",
        )
    with pytest.raises(ApprovalRequiredError):
        run_tool_command(
            command,
            timeout=2.0,
            max_output_bytes=4096,
            approval=grant,
            approval_context_digest="different-request",
        )

    with pytest.raises(TypeError):
        run_tool_command(command, approved=True)  # type: ignore[call-arg]


@pytest.mark.parametrize("bad_approval", [None, "fake"])
def test_execution_approval_rejects_missing_or_untyped_object_before_launch(monkeypatch, bad_approval):
    class FakeApproval:
        def consume(self, *_args, **_kwargs):
            return None

    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: calls.append(True))
    approval = FakeApproval() if bad_approval == "fake" else bad_approval
    with pytest.raises(ApprovalRequiredError):
        run_tool_command([sys.executable, "-c", "pass"], approval=approval)
    assert calls == []


def test_execution_approval_rejects_uninitialized_and_modified_instances_before_launch(monkeypatch):
    command = [sys.executable, "-c", "pass"]
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: calls.append(True))
    malformed = object.__new__(type(_execution_approval(command)))
    with pytest.raises(ApprovalRequiredError):
        run_tool_command(command, approval=malformed)

    for field, value, kwargs in (
        ("_argv_digest", "wrong", {}),
        ("_timeout", 6.0, {"timeout": 6.0}),
        ("_max_output_bytes", 8192, {"max_output_bytes": 8192}),
        ("_context_digest", "wrong-context", {"approval_context_digest": "wrong-context"}),
    ):
        grant = _execution_approval(command)
        with pytest.raises(AttributeError):
            setattr(grant, field, value)
        with pytest.raises(ApprovalRequiredError):
            run_tool_command(command, approval=grant, **kwargs)

    assert calls == []


def test_execution_approval_allows_one_valid_launch_and_rejects_reuse(monkeypatch):
    command = [sys.executable, "-c", "pass"]
    grant = _execution_approval(command)
    recorded = _patch_popen_output(monkeypatch, b"")
    run_tool_command(
        command,
        timeout=5.0,
        max_output_bytes=4096,
        approval=grant,
        approval_context_digest="test-request",
    )
    assert recorded["argv"] == command
    with pytest.raises(ApprovalRequiredError):
        run_tool_command(
            command,
            timeout=5.0,
            max_output_bytes=4096,
            approval=grant,
            approval_context_digest="test-request",
        )


@pytest.mark.parametrize("user_reply", ["", "n", "no", "maybe", EOFError()])
def test_cli_nmap_rejects_cancellation_and_never_executes_even_with_json(monkeypatch, capsys, user_reply):
    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Nmap subprocess must never execute when cancelled or EOF")

    def fake_input():
        if isinstance(user_reply, BaseException):
            raise user_reply
        return user_reply

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    monkeypatch.setattr("app.integrations.nmap_adapter.shutil.which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(
        "sys.argv",
        [
            "cryptohunter",
            "nmap",
            "192.168.1.10",
            "--profile",
            "service",
            "--ports",
            "22,80",
            "--timing",
            "3",
            "--allow-private",
            "--scope",
            "192.168.1.0/24",
            "--json",
        ],
    )

    assert main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    approval_payload = json.loads(captured.err.splitlines()[0])
    assert approval_payload["type"] == "nmap_approval_request"
    assert approval_payload["authorization_scope"] == ["192.168.1.0/24"]
    assert approval_payload["resolved_ips"] == ["192.168.1.10"]
    assert approval_payload["pinned_targets"] == ["192.168.1.10"]
    assert approval_payload["profile"] == "service"
    assert approval_payload["ports"] == "22,80"
    assert approval_payload["timing"] == 3
    assert len(approval_payload["commands"]) == 1
    assert "Error:" in captured.err


def test_cli_nmap_approved_json_and_human_output(monkeypatch, capsys):
    _patch_popen_output(monkeypatch, SAMPLE_NMAP_XML.encode("utf-8"))
    monkeypatch.setattr("app.integrations.nmap_adapter.shutil.which", lambda _n: "/usr/bin/nmap")
    monkeypatch.setattr("builtins.input", lambda: "y")

    monkeypatch.setattr(
        "sys.argv",
        [
            "cryptohunter",
            "nmap",
            "192.168.1.10",
            "--allow-private",
            "--scope",
            "192.168.1.0/24",
            "--json",
        ],
    )
    assert main() == 0
    captured = capsys.readouterr()
    assert "Proceed with Nmap scan?" in captured.err
    approval_payload = json.loads(captured.err.splitlines()[0])
    assert approval_payload["authorization_scope"] == ["192.168.1.0/24"]
    assert approval_payload["pinned_targets"] == ["192.168.1.10"]
    payload = json.loads(captured.out)
    assert payload["tool"] == "nmap"
    assert payload["scan"]["hosts"][0]["ports"][0]["port"] == 22

    monkeypatch.setattr(
        "sys.argv",
        [
            "cryptohunter",
            "nmap",
            "192.168.1.10",
            "--allow-private",
            "--scope",
            "192.168.1.0/24",
        ],
    )
    assert main() == 0
    human_capture = capsys.readouterr()
    human_out = human_capture.out
    assert "Authorization scope: 192.168.1.0/24" in human_capture.err
    assert "Pinned targets:     192.168.1.10" in human_capture.err
    assert "Expected activity:" in human_capture.err
    assert "Nmap scan (quick) -> 192.168.1.10" in human_out
    assert "22/tcp  open  (ssh OpenSSH 9.2p1)" in human_out


def test_cli_nmap_missing_binary_returns_error(monkeypatch, capsys):
    monkeypatch.setattr("app.integrations.nmap_adapter.shutil.which", lambda _n: None)
    monkeypatch.setattr("sys.argv", ["cryptohunter", "nmap", "93.184.216.34"])
    assert main() == 1
    assert "not found" in capsys.readouterr().err


# --- 7. XML Parsing & Malformed Input Guards ---
def test_parse_nmap_xml_multiple_addresses_and_malformed_inputs():
    parsed = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert parsed["scanner"] == "nmap"
    assert parsed["summary"] == {"hosts_up": 1, "hosts_down": 1, "hosts_total": 2}

    host0 = parsed["hosts"][0]
    assert host0["addresses"] == [
        {"addr": "192.168.1.10", "addrtype": "ipv4"},
        {"addr": "00:11:22:33:44:55", "addrtype": "mac", "vendor": "Acme Networking"},
    ]
    assert host0["hostnames"] == [{"name": "lab-box.local", "type": "PTR"}]
    assert host0["os_matches"] == [{"name": "Linux 5.15", "accuracy": 96}]
    assert host0["ports"][1]["scripts"] == [{"id": "http-title", "output": "Welcome"}]

    for bad_xml in (
        "",
        "   ",
        "<nmaprun><host></nmaprun>",
        "<other/>",
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><nmaprun/>",
        "<?xml version='1.0' encoding='UTF-16'?><!DOCTYPE foo [<!ENTITY x 'boom'>]><nmaprun/>".encode("utf-16"),
    ):
        with pytest.raises(ValueError):
            parse_nmap_xml(bad_xml)

    with pytest.raises(ValueError, match="exceeds limit"):
        parse_nmap_xml(SAMPLE_NMAP_XML, max_bytes=50)


def test_ipv4_mapped_ipv6_link_local_and_reserved_cidrs_are_always_blocked():
    for cidr in (
        "::ffff:169.254.0.0/120",
        "::ffff:169.254.0.0/112",
        "::ffff:0.0.0.0/104",
        "::ffff:224.0.0.0/100",
        "::ffff:240.0.0.0/100",
        "fe80::/120",
        "ff00::/120",
    ):
        with pytest.raises(ValueError):
            validate_scan_target(cidr, allow_private=True, allowed_scopes=[cidr])

    # Spanning ::ffff:0:0/96 from a broader prefix is also blocked.
    with pytest.raises(ValueError):
        validate_scan_target("::ffff:0.0.0.0/96", allow_private=True, allowed_scopes=["::ffff:0.0.0.0/96"])

    # Private IPv4-mapped CIDR requires both allow_private=True and matching scope.
    with pytest.raises(ValueError):
        validate_scan_target("::ffff:10.0.0.0/120", allow_private=False, allowed_scopes=["::ffff:10.0.0.0/120"])
    mapped_priv = validate_scan_target(
        "::ffff:10.0.0.0/120",
        allow_private=True,
        allowed_scopes=["10.0.0.0/24"],
    )
    assert mapped_priv.is_private is True
    assert mapped_priv.pinned_targets == ("::ffff:10.0.0.0/120",)


def test_nmap_executable_validation_rejects_untrusted_paths(tmp_path):
    non_exec = tmp_path / "nmap"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o600)

    subdir = tmp_path / "dir_case"
    subdir.mkdir()
    dir_nmap = subdir / "nmap"
    dir_nmap.mkdir()

    for bad_exe, expected_exc in (
        ("relative/nmap", ValueError),
        ("./nmap", ValueError),
        ("/usr/../usr/bin/nmap", ValueError),
        ("/bin/sh", ValueError),
        ("/usr/bin/nmap\n", ValueError),
        (str(non_exec), FileNotFoundError),
        (str(dir_nmap), FileNotFoundError),
    ):
        with pytest.raises(expected_exc):
            run_nmap_scan(
                "93.184.216.34",
                allowed_scopes=["93.184.216.34/32"],
                which_fn=lambda _n, exe=bad_exe: exe,
                approval_callback=lambda _req: (_ for _ in ()).throw(AssertionError("Must fail before approval")),
            )


def test_subprocess_receives_sanitized_environment_and_controlled_cwd(monkeypatch):
    import tempfile

    monkeypatch.setenv("CRYPTOHUNTER_TEST_SECRET", "super-secret-value")
    command = [
        sys.executable,
        "-c",
        "import json, os; print(json.dumps({'has_secret': 'CRYPTOHUNTER_TEST_SECRET' in os.environ, 'lc': os.environ.get('LC_ALL'), 'cwd': os.getcwd()}))",
    ]
    result = run_tool_command(
        command,
        timeout=5.0,
        max_output_bytes=4096,
        approval=_execution_approval(command, timeout=5.0),
        approval_context_digest="test-request",
    )
    payload = json.loads(result.stdout.decode("utf-8"))
    assert payload["has_secret"] is False
    assert payload["lc"] == "C"
    assert os.path.realpath(payload["cwd"]) == os.path.realpath(tempfile.gettempdir())


def test_dual_stack_nmap_honors_one_second_budget_and_preserves_partial_on_error(monkeypatch):
    import app.integrations.nmap_adapter as na

    calls: list[tuple[str, ...]] = []

    def fake_run_ok(argv, **kwargs):
        calls.append(tuple(argv))
        time.sleep(0.05)
        addr = argv[-1]
        xml = f'<nmaprun scanner="nmap"><host><status state="up"/><address addr="{addr}" addrtype="ipv4"/></host></nmaprun>'
        return CommandResult(tuple(argv), 0, xml.encode("utf-8"), b"")

    monkeypatch.setattr(na, "run_tool_command", fake_run_ok)
    res = run_nmap_scan(
        "dual.example",
        timeout=1.0,
        allowed_scopes=["93.184.216.34/32", "2606:2800:220:1::1/128"],
        which_fn=lambda _n: "/usr/bin/nmap",
        resolver_fn=lambda _h: ["93.184.216.34", "2606:2800:220:1::1"],
        approval_callback=lambda _req: True,
    )
    assert len(calls) == 2
    assert res["scan"]["summary"]["hosts_total"] == 2

    def fake_run_partial_fail(argv, **kwargs):
        if "-6" in argv:
            raise ScanTimeoutError("IPv6 leg timed out")
        xml = '<nmaprun scanner="nmap"><host><status state="up"/><address addr="93.184.216.34" addrtype="ipv4"/></host></nmaprun>'
        return CommandResult(tuple(argv), 0, xml.encode("utf-8"), b"")

    monkeypatch.setattr(na, "run_tool_command", fake_run_partial_fail)
    with pytest.raises(ScanTimeoutError) as exc_info:
        run_nmap_scan(
            "dual.example",
            timeout=5.0,
            allowed_scopes=["93.184.216.34/32", "2606:2800:220:1::1/128"],
            which_fn=lambda _n: "/usr/bin/nmap",
            resolver_fn=lambda _h: ["93.184.216.34", "2606:2800:220:1::1"],
            approval_callback=lambda _req: True,
        )
    partial = getattr(exc_info.value, "partial_scan", None)
    assert partial is not None
    assert partial["hosts"][0]["addresses"][0]["addr"] == "93.184.216.34"


def test_cleanup_failure_is_recorded_on_timeout(monkeypatch):
    import app.integrations.safety as safety

    _patch_popen_output(monkeypatch, b"")
    monkeypatch.setattr(safety, "_terminate_process", lambda _proc: "Child process survived SIGKILL")
    command = [sys.executable, "-c", "pass"]

    class _NeverClosePopen:
        def __init__(self, argv, **kwargs) -> None:
            r, w = os.pipe()
            self._w = w
            self.stdout = os.fdopen(r, "rb")
            self.stderr = os.fdopen(os.pipe()[0], "rb")
            self.pid = 999999

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(subprocess, "Popen", _NeverClosePopen)
    with pytest.warns(RuntimeWarning, match="survived SIGKILL"), pytest.raises(ScanTimeoutError) as exc_info:
        run_tool_command(
            command,
            timeout=1.0,
            max_output_bytes=4096,
            approval=_execution_approval(command, timeout=1.0),
            approval_context_digest="test-request",
        )
    assert "survived SIGKILL" in getattr(exc_info.value, "cleanup_error", "")


def test_nmap_scan_records_evidence_provenance_and_sha256(monkeypatch):
    import hashlib
    import uuid

    raw_xml = SAMPLE_NMAP_XML.encode("utf-8")
    _patch_popen_output(monkeypatch, raw_xml)
    seen_requests = []

    def approve(req):
        seen_requests.append(req)
        return True

    res = run_nmap_scan(
        "192.168.1.10",
        allowed_scopes=["192.168.1.0/24"],
        allow_private=True,
        which_fn=lambda _n: "/usr/bin/nmap",
        approval_callback=approve,
    )
    prov = res["provenance"]
    uuid.UUID(prov["evidence_id"])
    assert prov["source_integration"] == "nmap_adapter"
    assert prov["source_tool"] == "nmap"
    assert prov["collection_timestamp"].endswith("Z")
    assert prov["request_digest"] == seen_requests[0].fingerprint()
    assert prov["source_output_sha256"] == hashlib.sha256(raw_xml).hexdigest()
    assert prov["command_outputs_sha256"] == [hashlib.sha256(raw_xml).hexdigest()]
    assert prov["collection_status"] == "completed"
    assert prov["immutable_storage"] is False


def test_parse_nmap_xml_enforces_depth_strict_utf8_and_control_char_guards():
    deep_xml = "<nmaprun>" + ("<a>" * 65) + ("</a>" * 65) + "</nmaprun>"
    with pytest.raises(ValueError, match="depth"):
        parse_nmap_xml(deep_xml)

    lone_surrogate = '<nmaprun scanner="nmap"><host><status state="up"/><address addr="93.184.216.34\ud800" addrtype="ipv4"/></host></nmaprun>'
    with pytest.raises(ValueError, match="Unicode"):
        parse_nmap_xml(lone_surrogate)

    ctrl_addr = '<nmaprun scanner="nmap"><host><status state="up"/><address addr="93.184.216.34&#10;evil" addrtype="ipv4"/></host></nmaprun>'
    with pytest.raises(ValueError, match="control"):
        parse_nmap_xml(ctrl_addr)

    long_addr = '<nmaprun scanner="nmap"><host><status state="up"/><address addr="' + ("a" * 513) + '" addrtype="ipv4"/></host></nmaprun>'
    with pytest.raises(ValueError, match="exceeds"):
        parse_nmap_xml(long_addr)

    with pytest.raises(ValueError, match="str or bytes"):
        parse_nmap_xml(12345)  # type: ignore[arg-type]
