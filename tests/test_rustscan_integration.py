import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import replace

import pytest

from app.cli import main
from app.integrations import (
    ApprovalRequiredError,
    CommandResult,
    OutputLimitExceededError,
    RUSTSCAN_METADATA,
    ScanCancelledError,
    ScanTimeoutError,
    build_rustscan_command,
    build_rustscan_commands,
    build_rustscan_plan,
    detect_rustscan_version,
    discover_tools,
    parse_rustscan_output,
    run_rustscan_scan,
    validate_scan_target,
)
from app.integrations.rustscan_adapter import validate_rustscan_ports


def _patch_popen(monkeypatch, stdout_bytes: bytes, stderr_bytes: bytes = b"", returncode: int = 0):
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


def test_rustscan_metadata_discovery_and_version_detection(monkeypatch):
    assert RUSTSCAN_METADATA.tool_name == "rustscan"
    assert RUSTSCAN_METADATA.category == "network_recon"
    assert RUSTSCAN_METADATA.executable == "rustscan"

    found = discover_tools(which_fn=lambda exe: "/usr/bin/rustscan" if exe == "rustscan" else None)
    entry = next(item for item in found if item["name"] == "rustscan")
    assert entry == {"name": "rustscan", "category": "network_recon", "available": True, "path": "/usr/bin/rustscan"}

    _patch_popen(monkeypatch, b"rustscan 2.3.0\n")
    with pytest.raises(ApprovalRequiredError):
        detect_rustscan_version(which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _cmd: False)

    ver = detect_rustscan_version(which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _cmd: True)
    assert ver == "2.3.0"


def test_rustscan_executable_validation_rejects_untrusted_paths(tmp_path):
    non_exec = tmp_path / "rustscan"
    non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
    non_exec.chmod(0o600)

    dir_bin = tmp_path / "dir_case" / "rustscan"
    dir_bin.mkdir(parents=True)

    with pytest.raises(FileNotFoundError):
        run_rustscan_scan(
            "93.184.216.34",
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: None,
            approval_callback=lambda _req: True,
        )

    for bad_exe, expected_exc in (
        ("relative/rustscan", ValueError),
        ("./rustscan", ValueError),
        ("/usr/../usr/bin/rustscan", ValueError),
        ("/bin/sh", ValueError),
        ("/usr/bin/rustscan\n", ValueError),
        (str(non_exec), FileNotFoundError),
        (str(dir_bin), FileNotFoundError),
    ):
        with pytest.raises(expected_exc):
            run_rustscan_scan(
                "93.184.216.34",
                allowed_scopes=["93.184.216.34/32"],
                which_fn=lambda _n, exe=bad_exe: exe,
                approval_callback=lambda _req: (_ for _ in ()).throw(AssertionError("Must fail before approval")),
            )


def test_rustscan_argument_construction_and_port_bounds():
    validated = validate_scan_target(
        "dual.example",
        allowed_scopes=["93.184.216.34/32", "2606:2800:220:1::1/128"],
        resolver_fn=lambda _h: ["93.184.216.34", "2606:2800:220:1::1"],
    )
    cmds = build_rustscan_commands("/usr/bin/rustscan", validated, ports="22,80-82", batch_size=250, scan_timeout_ms=1000, tries=2)
    assert cmds == [
        ["/usr/bin/rustscan", "--greppable", "-a", "93.184.216.34", "-b", "250", "-t", "1000", "--tries", "2", "-p", "22,80-82"],
        ["/usr/bin/rustscan", "--greppable", "-a", "2606:2800:220:1::1", "-b", "250", "-t", "1000", "--tries", "2", "-p", "22,80-82"],
    ]
    assert "dual.example" not in cmds[0] + cmds[1]

    with pytest.raises(ValueError, match="Dual-stack"):
        build_rustscan_command("/usr/bin/rustscan", validated)

    for bad_ports in ("", "0", "65536", "80-22", "80,80", "80,79-81", "1-1025", "80;id"):
        with pytest.raises(ValueError):
            validate_rustscan_ports(bad_ports)

    for bad_kwargs in (
        {"batch_size": 0},
        {"batch_size": 1001},
        {"scan_timeout_ms": 99},
        {"scan_timeout_ms": 5001},
        {"tries": 0},
        {"tries": 4},
        {"timeout": 0.5},
        {"timeout": 301.0},
        {"max_output_bytes": 512},
    ):
        with pytest.raises(ValueError):
            build_rustscan_plan(
                "93.184.216.34",
                allowed_scopes=["93.184.216.34/32"],
                which_fn=lambda _n: "/usr/bin/rustscan",
                **bad_kwargs,
            )


def test_rustscan_scope_authorization_dns_rebinding_and_plan_integrity(monkeypatch):
    def fail_popen(*_args, **_kwargs):
        raise AssertionError("Popen must not run without authorization and valid scope")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)

    # Empty scope, unauthorized target, private target without allow_private, IPv4-mapped link-local CIDR
    with pytest.raises(ValueError):
        run_rustscan_scan("93.184.216.34", allowed_scopes=[], which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _r: True)
    with pytest.raises(ValueError):
        run_rustscan_scan("93.184.216.35", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _r: True)
    with pytest.raises(ValueError):
        run_rustscan_scan("127.0.0.1", allowed_scopes=["127.0.0.1/32"], allow_private=False, which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _r: True)
    with pytest.raises(ValueError):
        run_rustscan_scan("::ffff:169.254.0.0/120", allowed_scopes=["::ffff:169.254.0.0/112"], allow_private=True, which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _r: True)

    # Missing or denied approval fails closed
    with pytest.raises(ApprovalRequiredError):
        run_rustscan_scan("93.184.216.34", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=None)
    with pytest.raises(ApprovalRequiredError):
        run_rustscan_scan("93.184.216.34", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/rustscan", approval_callback=lambda _r: False)

    # DNS rebinding between approval and execution fails closed
    answers = iter([["93.184.216.34"], ["1.1.1.1"]])
    with pytest.raises(ValueError, match="DNS rebinding"):
        run_rustscan_scan(
            "rebind.example",
            allowed_scopes=["rebind.example"],
            which_fn=lambda _n: "/usr/bin/rustscan",
            resolver_fn=lambda _h: next(answers),
            approval_callback=lambda _r: True,
        )

    plan = build_rustscan_plan("93.184.216.34", allowed_scopes=["93.184.216.34/32"], ports="80", which_fn=lambda _n: "/usr/bin/rustscan")
    assert replace(plan, ports="443").fingerprint() != plan.fingerprint()
    assert replace(plan, allowed_scopes=("93.184.216.35/32",)).fingerprint() != plan.fingerprint()


def test_rustscan_execution_provenance_env_nonzero_and_partial_failure(monkeypatch):
    import app.integrations.rustscan_adapter as ra

    raw_out = b"93.184.216.34 -> [443,80,80]\n"
    monkeypatch.setenv("CRYPTOHUNTER_SECRET_TOKEN", "should-not-leak")
    recorded = _patch_popen(monkeypatch, raw_out)
    seen = []

    res = run_rustscan_scan(
        "93.184.216.34",
        ports="80,443",
        allowed_scopes=["93.184.216.34/32"],
        engagement_id="eng-42",
        which_fn=lambda _n: "/usr/bin/rustscan",
        approval_callback=lambda req: seen.append(req) or True,
    )
    assert recorded["kwargs"]["shell"] is False
    assert "CRYPTOHUNTER_SECRET_TOKEN" not in recorded["kwargs"]["env"]
    assert res["scan"]["hosts"] == [{"address": "93.184.216.34", "open_ports": [80, 443]}]
    assert res["scan"]["summary"] == {"hosts_found": 1, "unique_open_ports": 2}
    prov = res["provenance"]
    uuid.UUID(prov["evidence_id"])
    assert prov["engagement_id"] == "eng-42"
    assert prov["source_tool"] == "rustscan"
    assert prov["source_integration"] == "rustscan_adapter"
    assert prov["request_digest"] == seen[0].fingerprint()
    assert prov["source_output_sha256"] == hashlib.sha256(raw_out).hexdigest()
    assert prov["immutable_storage"] is False

    # Nonzero exit fails explicitly
    _patch_popen(monkeypatch, b"", b"permission denied", returncode=1)
    with pytest.raises(RuntimeError, match="exited with code 1"):
        run_rustscan_scan(
            "93.184.216.34",
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: "/usr/bin/rustscan",
            approval_callback=lambda _r: True,
        )

    # Dual-stack partial failure attaches validated first-leg scan
    def fake_run_partial(argv, **kwargs):
        if "2606:2800:220:1::1" in argv:
            raise ScanTimeoutError("IPv6 leg timed out")
        return CommandResult(tuple(argv), 0, b"93.184.216.34 -> [80]\n", b"")

    monkeypatch.setattr(ra, "run_tool_command", fake_run_partial)
    with pytest.raises(ScanTimeoutError) as exc_info:
        run_rustscan_scan(
            "dual.example",
            allowed_scopes=["93.184.216.34/32", "2606:2800:220:1::1/128"],
            which_fn=lambda _n: "/usr/bin/rustscan",
            resolver_fn=lambda _h: ["93.184.216.34", "2606:2800:220:1::1"],
            approval_callback=lambda _r: True,
        )
    assert exc_info.value.partial_scan["hosts"] == [{"address": "93.184.216.34", "open_ports": [80]}]


def test_rustscan_timeout_cancellation_and_output_limit(monkeypatch, tmp_path):
    import app.integrations.rustscan_adapter as ra
    import app.integrations.safety as safety

    # Queued cancellation never starts a process
    cancel = threading.Event()
    cancel.set()
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("Must not launch")))
    with pytest.raises(ScanCancelledError):
        run_rustscan_scan(
            "93.184.216.34",
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: "/usr/bin/rustscan",
            approval_callback=lambda _r: True,
            cancellation_event=cancel,
        )

    # Real hanging / noisy subprocess enforcement via safety.run_tool_command
    monkeypatch.undo()
    fake_bin = tmp_path / "rustscan"
    fake_bin.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
    fake_bin.chmod(0o700)

    # Real timeout with python sleeper pretending to be rustscan
    py_sleeper = tmp_path / "sleeper.py"
    py_sleeper.write_text("import time; time.sleep(5)", encoding="utf-8")
    fake_bin.write_text(f"#!/bin/sh\nexec {sys.executable} {py_sleeper}\n", encoding="utf-8")

    with pytest.raises(ScanTimeoutError):
        run_rustscan_scan(
            "93.184.216.34",
            timeout=1.0,
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: str(fake_bin),
            approval_callback=lambda _r: True,
        )

    # Real output limit enforcement
    noisy = tmp_path / "noisy.py"
    noisy.write_text("import sys; sys.stdout.write('A' * 50000); sys.stdout.flush()", encoding="utf-8")
    fake_bin.write_text(f"#!/bin/sh\nexec {sys.executable} {noisy}\n", encoding="utf-8")
    with pytest.raises(OutputLimitExceededError):
        run_rustscan_scan(
            "93.184.216.34",
            timeout=5.0,
            max_output_bytes=1024,
            allowed_scopes=["93.184.216.34/32"],
            which_fn=lambda _n: str(fake_bin),
            approval_callback=lambda _r: True,
        )


def test_rustscan_parser_validation_and_malformed_inputs():
    parsed = parse_rustscan_output(
        "[2606:2800:220:1::1] -> [443, 80, 443]\n93.184.216.34 -> []\n",
        approved_addresses=["2606:2800:220:1::1", "93.184.216.34"],
    )
    assert parsed["hosts"] == [
        {"address": "2606:2800:220:1::1", "open_ports": [80, 443]},
        {"address": "93.184.216.34", "open_ports": []},
    ]
    assert parsed["summary"] == {"hosts_found": 2, "unique_open_ports": 2}

    for bad_out in (
        "",
        "   ",
        b"\xff\xfe",
        "93.184.216.34 -> [80]\x1b[31m",
        "not valid rustscan output",
        "93.184.216.35 -> [80]",  # out-of-scope IP
        "93.184.216.34 -> [0]",
        "93.184.216.34 -> [70000]",
        "93.184.216.34 -> [abc]",
    ):
        with pytest.raises(ValueError):
            parse_rustscan_output(bad_out, approved_addresses=["93.184.216.34"])

    with pytest.raises(ValueError, match="exceeds limit"):
        parse_rustscan_output("93.184.216.34 -> [80]", approved_addresses=["93.184.216.34"], max_bytes=5)


def test_cli_rustscan_plan_only_rejection_and_approved_json(monkeypatch, capsys):
    monkeypatch.setattr("app.integrations.rustscan_adapter.shutil.which", lambda _n: "/usr/bin/rustscan")
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("plan-only must not spawn")))
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "rustscan", "93.184.216.34", "--scope", "93.184.216.34/32", "--ports", "80,443", "--plan-only", "--json"],
    )
    assert main() == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["tool"] == "rustscan"
    assert plan["pinned_targets"] == ["93.184.216.34"]
    assert plan["plan_fingerprint"]

    # Rejected prompt never launches
    monkeypatch.setattr("builtins.input", lambda: "n")
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "rustscan", "93.184.216.34", "--scope", "93.184.216.34/32", "--json"],
    )
    assert main() == 1
    err_out = capsys.readouterr().err
    assert "rustscan_approval_request" in err_out

    # Approved scan returns structured JSON with provenance
    _patch_popen(monkeypatch, b"93.184.216.34 -> [80,443]\n")
    monkeypatch.setattr("builtins.input", lambda: "yes")
    monkeypatch.setattr(
        "sys.argv",
        ["cryptohunter", "rustscan", "93.184.216.34", "--scope", "93.184.216.34/32", "--ports", "80,443", "--engagement-id", "lab-1", "--json"],
    )
    assert main() == 0
    res = json.loads(capsys.readouterr().out)
    assert res["tool"] == "rustscan"
    assert res["scan"]["summary"] == {"hosts_found": 1, "unique_open_ports": 2}
    assert res["provenance"]["engagement_id"] == "lab-1"
