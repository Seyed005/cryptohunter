import os
import subprocess
import sys
import threading
import uuid

import pytest

from app.integrations.auth_audit import (
    HASHCAT_METADATA,
    HYDRA_METADATA,
    JOHN_METADATA,
    detect_auth_tool_version,
    identify_audit_hash_format,
    parse_hashcat_output,
    parse_hydra_output,
    parse_john_output,
    run_hashcat_audit,
    run_hydra_audit,
    run_john_audit,
)
from app.integrations.discovery import discover_tools
from app.integrations.safety import ApprovalRequiredError, OutputLimitExceededError, ScanCancelledError, ScanTimeoutError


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


def test_auth_metadata_discovery_version_and_hash_id(monkeypatch):
    for meta in (HYDRA_METADATA, JOHN_METADATA, HASHCAT_METADATA):
        found = discover_tools(which_fn=lambda exe, t=meta.executable: f"/usr/bin/{exe}" if exe == t else None)
        assert next(i for i in found if i["name"] == meta.tool_name)["available"] is True
        _patch_popen(monkeypatch, f"{meta.executable} 9.5\n".encode("utf-8"))
        assert detect_auth_tool_version(meta, which_fn=lambda _n, e=meta.executable: f"/usr/bin/{e}", approval_callback=lambda _c: True) == "9.5"

    ident = identify_audit_hash_format("5d41402abc4b2a76b9719d911017c592")
    assert "MD5" in ident["possible_types"]


def test_auth_audit_scope_bounds_and_approval_guards(monkeypatch, tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("labpass\n", encoding="utf-8")
    hf = tmp_path / "hashes.txt"
    hf.write_text("user:5d41402abc4b2a76b9719d911017c592\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("Must not launch")))

    with pytest.raises(ValueError, match="Unsupported Hydra protocol"):
        run_hydra_audit("127.0.0.1", protocol="rdp", username="admin", wordlist_path=str(wl), allow_private=True, allowed_scopes=["127.0.0.1/32"], which_fn=lambda _n: "/usr/bin/hydra", approval_callback=lambda _r: True)
    with pytest.raises(ValueError, match="tasks"):
        run_hydra_audit("127.0.0.1", username="admin", wordlist_path=str(wl), tasks=10, allow_private=True, allowed_scopes=["127.0.0.1/32"], which_fn=lambda _n: "/usr/bin/hydra", approval_callback=lambda _r: True)
    with pytest.raises(ValueError):
        run_hydra_audit("169.254.169.254", username="admin", wordlist_path=str(wl), allow_private=True, allowed_scopes=["169.254.0.0/16"], which_fn=lambda _n: "/usr/bin/hydra", approval_callback=lambda _r: True)
    with pytest.raises(ApprovalRequiredError):
        run_john_audit(str(hf), wordlist_path=str(wl), which_fn=lambda _n: "/usr/bin/john", approval_callback=lambda _r: False)
    with pytest.raises(ValueError, match="hash_mode"):
        run_hashcat_audit(str(hf), hash_mode=-1, wordlist_path=str(wl), which_fn=lambda _n: "/usr/bin/hashcat", approval_callback=lambda _r: True)


def test_auth_audit_execution_secret_redaction_and_provenance(monkeypatch, tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("labpass\n", encoding="utf-8")
    hf = tmp_path / "hashes.txt"
    hf.write_text("alice:5d41402abc4b2a76b9719d911017c592\n", encoding="utf-8")

    # 1. Hydra (redacts secret)
    hy_raw = b"[22][ssh] host: 127.0.0.1   login: alice   password: supersecretvalue\n"
    _patch_popen(monkeypatch, hy_raw)
    hy_res = run_hydra_audit("127.0.0.1", username="alice", wordlist_path=str(wl), allow_private=True, allowed_scopes=["127.0.0.1/32"], engagement_id="lab-auth", which_fn=lambda _n: "/usr/bin/hydra", approval_callback=lambda _r: True)
    assert "supersecretvalue" not in json_str(hy_res)
    assert hy_res["audit"]["findings"][0]["secret_redacted"] is True
    uuid.UUID(hy_res["provenance"]["evidence_id"])

    # 2. John
    jn_raw = b"Loaded 1 password hash\nalice:supersecretvalue\n"
    _patch_popen(monkeypatch, jn_raw)
    jn_res = run_john_audit(str(hf), wordlist_path=str(wl), hash_format="Raw-MD5", which_fn=lambda _n: "/usr/bin/john", approval_callback=lambda _r: True)
    assert "supersecretvalue" not in json_str(jn_res)
    assert jn_res["audit"]["summary"]["cracked"] == 1

    # 3. Hashcat (--potfile-disable enforced, exit 1 exhausted handled cleanly)
    hc_raw = b"5d41402abc4b2a76b9719d911017c592:supersecretvalue\n"
    _patch_popen(monkeypatch, hc_raw, returncode=0)
    hc_res = run_hashcat_audit(str(hf), hash_mode=0, wordlist_path=str(wl), which_fn=lambda _n: "/usr/bin/hashcat", approval_callback=lambda _r: True)
    assert "--potfile-disable" in hc_res["command"]
    assert "supersecretvalue" not in json_str(hc_res)
    assert hc_res["audit"]["summary"]["cracked"] == 1

    _patch_popen(monkeypatch, b"", returncode=1)
    hc_empty = run_hashcat_audit(str(hf), hash_mode=0, wordlist_path=str(wl), which_fn=lambda _n: "/usr/bin/hashcat", approval_callback=lambda _r: True)
    assert hc_empty["audit"]["summary"]["cracked"] == 0


def json_str(obj) -> str:
    import json
    return json.dumps(obj)


def test_auth_parsers_and_timeout_cancellation_output_limit(monkeypatch, tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("labpass\n", encoding="utf-8")
    hf = tmp_path / "hashes.txt"
    hf.write_text("5d41402abc4b2a76b9719d911017c592\n", encoding="utf-8")

    with pytest.raises(ValueError):
        parse_hydra_output(b"\xff")
    with pytest.raises(ValueError):
        parse_john_output("")
    with pytest.raises(ValueError):
        parse_hashcat_output("x\x1b[31m")

    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        run_john_audit(str(hf), wordlist_path=str(wl), which_fn=lambda _n: "/usr/bin/john", approval_callback=lambda _r: True, cancellation_event=cancel)

    _patch_popen(monkeypatch, b"", b"bad hash", returncode=2)
    with pytest.raises(RuntimeError, match="exited with code 2"):
        run_hashcat_audit(str(hf), hash_mode=0, wordlist_path=str(wl), which_fn=lambda _n: "/usr/bin/hashcat", approval_callback=lambda _r: True)

    monkeypatch.undo()
    sleeper = tmp_path / "sleep.py"
    sleeper.write_text("import time; time.sleep(5)", encoding="utf-8")
    fake_john = tmp_path / "john"
    fake_john.write_text(f"#!/bin/sh\nexec {sys.executable} {sleeper}\n", encoding="utf-8")
    fake_john.chmod(0o700)
    with pytest.raises(ScanTimeoutError):
        run_john_audit(str(hf), wordlist_path=str(wl), timeout=1.0, which_fn=lambda _n: str(fake_john), approval_callback=lambda _r: True)

    noisy = tmp_path / "noisy.py"
    noisy.write_text("import sys; sys.stdout.write('Y' * 50000); sys.stdout.flush()", encoding="utf-8")
    fake_john.write_text(f"#!/bin/sh\nexec {sys.executable} {noisy}\n", encoding="utf-8")
    with pytest.raises(OutputLimitExceededError):
        run_john_audit(str(hf), wordlist_path=str(wl), timeout=5.0, max_output_bytes=1024, which_fn=lambda _n: str(fake_john), approval_callback=lambda _r: True)
