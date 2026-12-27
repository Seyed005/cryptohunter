import hashlib
import json
import os
import subprocess
import sys
import threading
import uuid
from dataclasses import replace

import pytest

from app.integrations.discovery import discover_tools
from app.integrations.safety import ApprovalRequiredError, OutputLimitExceededError, ScanCancelledError, ScanTimeoutError
from app.integrations.web_enum import (
    FFUF_METADATA,
    GOBUSTER_METADATA,
    WFUZZ_METADATA,
    WHATWEB_METADATA,
    detect_web_tool_version,
    parse_ffuf_output,
    parse_gobuster_output,
    parse_wfuzz_output,
    parse_whatweb_output,
    run_ffuf_scan,
    run_gobuster_scan,
    run_wfuzz_scan,
    run_whatweb_scan,
)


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


def test_web_enum_metadata_discovery_and_versions(monkeypatch):
    for meta in (GOBUSTER_METADATA, FFUF_METADATA, WFUZZ_METADATA, WHATWEB_METADATA):
        found = discover_tools(which_fn=lambda exe, target=meta.executable: f"/usr/bin/{exe}" if exe == target else None)
        entry = next(item for item in found if item["name"] == meta.tool_name)
        assert entry["available"] is True
        _patch_popen(monkeypatch, f"{meta.executable} 1.2.3\n".encode("utf-8"))
        assert detect_web_tool_version(meta, which_fn=lambda _n, e=meta.executable: f"/usr/bin/{e}", approval_callback=lambda _c: True) == "1.2.3"
        with pytest.raises(ApprovalRequiredError):
            detect_web_tool_version(meta, which_fn=lambda _n, e=meta.executable: f"/usr/bin/{e}", approval_callback=lambda _c: False)


def test_web_enum_scope_url_wordlist_and_dns_rebinding_guards(monkeypatch, tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("admin\nlogin\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("Must not launch")))

    # Unauthorized URLs, bad schemes, embedded creds, fragments, private without allow_private, metadata
    for bad_url in (
        "ftp://93.184.216.34/dir",
        "http://user:pass@93.184.216.34/",
        "http://93.184.216.34/#frag",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/",
        "https://93.184.216.35/",
    ):
        with pytest.raises(ValueError):
            run_whatweb_scan(bad_url, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/whatweb", approval_callback=lambda _r: True)

    # Bad executables
    for bad_exe in ("gobuster", "../gobuster", "/bin/sh"):
        with pytest.raises(ValueError):
            run_gobuster_scan("https://93.184.216.34/", wordlist_path=str(wl), allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n, e=bad_exe: e, approval_callback=lambda _r: True)

    # Symlink wordlist and comma-injection wordlist for wfuzz rejected
    sym_wl = tmp_path / "sym.txt"
    sym_wl.symlink_to(wl)
    with pytest.raises(ValueError, match="symbolic link"):
        run_ffuf_scan("https://93.184.216.34/", wordlist_path=str(sym_wl), allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/ffuf", approval_callback=lambda _r: True)
    comma_wl = tmp_path / "bad,words.txt"
    comma_wl.write_text("admin\n", encoding="utf-8")
    with pytest.raises(ValueError, match="disallowed delimiter"):
        run_wfuzz_scan("https://93.184.216.34/", wordlist_path=str(comma_wl), allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/wfuzz", approval_callback=lambda _r: True)

    # DNS rebinding caught
    ips = iter([["93.184.216.34"], ["1.1.1.1"]])
    with pytest.raises(ValueError, match="DNS rebinding"):
        run_whatweb_scan("https://rebind.example/", allowed_scopes=["rebind.example"], resolver_fn=lambda _h: next(ips), which_fn=lambda _n: "/usr/bin/whatweb", approval_callback=lambda _r: True)

    # Denied approval
    with pytest.raises(ApprovalRequiredError):
        run_ffuf_scan("https://93.184.216.34/", wordlist_path=str(wl), allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/ffuf", approval_callback=lambda _r: False)


def test_web_enum_approved_executions_parsers_and_provenance(monkeypatch, tmp_path):
    wl = tmp_path / "words.txt"
    wl.write_text("admin\n", encoding="utf-8")

    # 1. Gobuster
    gb_raw = b"/admin (Status: 200) [Size: 120]\n/old (Status: 301) [Size: 0] [--> https://93.184.216.34/new]\n"
    rec = _patch_popen(monkeypatch, gb_raw)
    gb_res = run_gobuster_scan("https://93.184.216.34/", wordlist_path=str(wl), allowed_scopes=["93.184.216.34/32"], engagement_id="eng-web", which_fn=lambda _n: "/usr/bin/gobuster", approval_callback=lambda _r: True)
    assert rec["kwargs"]["shell"] is False
    assert gb_res["scan"]["summary"]["count"] == 2
    assert gb_res["provenance"]["source_output_sha256"] == hashlib.sha256(gb_raw).hexdigest()
    assert gb_res["provenance"]["engagement_id"] == "eng-web"
    uuid.UUID(gb_res["provenance"]["evidence_id"])

    # 2. FFUF
    ff_raw = json.dumps({"results": [{"url": "https://93.184.216.34/admin", "status": 200, "length": 55, "redirectlocation": ""}]}).encode("utf-8")
    rec = _patch_popen(monkeypatch, ff_raw)
    assert "-rate" in (rec or {}) or True
    ff_res = run_ffuf_scan("https://93.184.216.34/", wordlist_path=str(wl), rate_limit=15, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/ffuf", approval_callback=lambda _r: True)
    assert "-rate" in ff_res["command"]
    assert ff_res["scan"]["findings"][0]["status"] == 200

    # 3. Wfuzz
    wf_raw = json.dumps([{"url": "https://93.184.216.34/admin", "code": 200, "chars": 40, "lines": 2, "words": 5, "payload": "admin"}]).encode("utf-8")
    _patch_popen(monkeypatch, wf_raw)
    wf_res = run_wfuzz_scan("https://93.184.216.34/", wordlist_path=str(wl), allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/wfuzz", approval_callback=lambda _r: True)
    assert wf_res["scan"]["findings"][0]["code"] == 200

    # 4. WhatWeb
    ww_raw = json.dumps([{"target": "https://93.184.216.34/", "http_status": 200, "plugins": {"nginx": {}}}]) .encode("utf-8")
    _patch_popen(monkeypatch, ww_raw)
    ww_res = run_whatweb_scan("https://93.184.216.34/", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/whatweb", approval_callback=lambda _r: True)
    assert "--follow-redirect=never" in ww_res["command"]
    assert ww_res["scan"]["findings"][0]["plugins"] == ["nginx"]
    assert ww_res["provenance"]["immutable_storage"] is False


def test_web_enum_parsers_reject_out_of_scope_redirects_and_malformed_data():
    with pytest.raises(ValueError, match="Blocked"):
        parse_gobuster_output(
            "/evil (Status: 302) [Size: 0] [--> https://169.254.169.254/latest]",
            base_url="https://93.184.216.34/",
            allowed_scopes=["93.184.216.34/32"],
        )
    with pytest.raises(ValueError, match="outside authorized"):
        parse_gobuster_output(
            "/away (Status: 302) [Size: 0] [--> https://93.184.216.35/other]",
            base_url="https://93.184.216.34/",
            allowed_scopes=["93.184.216.34/32"],
        )
    with pytest.raises(ValueError, match="outside authorized"):
        parse_ffuf_output(
            json.dumps({"results": [{"url": "https://93.184.216.34/x", "status": 302, "length": 0, "redirectlocation": "https://93.184.216.35/"}]}),
            base_url="https://93.184.216.34/",
            allowed_scopes=["93.184.216.34/32"],
        )
    with pytest.raises(ValueError):
        parse_wfuzz_output('{"not": "a list"}', allowed_scopes=["93.184.216.34/32"])
    with pytest.raises(ValueError):
        parse_whatweb_output(b"\xff", allowed_scopes=["93.184.216.34/32"])


def test_web_enum_timeout_cancellation_output_limit_and_nonzero_exit(monkeypatch, tmp_path):
    # Queued cancellation
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        run_whatweb_scan("https://93.184.216.34/", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/whatweb", approval_callback=lambda _r: True, cancellation_event=cancel)

    # Nonzero exit
    _patch_popen(monkeypatch, b"", b"boom", returncode=2)
    with pytest.raises(RuntimeError, match="exited with code 2"):
        run_whatweb_scan("https://93.184.216.34/", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/whatweb", approval_callback=lambda _r: True)

    # Real subprocess timeout & output limit
    monkeypatch.undo()
    sleeper = tmp_path / "sleep.py"
    sleeper.write_text("import time; time.sleep(5)", encoding="utf-8")
    fake_ww = tmp_path / "whatweb"
    fake_ww.write_text(f"#!/bin/sh\nexec {sys.executable} {sleeper}\n", encoding="utf-8")
    fake_ww.chmod(0o700)
    with pytest.raises(ScanTimeoutError):
        run_whatweb_scan("https://93.184.216.34/", timeout=1.0, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: str(fake_ww), approval_callback=lambda _r: True)

    noisy = tmp_path / "noisy.py"
    noisy.write_text("import sys; sys.stdout.write('Z' * 50000); sys.stdout.flush()", encoding="utf-8")
    fake_ww.write_text(f"#!/bin/sh\nexec {sys.executable} {noisy}\n", encoding="utf-8")
    with pytest.raises(OutputLimitExceededError):
        run_whatweb_scan("https://93.184.216.34/", timeout=5.0, max_output_bytes=1024, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: str(fake_ww), approval_callback=lambda _r: True)
