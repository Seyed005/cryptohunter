import hashlib
import json
import os
import subprocess
import sys
import threading
import uuid

import pytest

from app.integrations.discovery import discover_tools
from app.integrations.safety import ApprovalRequiredError, OutputLimitExceededError, ScanCancelledError, ScanTimeoutError
from app.integrations.vuln_assessment import (
    NIKTO_METADATA,
    NUCLEI_METADATA,
    SQLMAP_METADATA,
    TESTSSL_METADATA,
    detect_vuln_tool_version,
    normalize_severity,
    parse_nikto_output,
    parse_nuclei_output,
    parse_sqlmap_output,
    parse_testssl_output,
    run_nikto_scan,
    run_nuclei_scan,
    run_sqlmap_scan,
    run_testssl_scan,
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


def test_vuln_metadata_discovery_and_versions(monkeypatch):
    for meta in (NIKTO_METADATA, NUCLEI_METADATA, SQLMAP_METADATA, TESTSSL_METADATA):
        found = discover_tools(which_fn=lambda exe, t=meta.executable: f"/usr/bin/{exe}" if exe == t else None)
        assert next(i for i in found if i["name"] == meta.tool_name)["available"] is True
        _patch_popen(monkeypatch, f"{meta.executable} 3.1.4\n".encode("utf-8"))
        assert detect_vuln_tool_version(meta, which_fn=lambda _n, e=meta.executable: f"/usr/bin/{e}", approval_callback=lambda _c: True) == "3.1.4"


def test_vuln_safety_bounds_scope_and_non_destructive_flags(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("Must not launch")))

    with pytest.raises(ValueError, match="Unsupported Nikto profile"):
        run_nikto_scan("https://93.184.216.34/", profile="dos", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/nikto", approval_callback=lambda _r: True)
    with pytest.raises(ValueError, match="Nuclei tags"):
        run_nuclei_scan("https://93.184.216.34/", tags=("dos",), allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/nuclei", approval_callback=lambda _r: True)
    with pytest.raises(ValueError, match="SQLmap level"):
        run_sqlmap_scan("https://93.184.216.34/", level=5, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/sqlmap", approval_callback=lambda _r: True)
    with pytest.raises(ValueError):
        run_testssl_scan("169.254.169.254:443", allow_private=True, allowed_scopes=["169.254.0.0/16"], which_fn=lambda _n: "/usr/bin/testssl.sh", approval_callback=lambda _r: True)
    with pytest.raises(ApprovalRequiredError):
        run_nuclei_scan("https://93.184.216.34/", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/nuclei", approval_callback=lambda _r: False)

    # DNS rebinding check
    ips = iter([["93.184.216.34"], ["1.1.1.1"]])
    with pytest.raises(ValueError, match="DNS rebinding"):
        run_testssl_scan("rebind.example:443", allowed_scopes=["rebind.example"], resolver_fn=lambda _h: next(ips), which_fn=lambda _n: "/usr/bin/testssl.sh", approval_callback=lambda _r: True)


def test_vuln_approved_executions_parsers_and_provenance(monkeypatch):
    # 1. Nikto
    nk_raw = json.dumps({"host": "93.184.216.34", "vulnerabilities": [{"id": "0001", "method": "GET", "url": "/", "msg": "Missing HSTS", "OSVDB": "1234"}]}).encode("utf-8")
    rec = _patch_popen(monkeypatch, nk_raw)
    nk_res = run_nikto_scan("https://93.184.216.34/", allowed_scopes=["93.184.216.34/32"], engagement_id="eng-v", which_fn=lambda _n: "/usr/bin/nikto", approval_callback=lambda _r: True)
    assert rec["kwargs"]["shell"] is False
    assert nk_res["scan"]["findings"][0]["references"] == ["1234"]
    assert nk_res["provenance"]["source_output_sha256"] == hashlib.sha256(nk_raw).hexdigest()

    # 2. Nuclei
    nu_raw = (json.dumps({"template-id": "http-missing-csp", "matched-at": "https://93.184.216.34/", "info": {"name": "Missing CSP", "severity": "LOW", "reference": ["https://owasp.org"]}}) + "\n").encode("utf-8")
    _patch_popen(monkeypatch, nu_raw)
    nu_res = run_nuclei_scan("https://93.184.216.34/", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/nuclei", approval_callback=lambda _r: True)
    assert "-no-interactsh" in nu_res["command"]
    assert nu_res["scan"]["findings"][0]["severity"] == "low"

    # 3. SQLmap (strict non-destructive flags)
    sq_raw = b"Parameter: id (GET)\n    Type: boolean-based blind\n    Title: AND boolean-based blind\n"
    _patch_popen(monkeypatch, sq_raw)
    sq_res = run_sqlmap_scan("https://93.184.216.34/?id=1", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/sqlmap", approval_callback=lambda _r: True)
    assert "--risk" in sq_res["command"] and "1" in sq_res["command"]
    assert "--technique=BE" in sq_res["command"]
    assert sq_res["scan"]["summary"]["vulnerable"] is True

    # 4. testssl.sh
    ts_raw = json.dumps([{"id": "TLS1_2", "severity": "OK", "finding": "offered", "cve": "", "cwe": "CWE-326"}]).encode("utf-8")
    _patch_popen(monkeypatch, ts_raw)
    ts_res = run_testssl_scan("93.184.216.34:8443", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/testssl.sh", approval_callback=lambda _r: True)
    assert ts_res["target"] == "93.184.216.34:8443"
    assert ts_res["scan"]["findings"][0]["severity"] == "info"
    uuid.UUID(ts_res["provenance"]["evidence_id"])
    assert ts_res["provenance"]["immutable_storage"] is False


def test_vuln_parsers_reject_out_of_scope_and_malformed_inputs():
    assert normalize_severity("WARNING") == "medium"
    with pytest.raises(ValueError, match="outside authorized"):
        parse_nuclei_output(json.dumps({"template-id": "x", "matched-at": "https://93.184.216.35/", "info": {"severity": "low"}}), allowed_scopes=["93.184.216.34/32"])
    with pytest.raises(ValueError):
        parse_nikto_output("{bad", allowed_scopes=["93.184.216.34/32"])
    with pytest.raises(ValueError):
        parse_sqlmap_output(b"\xff")
    with pytest.raises(ValueError):
        parse_testssl_output('{"bad": 1}')


def test_vuln_timeout_cancellation_output_limit_and_nonzero_exit(monkeypatch, tmp_path):
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        run_testssl_scan("93.184.216.34:443", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/testssl.sh", approval_callback=lambda _r: True, cancellation_event=cancel)

    _patch_popen(monkeypatch, b"", b"tls error", returncode=1)
    with pytest.raises(RuntimeError, match="exited with code 1"):
        run_testssl_scan("93.184.216.34:443", allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: "/usr/bin/testssl.sh", approval_callback=lambda _r: True)

    monkeypatch.undo()
    sleeper = tmp_path / "sleep.py"
    sleeper.write_text("import time; time.sleep(5)", encoding="utf-8")
    fake_ts = tmp_path / "testssl.sh"
    fake_ts.write_text(f"#!/bin/sh\nexec {sys.executable} {sleeper}\n", encoding="utf-8")
    fake_ts.chmod(0o700)
    with pytest.raises(ScanTimeoutError):
        run_testssl_scan("93.184.216.34:443", timeout=1.0, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: str(fake_ts), approval_callback=lambda _r: True)

    noisy = tmp_path / "noisy.py"
    noisy.write_text("import sys; sys.stdout.write('X' * 50000); sys.stdout.flush()", encoding="utf-8")
    fake_ts.write_text(f"#!/bin/sh\nexec {sys.executable} {noisy}\n", encoding="utf-8")
    with pytest.raises(OutputLimitExceededError):
        run_testssl_scan("93.184.216.34:443", timeout=5.0, max_output_bytes=1024, allowed_scopes=["93.184.216.34/32"], which_fn=lambda _n: str(fake_ts), approval_callback=lambda _r: True)
