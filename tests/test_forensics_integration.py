"""Tests for network analysis and digital forensics tool integrations."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from app.integrations.discovery import discover_tools
from app.integrations.forensics import (
    BINWALK_METADATA,
    EXIFTOOL_METADATA,
    FOREMOST_METADATA,
    TSHARK_METADATA,
    YARA_METADATA,
    detect_forensics_tool_version,
    parse_binwalk_output,
    parse_exiftool_output,
    parse_foremost_audit,
    parse_tshark_output,
    parse_yara_output,
    run_binwalk_analysis,
    run_exiftool_analysis,
    run_foremost_carve,
    run_tshark_analysis,
    run_yara_scan,
)
from app.integrations.safety import (
    ApprovalRequiredError,
    OutputLimitExceededError,
    ScanCancelledError,
    _issue_execution_approval,
    run_tool_command,
)


def _patch_popen(monkeypatch, stdout_bytes: bytes, *, returncode: int = 0, stderr_bytes: bytes = b"", side_effect=None):
    recorded: list[dict] = []

    class _FakePopen:
        def __init__(self, argv, **kwargs) -> None:
            recorded.append({"argv": list(argv), "kwargs": dict(kwargs)})
            if side_effect is not None:
                side_effect(argv, kwargs)
            self.pid = 92929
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
            self.returncode = returncode

        def wait(self, timeout=None):
            return self.returncode

        def poll(self):
            return self.returncode

        def terminate(self):
            return None

        def kill(self):
            return None

    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    return recorded


def test_forensics_metadata_discovery_and_versions(monkeypatch):
    for meta in (TSHARK_METADATA, BINWALK_METADATA, EXIFTOOL_METADATA, YARA_METADATA, FOREMOST_METADATA):
        found = discover_tools(which_fn=lambda exe, t=meta.executable: f"/usr/bin/{exe}" if exe == t else None)
        assert next(i for i in found if i["name"] == meta.tool_name)["available"] is True
        _patch_popen(monkeypatch, f"{meta.executable} 4.2.1\n".encode("utf-8"))
        version = detect_forensics_tool_version(
            meta,
            which_fn=lambda _n, e=meta.executable: f"/usr/bin/{e}",
            approval_callback=lambda _c: True,
        )
        assert version == "4.2.1"


def test_forensics_input_scope_and_approval_guards(monkeypatch, tmp_path):
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00")
    sample = tmp_path / "blob.bin"
    sample.write_bytes(b"PNGDATA")
    rule = tmp_path / "test.yar"
    rule.write_text("rule demo { condition: true }\n", encoding="utf-8")
    link = tmp_path / "link.pcap"
    os.symlink(pcap, link)

    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("Must not launch")))

    with pytest.raises(ValueError, match="symbolic link"):
        run_tshark_analysis(capture_path=str(link), which_fn=lambda _n: "/usr/bin/tshark", approval_callback=lambda _r: True)
    with pytest.raises(ValueError, match="traversal"):
        run_exiftool_analysis(str(tmp_path / ".." / "blob.bin"), which_fn=lambda _n: "/usr/bin/exiftool", approval_callback=lambda _r: True)
    with pytest.raises(PermissionError, match="allow_live_interface"):
        run_tshark_analysis(interface="eth0", which_fn=lambda _n: "/usr/bin/tshark", approval_callback=lambda _r: True)
    with pytest.raises(ValueError, match="interface must match"):
        run_tshark_analysis(interface="eth0;rm", allow_live_interface=True, which_fn=lambda _n: "/usr/bin/tshark", approval_callback=lambda _r: True)
    with pytest.raises(ValueError, match="extension"):
        run_yara_scan(str(sample), str(sample), which_fn=lambda _n: "/usr/bin/yara", approval_callback=lambda _r: True)
    with pytest.raises(ApprovalRequiredError, match="declined"):
        run_binwalk_analysis(str(sample), which_fn=lambda _n: "/usr/bin/binwalk", approval_callback=lambda _r: False)
    with pytest.raises(ValueError, match="Invalid Foremost file type"):
        run_foremost_carve(str(sample), file_types=("jpg;id",), which_fn=lambda _n: "/usr/bin/foremost", approval_callback=lambda _r: True)


def test_forensics_execution_temp_isolation_cleanup_and_parsers(monkeypatch, tmp_path):
    pcap = tmp_path / "traffic.pcap"
    pcap.write_bytes(b"PCAPTESTDATA")
    blob = tmp_path / "firmware.bin"
    blob.write_bytes(b"FIRMWAREBLOB")
    rule = tmp_path / "malware.yar"
    rule.write_text("rule test_rule { condition: true }\n", encoding="utf-8")

    # 1. TShark capture analysis
    tshark_json = json.dumps([
        {"_source": {"layers": {"frame": {"frame.number": "1", "frame.protocols": "eth:ip:tcp"}, "ip": {"ip.src": "10.0.0.2", "ip.dst": "10.0.0.3"}}}}
    ]).encode("utf-8")
    rec = _patch_popen(monkeypatch, tshark_json)
    res_ts = run_tshark_analysis(
        capture_path=str(pcap),
        display_filter="tcp.port == 443",
        packet_count=50,
        engagement_id="ENG-50",
        which_fn=lambda _n: "/usr/bin/tshark",
        approval_callback=lambda r: "-n" in r.command and "-Y" in r.command,
    )
    assert res_ts["summary"]["packet_count"] == 1
    assert res_ts["packets"][0]["ip_src"] == "10.0.0.2"
    assert res_ts["provenance"]["engagement_id"] == "ENG-50"
    assert rec[0]["kwargs"]["shell"] is False

    # 2. Binwalk non-recursive isolated extraction + temp cleanup
    observed_temp_dirs: list[str] = []

    def _binwalk_side_effect(argv, _kwargs):
        idx = argv.index("-C") + 1
        out_dir = Path(argv[idx])
        observed_temp_dirs.append(str(out_dir))
        (out_dir / "extracted.txt").write_text("payload", encoding="utf-8")

    _patch_popen(monkeypatch, b"0\t0x0\tZip archive data\n", side_effect=_binwalk_side_effect)
    res_bw = run_binwalk_analysis(
        str(blob),
        extract=True,
        which_fn=lambda _n: "/usr/bin/binwalk",
        approval_callback=lambda r: "-M" not in r.command and "-d" in r.command,
    )
    assert res_bw["signatures"][0]["description"] == "Zip archive data"
    assert res_bw["extraction"]["file_count"] == 1
    assert res_bw["temp_dir_cleaned"] is True
    assert not Path(observed_temp_dirs[0]).exists()

    # 3. Foremost isolated carving + cleanup even on execution error
    foremost_dirs: list[str] = []

    def _foremost_side_effect(argv, _kwargs):
        idx = argv.index("-o") + 1
        out_dir = Path(argv[idx])
        foremost_dirs.append(str(out_dir))
        (out_dir / "audit.txt").write_text("0:\t00000000.png\t128 B\t0\n", encoding="utf-8")
        (out_dir / "00000000.png").write_bytes(b"\x89PNG\r\n")

    _patch_popen(monkeypatch, b"Processing: firmware.bin\n", side_effect=_foremost_side_effect)
    res_fm = run_foremost_carve(
        str(blob),
        file_types=("png",),
        which_fn=lambda _n: "/usr/bin/foremost",
        approval_callback=lambda _r: True,
    )
    assert res_fm["audit_entries"][0]["filename"] == "00000000.png"
    assert res_fm["extraction"]["file_count"] == 2
    assert res_fm["temp_dir_cleaned"] is True
    assert not Path(foremost_dirs[-1]).exists()

    # Cleanup even if command raises non-zero exit
    def _fail_foremost(argv, _kwargs):
        idx = argv.index("-o") + 1
        foremost_dirs.append(argv[idx])

    _patch_popen(monkeypatch, b"", returncode=2, side_effect=_fail_foremost)
    with pytest.raises(RuntimeError):
        run_foremost_carve(str(blob), which_fn=lambda _n: "/usr/bin/foremost", approval_callback=lambda _r: True)
    assert not Path(foremost_dirs[-1]).exists()

    # 4. ExifTool & YARA
    _patch_popen(monkeypatch, json.dumps([{"SourceFile": str(blob), "FileType": "BIN"}]).encode("utf-8"))
    res_ex = run_exiftool_analysis(str(blob), which_fn=lambda _n: "/usr/bin/exiftool", approval_callback=lambda _r: True)
    assert res_ex["records"][0]["FileType"] == "BIN"

    _patch_popen(monkeypatch, f"test_rule [suspicious] {blob}\n".encode("utf-8"))
    res_yr = run_yara_scan(str(rule), str(blob), which_fn=lambda _n: "/usr/bin/yara", approval_callback=lambda _r: True)
    assert res_yr["matches"][0]["rule"] == "test_rule"
    assert res_yr["matches"][0]["tags"] == ["suspicious"]


def test_forensics_original_evidence_modification_detected_and_parsers(monkeypatch, tmp_path):
    blob = tmp_path / "evidence.bin"
    blob.write_bytes(b"ORIGINAL_DATA")

    def _tamper(_argv, _kwargs):
        blob.write_bytes(b"TAMPERED_DATA")

    _patch_popen(monkeypatch, b'[{"SourceFile": "evidence.bin"}]', side_effect=_tamper)
    with pytest.raises(RuntimeError, match="Original evidence file modified"):
        run_exiftool_analysis(str(blob), which_fn=lambda _n: "/usr/bin/exiftool", approval_callback=lambda _r: True)

    blob.write_bytes(b"ORIGINAL_DATA")
    with pytest.raises(ValueError, match="Duplicate"):
        parse_exiftool_output('[{"a": 1, "a": 2}]')
    with pytest.raises(ValueError, match="valid UTF-8"):
        parse_binwalk_output(b"\xff\xfe")
    with pytest.raises(ValueError, match="packet_count"):
        run_tshark_analysis(interface="lo", allow_live_interface=True, packet_count=999999)


def test_forensics_real_subprocess_timeout_cancellation_and_output_limit():
    from app.integrations.safety import ScanTimeoutError

    cancel = threading.Event()
    cancel.set()
    argv = [sys.executable, "-c", "import time; time.sleep(5)"]
    app = _issue_execution_approval(argv, timeout=5.0, max_output_bytes=8192, context_digest="t")
    with pytest.raises(ScanCancelledError, match="cancelled"):
        run_tool_command(argv, timeout=5.0, max_output_bytes=8192, approval=app, approval_context_digest="t", cancellation_event=cancel)

    big_argv = [sys.executable, "-c", "print('A' * 20000)"]
    app2 = _issue_execution_approval(big_argv, timeout=5.0, max_output_bytes=4096, context_digest="t2")
    with pytest.raises(OutputLimitExceededError):
        run_tool_command(big_argv, timeout=5.0, max_output_bytes=4096, approval=app2, approval_context_digest="t2")

    slow_argv = [sys.executable, "-c", "import time; time.sleep(5)"]
    app3 = _issue_execution_approval(slow_argv, timeout=0.1, max_output_bytes=4096, context_digest="t3", allow_subsecond=True)
    with pytest.raises(ScanTimeoutError):
        run_tool_command(slow_argv, timeout=0.1, max_output_bytes=4096, approval=app3, approval_context_digest="t3")
