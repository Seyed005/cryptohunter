from dataclasses import FrozenInstanceError
import json
import os
import shutil
import subprocess
import sys

import pytest

from app.cli import main
from app.integrations import TOOL_CATALOG, ToolSpec, discover_tools


EXPECTED_TOOLS = {
    "nmap": "network_recon",
    "rustscan": "network_recon",
    "masscan": "network_recon",
    "gobuster": "web_enum",
    "ffuf": "web_enum",
    "wfuzz": "web_enum",
    "whatweb": "web_enum",
    "nikto": "vuln_assessment",
    "nuclei": "vuln_assessment",
    "sqlmap": "vuln_assessment",
    "testssl.sh": "vuln_assessment",
    "hydra": "auth_audit",
    "john": "auth_audit",
    "hashcat": "auth_audit",
    "tshark": "network_analysis",
    "binwalk": "digital_forensics",
    "exiftool": "digital_forensics",
    "yara": "digital_forensics",
    "foremost": "digital_forensics",
}

EXISTING_CLI_COMMANDS = (
    "analyze-file",
    "solve",
    "auto-solve",
    "rsa",
    "hash",
    "web-solve",
    "jwt",
    "bruteforce",
    "hash-extend",
    "ecc",
    "lattice",
    "unpack",
)


def test_catalog_has_19_unique_tools_and_categories():
    assert len(TOOL_CATALOG) == 19
    names = [tool.name for tool in TOOL_CATALOG]
    assert len(set(names)) == 19
    assert {tool.name: tool.category for tool in TOOL_CATALOG} == EXPECTED_TOOLS
    for tool in TOOL_CATALOG:
        assert tool.executable
        assert tool.display_name


def test_tool_spec_is_immutable():
    spec = ToolSpec(name="nmap", category="network_recon", executable="nmap", display_name="Nmap")
    with pytest.raises(FrozenInstanceError):
        spec.name = "other"  # type: ignore[misc]


def test_john_separates_display_name_and_executable():
    john = next(tool for tool in TOOL_CATALOG if tool.name == "john")
    assert john.display_name == "John the Ripper"
    assert john.executable == "john"


def test_installed_and_missing_tool_detection_and_path_reporting():
    fake_paths = {
        "nmap": "/usr/bin/nmap",
        "john": "/usr/sbin/john",
        "tshark": "/usr/bin/tshark",
    }
    results = discover_tools(which_fn=fake_paths.get)
    by_name = {item["name"]: item for item in results}

    assert len(results) == 19
    assert by_name["nmap"] == {
        "name": "nmap",
        "category": "network_recon",
        "available": True,
        "path": "/usr/bin/nmap",
    }
    assert by_name["john"] == {
        "name": "john",
        "category": "auth_audit",
        "available": True,
        "path": "/usr/sbin/john",
    }
    assert by_name["rustscan"] == {
        "name": "rustscan",
        "category": "network_recon",
        "available": False,
        "path": None,
    }


def test_dependency_injection_for_custom_catalog_and_lookup():
    seen_executables: list[str] = []

    def fake_which(exe: str) -> str | None:
        seen_executables.append(exe)
        if exe == "custom-bin":
            return "/opt/tools/custom-bin"
        if exe == "empty-bin":
            return ""
        return None

    custom_catalog = (
        ToolSpec(name="custom", category="network_recon", executable="custom-bin"),
        ToolSpec(name="empty", category="web_enum", executable="empty-bin"),
        ToolSpec(name="absent", category="digital_forensics", executable="absent-bin"),
    )

    results = discover_tools(catalog=custom_catalog, which_fn=fake_which)
    assert seen_executables == ["custom-bin", "empty-bin", "absent-bin"]
    assert results == [
        {
            "name": "custom",
            "category": "network_recon",
            "available": True,
            "path": "/opt/tools/custom-bin",
        },
        {
            "name": "empty",
            "category": "web_enum",
            "available": False,
            "path": None,
        },
        {
            "name": "absent",
            "category": "digital_forensics",
            "available": False,
            "path": None,
        },
    ]


def test_missing_tools_never_raise_exceptions():
    results = discover_tools(which_fn=lambda _exe: None)
    assert len(results) == 19
    assert all(item["available"] is False and item["path"] is None for item in results)


def test_discovery_does_not_execute_external_programs(monkeypatch):
    def forbid_exec(*_args, **_kwargs):
        raise AssertionError("External command execution must never occur during discovery")

    monkeypatch.setattr(subprocess, "run", forbid_exec)
    monkeypatch.setattr(subprocess, "Popen", forbid_exec)
    monkeypatch.setattr(subprocess, "check_output", forbid_exec)
    monkeypatch.setattr(os, "system", forbid_exec)

    results = discover_tools()
    assert len(results) == 19


def test_cli_tools_human_readable_output(monkeypatch, capsys):
    fake_paths = {
        "nmap": "/usr/bin/nmap",
        "john": "/usr/sbin/john",
    }
    monkeypatch.setattr(shutil, "which", fake_paths.get)
    monkeypatch.setattr("sys.argv", ["cryptohunter", "tools"])

    assert main() == 0
    output = capsys.readouterr().out
    lines = output.splitlines()

    assert lines[0] == "Security tools: 2/19 available"
    assert lines[1] == ""
    assert "[FOUND]   Nmap             /usr/bin/nmap" in lines
    assert "[FOUND]   John the Ripper  /usr/sbin/john" in lines
    assert "[MISSING] RustScan" in lines
    assert "[MISSING] testssl.sh" in lines


def test_cli_tools_json_output(monkeypatch, capsys):
    fake_paths = {"nmap": "/usr/bin/nmap"}
    monkeypatch.setattr(shutil, "which", fake_paths.get)
    monkeypatch.setattr("sys.argv", ["cryptohunter", "tools", "--json"])

    assert main() == 0
    captured = capsys.readouterr()
    assert captured.err == ""

    data = json.loads(captured.out)
    assert isinstance(data, list)
    assert len(data) == 19
    assert data[0] == {
        "name": "nmap",
        "category": "network_recon",
        "available": True,
        "path": "/usr/bin/nmap",
    }
    assert data[1] == {
        "name": "rustscan",
        "category": "network_recon",
        "available": False,
        "path": None,
    }


def test_all_existing_cli_commands_remain_available(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["cryptohunter", "--help"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 0

    help_text = capsys.readouterr().out
    for cmd in (*EXISTING_CLI_COMMANDS, "tools"):
        assert cmd in help_text


def test_cli_tools_subprocess_json_invocation():
    proc = subprocess.run(
        [sys.executable, "-m", "app.cli", "tools", "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert len(data) == 19
