"""Tests for the unified 19-tool security integration registry and CLI command."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import pytest

from app.cli import main
from app.integrations import (
    INTEGRATION_REGISTRY,
    TOOL_CATALOG,
    get_integration,
    list_integrations,
    resolve_integration_symbols,
)


def test_registry_matches_full_19_tool_catalog():
    catalog_names = [spec.name for spec in TOOL_CATALOG]
    assert len(catalog_names) == 19
    assert list(INTEGRATION_REGISTRY.keys()) == catalog_names

    for name in catalog_names:
        entry = get_integration(name)
        symbols = resolve_integration_symbols(name)
        assert len(symbols["runners"]) >= 1
        assert len(symbols["parsers"]) >= 1
        assert all(callable(fn) for fn in symbols["runners"].values())
        assert all(callable(fn) for fn in symbols["parsers"].values())
        if entry.version_detector is not None:
            assert callable(symbols["version_detector"])
        assert entry.requires_human_approval is True


def test_masscan_registry_entry_preserves_broker_disabled():
    masscan = get_integration("masscan")
    assert masscan.metadata.execution_mode == "broker_disabled"
    assert "BROKER DISABLED" in masscan.implementation_status
    assert masscan.requires_scope_validation is True


def test_list_integrations_does_not_launch_binaries(monkeypatch):
    def forbid_exec(*_args, **_kwargs):
        raise AssertionError("list_integrations must not execute external commands")

    monkeypatch.setattr(subprocess, "run", forbid_exec)
    monkeypatch.setattr(subprocess, "Popen", forbid_exec)
    monkeypatch.setattr(os, "system", forbid_exec)

    items = list_integrations(which_fn=lambda exe: f"/usr/bin/{exe}" if exe in {"nmap", "yara"} else None)
    assert len(items) == 19
    by_name = {i["name"]: i for i in items}
    assert by_name["nmap"]["available"] is True
    assert by_name["yara"]["available"] is True
    assert by_name["hydra"]["available"] is False


def test_cli_integrations_json_and_category_filter(monkeypatch, capsys):
    monkeypatch.setattr(shutil, "which", lambda exe: f"/usr/bin/{exe}" if exe == "ffuf" else None)
    monkeypatch.setattr("sys.argv", ["cryptohunter", "integrations", "--category", "web_enum", "--json"])
    assert main() == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert [d["name"] for d in data] == ["gobuster", "ffuf", "wfuzz", "whatweb"]
    assert data[1]["available"] is True
    assert data[0]["available"] is False

    with pytest.raises(KeyError):
        get_integration("nonexistent-tool")


def test_cli_integrations_subprocess():
    proc = subprocess.run(
        [sys.executable, "-m", "app.cli", "integrations", "--json"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    data = json.loads(proc.stdout)
    assert len(data) == 19
