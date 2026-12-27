"""Unified registry linking CryptoHunter's 19 cataloged security tools to hardened adapters and parsers."""

from __future__ import annotations

from dataclasses import dataclass
import importlib
import shutil
from typing import Any, Callable

from app.integrations.auth_audit import HASHCAT_METADATA, HYDRA_METADATA, JOHN_METADATA
from app.integrations.base import IntegrationMetadata
from app.integrations.forensics import (
    BINWALK_METADATA,
    EXIFTOOL_METADATA,
    FOREMOST_METADATA,
    TSHARK_METADATA,
    YARA_METADATA,
)
from app.integrations.rustscan_adapter import RUSTSCAN_METADATA
from app.integrations.tool_catalog import TOOL_CATALOG, ToolSpec
from app.integrations.vuln_assessment import (
    NIKTO_METADATA,
    NUCLEI_METADATA,
    SQLMAP_METADATA,
    TESTSSL_METADATA,
)
from app.integrations.web_enum import (
    FFUF_METADATA,
    GOBUSTER_METADATA,
    WFUZZ_METADATA,
    WHATWEB_METADATA,
)

NMAP_METADATA = IntegrationMetadata(
    tool_name="nmap",
    display_name="Nmap",
    category="network_recon",
    executable="nmap",
    integration_module="app.integrations.nmap_adapter",
    supports_version=False,
    execution_mode="subprocess",
)

MASSCAN_METADATA = IntegrationMetadata(
    tool_name="masscan",
    display_name="Masscan",
    category="network_recon",
    executable="masscan",
    integration_module="app.integrations.masscan_adapter",
    supports_version=True,
    execution_mode="broker_disabled",
)


@dataclass(frozen=True, slots=True)
class RegisteredIntegration:
    """Complete registry entry connecting catalog specification, adapter, parser, and safety posture."""

    spec: ToolSpec
    metadata: IntegrationMetadata
    parser_module: str
    runners: tuple[str, ...]
    parsers: tuple[str, ...]
    version_detector: str | None
    requires_scope_validation: bool
    requires_human_approval: bool
    implementation_status: str
    notes: str = ""

    def to_dict(self, *, resolved_path: str | None = None) -> dict[str, Any]:
        return {
            "name": self.spec.name,
            "display_name": self.spec.display_name or self.spec.name,
            "category": self.spec.category,
            "executable": self.spec.executable,
            "available": bool(resolved_path),
            "path": resolved_path,
            "integration_module": self.metadata.integration_module,
            "parser_module": self.parser_module,
            "runners": list(self.runners),
            "parsers": list(self.parsers),
            "version_detector": self.version_detector,
            "execution_mode": self.metadata.execution_mode,
            "requires_scope_validation": self.requires_scope_validation,
            "requires_human_approval": self.requires_human_approval,
            "implementation_status": self.implementation_status,
            "notes": self.notes,
        }


_CATALOG_BY_NAME: dict[str, ToolSpec] = {spec.name: spec for spec in TOOL_CATALOG}

_REGISTERED_ENTRIES: tuple[RegisteredIntegration, ...] = (
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["nmap"],
        metadata=NMAP_METADATA,
        parser_module="app.integrations.nmap_parser",
        runners=("run_nmap_scan", "build_nmap_command", "build_nmap_commands"),
        parsers=("parse_nmap_xml",),
        version_detector=None,
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Bounded host-group subprocess scan with strict XML parsing.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["rustscan"],
        metadata=RUSTSCAN_METADATA,
        parser_module="app.integrations.rustscan_parser",
        runners=("run_rustscan_scan", "build_rustscan_plan", "build_rustscan_command", "build_rustscan_commands"),
        parsers=("parse_rustscan_output",),
        version_detector="detect_rustscan_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Dual-stack safe batching and DNS re-pinning prior to launch.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["masscan"],
        metadata=MASSCAN_METADATA,
        parser_module="app.integrations.masscan_parser",
        runners=("build_masscan_plan", "require_broker", "parse_masscan_ports"),
        parsers=("parse_masscan_json",),
        version_detector=None,
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="PLANNER & PARSER ONLY (BROKER DISABLED)",
        notes="Fail-closed privileged broker required for active scans; plan preview + authorization/JSON parser active.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["gobuster"],
        metadata=GOBUSTER_METADATA,
        parser_module="app.integrations.web_enum",
        runners=("run_gobuster_scan",),
        parsers=("parse_gobuster_output",),
        version_detector="detect_web_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Validated HTTP/HTTPS target + bounded threads and wordlist size.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["ffuf"],
        metadata=FFUF_METADATA,
        parser_module="app.integrations.web_enum",
        runners=("run_ffuf_scan",),
        parsers=("parse_ffuf_output",),
        version_detector="detect_web_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Bounded rate limit and strict JSON duplicate-key/constant validation.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["wfuzz"],
        metadata=WFUZZ_METADATA,
        parser_module="app.integrations.web_enum",
        runners=("run_wfuzz_scan",),
        parsers=("parse_wfuzz_output",),
        version_detector="detect_web_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Redirects disabled by default; wordlist commas rejected cleanly.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["whatweb"],
        metadata=WHATWEB_METADATA,
        parser_module="app.integrations.web_enum",
        runners=("run_whatweb_scan",),
        parsers=("parse_whatweb_output",),
        version_detector="detect_web_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Aggression capped at level 1 and redirects disabled by default.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["nikto"],
        metadata=NIKTO_METADATA,
        parser_module="app.integrations.vuln_assessment",
        runners=("run_nikto_scan",),
        parsers=("parse_nikto_output",),
        version_detector="detect_vuln_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Non-destructive scan profiles and normalized severity mapping.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["nuclei"],
        metadata=NUCLEI_METADATA,
        parser_module="app.integrations.vuln_assessment",
        runners=("run_nuclei_scan",),
        parsers=("parse_nuclei_output",),
        version_detector="detect_vuln_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Safe tag/severity allowlists with -no-interactsh enforced.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["sqlmap"],
        metadata=SQLMAP_METADATA,
        parser_module="app.integrations.vuln_assessment",
        runners=("run_sqlmap_scan",),
        parsers=("parse_sqlmap_output",),
        version_detector="detect_vuln_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Batch non-interactive detection capped at risk=1, level<=2, technique=BE.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["testssl.sh"],
        metadata=TESTSSL_METADATA,
        parser_module="app.integrations.vuln_assessment",
        runners=("run_testssl_scan",),
        parsers=("parse_testssl_output",),
        version_detector="detect_vuln_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="JSON-stdout TLS assessment without local interactive/batch dumps.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["hydra"],
        metadata=HYDRA_METADATA,
        parser_module="app.integrations.auth_audit",
        runners=("run_hydra_audit",),
        parsers=("parse_hydra_output",),
        version_detector="detect_auth_tool_version",
        requires_scope_validation=True,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Single login target, bounded tasks (<=4), plaintext secrets redacted.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["john"],
        metadata=JOHN_METADATA,
        parser_module="app.integrations.auth_audit",
        runners=("run_john_audit", "identify_audit_hash_format"),
        parsers=("parse_john_output",),
        version_detector="detect_auth_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Local validated hash/wordlist files with --show parsing and secret redaction.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["hashcat"],
        metadata=HASHCAT_METADATA,
        parser_module="app.integrations.auth_audit",
        runners=("run_hashcat_audit", "identify_audit_hash_format"),
        parsers=("parse_hashcat_output",),
        version_detector="detect_auth_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Local validated hash/wordlist files with --potfile-disable and secret redaction.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["tshark"],
        metadata=TSHARK_METADATA,
        parser_module="app.integrations.forensics",
        runners=("run_tshark_analysis",),
        parsers=("parse_tshark_output",),
        version_detector="detect_forensics_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Capture-file validation with -n and bounded packet count; live interface gated.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["binwalk"],
        metadata=BINWALK_METADATA,
        parser_module="app.integrations.forensics",
        runners=("run_binwalk_analysis",),
        parsers=("parse_binwalk_output",),
        version_detector="detect_forensics_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Non-recursive depth=1 isolated temp workspace with symlink and integrity checks.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["exiftool"],
        metadata=EXIFTOOL_METADATA,
        parser_module="app.integrations.forensics",
        runners=("run_exiftool_analysis",),
        parsers=("parse_exiftool_output",),
        version_detector="detect_forensics_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Read-only JSON metadata extraction with input SHA-256 tamper verification.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["yara"],
        metadata=YARA_METADATA,
        parser_module="app.integrations.forensics",
        runners=("run_yara_scan",),
        parsers=("parse_yara_output",),
        version_detector="detect_forensics_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Validated local rule file and regular input target with bounded scan timeout.",
    ),
    RegisteredIntegration(
        spec=_CATALOG_BY_NAME["foremost"],
        metadata=FOREMOST_METADATA,
        parser_module="app.integrations.forensics",
        runners=("run_foremost_carve",),
        parsers=("parse_foremost_audit",),
        version_detector="detect_forensics_tool_version",
        requires_scope_validation=False,
        requires_human_approval=True,
        implementation_status="FULLY INTEGRATED",
        notes="Carves into isolated temporary directory and cleans up on both success and failure.",
    ),
)

INTEGRATION_REGISTRY: dict[str, RegisteredIntegration] = {
    entry.spec.name: entry for entry in _REGISTERED_ENTRIES
}


def get_integration(tool_name: str) -> RegisteredIntegration:
    """Return the RegisteredIntegration for a cataloged tool name."""
    if tool_name not in INTEGRATION_REGISTRY:
        raise KeyError(f"Unknown security integration: {tool_name!r}")
    return INTEGRATION_REGISTRY[tool_name]


def list_integrations(
    *,
    category: str | None = None,
    which_fn: Callable[[str], str | None] | None = None,
) -> list[dict[str, Any]]:
    """Return registry metadata and binary availability for all (or filtered) cataloged integrations."""
    lookup = which_fn or shutil.which
    items: list[dict[str, Any]] = []
    for entry in _REGISTERED_ENTRIES:
        if category is not None and entry.spec.category != category:
            continue
        resolved = lookup(entry.spec.executable) or None
        items.append(entry.to_dict(resolved_path=resolved))
    return items


def resolve_integration_symbols(tool_name: str) -> dict[str, Any]:
    """Import and return live Python callables for a registered integration."""
    entry = get_integration(tool_name)
    adapter_mod = importlib.import_module(entry.metadata.integration_module)
    parser_mod = importlib.import_module(entry.parser_module)
    return {
        "runners": {name: getattr(adapter_mod, name) for name in entry.runners},
        "parsers": {name: getattr(parser_mod, name) for name in entry.parsers},
        "version_detector": getattr(adapter_mod, entry.version_detector) if entry.version_detector else None,
    }


__all__ = [
    "INTEGRATION_REGISTRY",
    "MASSCAN_METADATA",
    "NMAP_METADATA",
    "RegisteredIntegration",
    "get_integration",
    "list_integrations",
    "resolve_integration_symbols",
]
