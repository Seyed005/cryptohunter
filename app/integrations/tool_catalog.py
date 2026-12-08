"""Centralized catalog of supported external Kali security tools."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Immutable metadata describing a supported external security tool."""

    name: str
    category: str
    executable: str
    display_name: str = ""


TOOL_CATALOG: tuple[ToolSpec, ...] = (
    # Network reconnaissance
    ToolSpec(
        name="nmap",
        category="network_recon",
        executable="nmap",
        display_name="Nmap",
    ),
    ToolSpec(
        name="rustscan",
        category="network_recon",
        executable="rustscan",
        display_name="RustScan",
    ),
    ToolSpec(
        name="masscan",
        category="network_recon",
        executable="masscan",
        display_name="Masscan",
    ),
    # Web enumeration
    ToolSpec(
        name="gobuster",
        category="web_enum",
        executable="gobuster",
        display_name="Gobuster",
    ),
    ToolSpec(
        name="ffuf",
        category="web_enum",
        executable="ffuf",
        display_name="FFUF",
    ),
    ToolSpec(
        name="wfuzz",
        category="web_enum",
        executable="wfuzz",
        display_name="Wfuzz",
    ),
    ToolSpec(
        name="whatweb",
        category="web_enum",
        executable="whatweb",
        display_name="WhatWeb",
    ),
    # Vulnerability assessment
    ToolSpec(
        name="nikto",
        category="vuln_assessment",
        executable="nikto",
        display_name="Nikto",
    ),
    ToolSpec(
        name="nuclei",
        category="vuln_assessment",
        executable="nuclei",
        display_name="Nuclei",
    ),
    ToolSpec(
        name="sqlmap",
        category="vuln_assessment",
        executable="sqlmap",
        display_name="SQLmap",
    ),
    ToolSpec(
        name="testssl.sh",
        category="vuln_assessment",
        executable="testssl.sh",
        display_name="testssl.sh",
    ),
    # Authentication auditing
    ToolSpec(
        name="hydra",
        category="auth_audit",
        executable="hydra",
        display_name="Hydra",
    ),
    ToolSpec(
        name="john",
        category="auth_audit",
        executable="john",
        display_name="John the Ripper",
    ),
    ToolSpec(
        name="hashcat",
        category="auth_audit",
        executable="hashcat",
        display_name="Hashcat",
    ),
    # Network analysis
    ToolSpec(
        name="tshark",
        category="network_analysis",
        executable="tshark",
        display_name="TShark",
    ),
    # Digital forensics
    ToolSpec(
        name="binwalk",
        category="digital_forensics",
        executable="binwalk",
        display_name="Binwalk",
    ),
    ToolSpec(
        name="exiftool",
        category="digital_forensics",
        executable="exiftool",
        display_name="ExifTool",
    ),
    ToolSpec(
        name="yara",
        category="digital_forensics",
        executable="yara",
        display_name="YARA",
    ),
    ToolSpec(
        name="foremost",
        category="digital_forensics",
        executable="foremost",
        display_name="Foremost",
    ),
)

__all__ = ["TOOL_CATALOG", "ToolSpec"]
