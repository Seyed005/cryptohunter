# Registered Security Tool Integrations (19 Tools)

Inspect live registry status via `python cli.py integrations --json` or category-filtered `python cli.py integrations --category web_enum`.

| Category | Tool | Executable | Adapter Module | Status |
|---|---|---|---|---|
| `network_recon` | Nmap | `nmap` | `app.integrations.nmap_adapter` | FULLY INTEGRATED |
| `network_recon` | RustScan | `rustscan` | `app.integrations.rustscan_adapter` | FULLY INTEGRATED |
| `network_recon` | Masscan | `masscan` | `app.integrations.masscan_adapter` | PLANNER & PARSER ONLY (BROKER DISABLED) |
| `web_enum` | Gobuster | `gobuster` | `app.integrations.web_enum` | FULLY INTEGRATED |
| `web_enum` | FFUF | `ffuf` | `app.integrations.web_enum` | FULLY INTEGRATED |
| `web_enum` | Wfuzz | `wfuzz` | `app.integrations.web_enum` | FULLY INTEGRATED |
| `web_enum` | WhatWeb | `whatweb` | `app.integrations.web_enum` | FULLY INTEGRATED |
| `vuln_assessment` | Nikto | `nikto` | `app.integrations.vuln_assessment` | FULLY INTEGRATED |
| `vuln_assessment` | Nuclei | `nuclei` | `app.integrations.vuln_assessment` | FULLY INTEGRATED |
| `vuln_assessment` | SQLmap | `sqlmap` | `app.integrations.vuln_assessment` | FULLY INTEGRATED |
| `vuln_assessment` | testssl.sh | `testssl.sh` | `app.integrations.vuln_assessment` | FULLY INTEGRATED |
| `auth_audit` | Hydra | `hydra` | `app.integrations.auth_audit` | FULLY INTEGRATED |
| `auth_audit` | John the Ripper | `john` | `app.integrations.auth_audit` | FULLY INTEGRATED |
| `auth_audit` | Hashcat | `hashcat` | `app.integrations.auth_audit` | FULLY INTEGRATED |
| `network_analysis` | TShark | `tshark` | `app.integrations.forensics` | FULLY INTEGRATED |
| `digital_forensics` | Binwalk | `binwalk` | `app.integrations.forensics` | FULLY INTEGRATED |
| `digital_forensics` | ExifTool | `exiftool` | `app.integrations.forensics` | FULLY INTEGRATED |
| `digital_forensics` | YARA | `yara` | `app.integrations.forensics` | FULLY INTEGRATED |
| `digital_forensics` | Foremost | `foremost` | `app.integrations.forensics` | FULLY INTEGRATED |

## Manual Tool Installation Note

CryptoHunter never installs system security tools automatically and does not invoke scanners absent explicit approval. External binaries are discovered passively via `shutil.which` (`discover_tools()`). On Kali Linux or similar authorized test environments, install only the external packages you are authorized to operate via OS packaging (`apt`) as needed.
