# CryptoHunter Architecture

CryptoHunter combines local CTF cryptanalysis/decoding pipelines (`app/analyzer/`, `app/attacks/`, `app/ciphers/`, `app/core/`, `app/decoders/`, `app/detector/`, `app/extractors/`, `app/flagfinder/`) with a unified, fail-closed security tool integration layer (`app/integrations/`).

## Integration Layer Layout

- `app/integrations/tool_catalog.py`: Immutable 19-tool `TOOL_CATALOG` (`ToolSpec` definitions).
- `app/integrations/registry.py`: Unified `INTEGRATION_REGISTRY`, `get_integration()`, `list_integrations()`, and `resolve_integration_symbols()` mapping all 19 cataloged tools to their adapter modules, parser modules, runners, parsers, version probes, and approval/scope posture.
- `app/integrations/discovery.py`: Passive executable lookup via `discover_tools()` without spawning external binaries.
- `app/integrations/base.py`: Shared `IntegrationMetadata`, text/executable validators (`validate_optional_safe_text`, `validate_trusted_executable`), `detect_cli_tool_version`, and `build_provenance`.
- `app/integrations/safety.py`: Host/IP/CIDR scope enforcement, DNS pinning (`verify_pinned_target`), single-use `ExecutionApproval`, POSIX process-group execution (`run_tool_command`), wall-clock timeout, streaming output caps, and `_terminate_process()`.
- `app/integrations/scope.py`: Web URL validation (`validate_scan_url`, `verify_pinned_web_target`), redirect scope re-validation (`validate_redirect_in_scope`), and regular non-symlink local file validation (`validate_local_input_file`).
- Tool modules:
  - Network Recon: `nmap_adapter.py`, `nmap_parser.py`, `rustscan_adapter.py`, `rustscan_parser.py`, `masscan_adapter.py`, `masscan_authorization.py`, `masscan_broker_protocol.py`, `masscan_broker_validation.py`, `masscan_parser.py`
  - Web Enumeration: `web_enum.py` (`gobuster`, `ffuf`, `wfuzz`, `whatweb`)
  - Vulnerability Assessment: `vuln_assessment.py` (`nikto`, `nuclei`, `sqlmap`, `testssl.sh`)
  - Authentication Auditing: `auth_audit.py` (`hydra`, `john`, `hashcat`)
  - Network Analysis & Forensics: `forensics.py` (`tshark`, `binwalk`, `exiftool`, `yara`, `foremost`)
- `app/cli.py`: Preserves all 12 CTF subcommands alongside `tools`, `integrations`, `nmap`, `masscan`, and `rustscan`.
