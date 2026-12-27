# CryptoHunter Security Architecture & Guarantees

This document describes the security boundaries, authorization controls, subprocess isolation, parser hardening, evidence provenance, and explicit limitations verified in the current repository.

## 1. Security Boundaries & Trust Model

- **Unprivileged analysis & planning**: CryptoHunter runs as an unprivileged Python CLI/library. Untrusted challenge files, archives, HTTP responses, and scanner outputs are parsed defensively with explicit size, depth, encoding, and field-schema bounds.
- **No untrusted code execution**: `app/core/challenge_solver.py` evaluates `.py` challenge files strictly via `ast.parse` constant/arithmetic AST inspection (never `eval` or `exec`), bounded to `65,536`-bit integers and exponents `0 <= exp <= 4096`.
- **SSRF & DNS-rebinding defense**: `app/core/web_solver.py` resolves hostnames prior to socket creation, blocks non-global/loopback/private/link-local/CGNAT/multicast/reserved IPv4 and IPv6 addresses unless `--allow-private` is explicitly passed, pins the validated IP in custom `HTTPConnection`/`HTTPSConnection` subclasses while preserving `Host`, TLS SNI, and hostname verification, bypasses environment proxies, and re-validates every redirect destination.

## 2. Authorization & Scope Enforcement

### Nmap (`app/integrations/nmap_adapter.py`, `app/integrations/safety.py`)
- Every scan requires explicit `--scope` (`allowed_scopes`). Empty scopes are rejected.
- Private/loopback/internal targets require **both** `allow_private=True` and a matching IP/CIDR in `allowed_scopes`.
- Link-local (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified, cloud metadata (`metadata.google.internal`), and IPv4-mapped IPv6 equivalents (`::ffff:169.254.0.0/112`, `::ffff:0.0.0.0/96` overlap) are unconditionally rejected—even when `allow_private=True`.
- Hostnames are resolved before approval, mixed public/private DNS responses are rejected, numeric IPs are pinned into `-n` command arrays (`-- <pinned_ips>`), and `verify_pinned_target()` re-checks DNS immediately before process launch to stop mid-approval DNS rebinding.
- Execution requires a positive `approval_callback(NmapApprovalRequest)` decision and issues a single-use, thread-locked `ExecutionApproval` bound by SHA-256 to `argv`, `timeout`, `max_output_bytes`, and `NmapApprovalRequest.fingerprint()`.

### Network, Web, Vulnerability, Authentication & Forensics Integrations (`app/integrations/`)
All 19 cataloged tools share `app/integrations/base.py`, `app/integrations/safety.py`, `app/integrations/scope.py`, and `app/integrations/registry.py`:
- **Nmap & RustScan**: Scope-required (`--scope` / `allowed_scopes`), private IP gating (`allow_private`), IP pinning + `verify_pinned_target()`, `ExecutionApproval`, and request-bound SHA-256 fingerprints.
- **Masscan**: Active execution disabled (`require_broker()` fails closed); only plan preview and JSON/port parsing are active.
- **Web Enumeration (`gobuster`, `ffuf`, `wfuzz`, `whatweb`) & Vulnerability Assessment (`nikto`, `nuclei`, `sqlmap`, `testssl.sh`)**: Validated HTTP/HTTPS targets (`validate_scan_url`, `verify_pinned_web_target`), redirect scope re-validation (`validate_redirect_in_scope`), non-destructive defaults (WhatWeb aggression `1`, redirects disabled by default, Nuclei `-no-interactsh` + safe tag/severity allowlists, SQLmap `risk=1`/`level<=2`/`technique=BE` batch mode), and bounded rate/thread/wordlist limits.
- **Authentication Auditing (`hydra`, `john`, `hashcat`)**: Controlled local lab/engagement inputs (`--potfile-disable`, Hydra single login and `<= 4` tasks, validated target/hash/wordlist files) with plaintext credential secrets redacted in parsed output (`secret_redacted: true`).
- **Network Analysis & Forensics (`tshark`, `binwalk`, `exiftool`, `yara`, `foremost`)**: Non-symlink size-bounded local file inputs, original-file SHA-256 tamper verification before and after execution, non-recursive Binwalk (`-d 1` without `-M`), isolated `mkdtemp` workspaces for extraction/carving cleaned up in `finally` on both success and failure, and explicit `allow_live_interface=True` gating for live TShark capture.
- **Active execution is disabled**: `require_broker()` unconditionally raises `MasscanBrokerUnavailableError`, and `MasscanBrokerClient` connects only to a fixed root-owned `AF_UNIX`/`SOCK_SEQPACKET` endpoint (`/run/cryptohunter/masscan.sock`) with `SO_PEERCRED` (`uid == 0`) and `SCM_RIGHTS` fd rejection.
- Protected trust (`/etc/cryptohunter/masscan-trust.json`) and broker policy (`/etc/cryptohunter/masscan-broker-policy.json`) files are opened with `O_NOFOLLOW` and verified root-owned (`uid == 0`, mode not group/world writable). Because no privileged broker/socket/signing infrastructure is installed in this repository, Masscan only builds non-authorizing plan previews (`--plan-only`).

## 3. Subprocess Lifecycle, Timeouts & Resource Limits

- **Execution safety (`app/integrations/safety.py`)**:
  - Fails closed on non-POSIX hosts (`UnsupportedPlatformError`).
  - Uses `subprocess.Popen(..., shell=False, start_new_session=True, stdin=DEVNULL)` with a sanitized environment (`PATH`, `LC_ALL=C`, `LANG=C`) and fixed temporary working directory (`tempfile.gettempdir()`).
  - Nmap executable resolution (`_validate_nmap_executable`) requires an absolute traversal-free path targeting `nmap` and validates existing files are executable regular files.
- **Timeouts, cancellation & cleanup**:
  - Public scan timeouts are bounded to `1.0..300.0` seconds (dual-stack Nmap propagates positive remaining sub-second budgets internally to the IPv6 leg).
  - Combined `stdout + stderr` is streamed via `selectors` and capped (`1,024..10,000,000` bytes; Nmap/Masscan default `2,000,000` bytes).
  - On timeout (`ScanTimeoutError`), output overflow (`OutputLimitExceededError`), or cancellation (`ScanCancelledError`), `_terminate_process()` signals the entire POSIX process group with `SIGTERM`, waits up to `0.5s`, escalates to `SIGKILL` (`os.killpg`), and waits up to `2.0s`. Failed termination/reaping attaches `cleanup_error` on propagating exceptions or raises `ProcessCleanupError`.
  - If a dual-stack Nmap scan fails after completing the IPv4 leg, `partial_scan` is attached to the raised exception rather than discarding validated IPv4 observations or returning a false success.

## 4. Input & Parser Hardening

- **Nmap XML (`app/integrations/nmap_parser.py`)**: Rejects empty/oversized payloads (`> 2 MB`), strict UTF-8 encoding errors, `<!DOCTYPE`/`<!ENTITY` declarations (including UTF-16/32 NUL-padded variants), XML nesting deeper than `64` elements, unexpected root tags, and unsafe control characters/oversized attribute values.
- **Masscan JSON (`app/integrations/masscan_parser.py`)**: Rejects empty/oversized payloads (`> 2 MB`), invalid UTF-8, nesting depth `> 64`, duplicate JSON keys, `NaN`/`Infinity`, out-of-plan IPs/ports, conflicting duplicates, control characters, and malformed ISO-8601 timestamps (validates Python 3.10+ compatibility via validation-only microsecond/offset normalization while preserving original timestamp strings verbatim).
- **Archives & images (`app/extractors/unpacker.py`)**: Blocks ZIP-slip/TAR traversal and symlinks, skips `> 5 MB` files, caps `50` files / `100:1` ZIP compression ratio / `20 MB` cumulative budget / `16M` pixels, cleans up self-created temp directories on failure, and raises normalized `ValueError` on corrupted archives.

## 5. Evidence Provenance & Known Limitations

- **Provenance metadata**:
  - `run_nmap_scan()` and `parse_masscan_json()` attach a `provenance` block recording `evidence_id` (UUID4), `source_integration`, `source_tool`, UTC `collection_timestamp`, `source_output_sha256` (raw output SHA-256), `request_digest` (Nmap), `collection_status`, `validation_status`, and `immutable_storage: false`.
- **Unsupported guarantees / limitations**:
  - **No immutable or cryptographically signed evidence storage**: CryptoHunter has no persistent database, write-once storage, or evidence-signing service (`immutable_storage` is explicitly `False`).
  - **No production Masscan broker**: Active Masscan execution, durable replay stores (`InMemoryClaimStore` is test-only), and systemd/Bubblewrap isolation are intentionally absent.
  - **No compliance/certification claim**: This document reflects implemented repository controls only.

## 6. Running Security & Regression Tests

```bash
.venv/bin/python -m compileall -q app tests
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q tests/test_nmap_integration.py tests/test_masscan_integration.py tests/test_audit_regressions.py
.venv/bin/python -m pytest -q
```
