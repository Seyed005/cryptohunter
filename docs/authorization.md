# Authorization & Scope Enforcement

1. **Human Approval Gate**: Every subprocess-backed runner (`nmap`, `rustscan`, web enumeration, vulnerability assessment, authentication audit, forensics, and version probes) requires an explicit positive `approval_callback(...)` decision (`ApprovalRequiredError` otherwise).
2. **Request-Bound Fingerprints**: Approval request objects (`NmapApprovalRequest`, `RustScanApprovalRequest`, `WebEnumApprovalRequest`, `VulnApprovalRequest`, `AuthAuditApprovalRequest`, `ForensicsApprovalRequest`, `MasscanExecutionPlan`) compute a canonical SHA-256 `fingerprint()` bound to target/input, scope, limits, and exact `argv`. `ExecutionApproval.consume()` enforces single-use consumption against matching `argv`, `timeout`, `max_output_bytes`, and `context_digest`.
3. **Host, IP, CIDR & URL Validation**:
   - Empty scopes fail closed.
   - Link-local, multicast, unspecified, cloud metadata, and IPv4-mapped IPv6 overlaps (`_mapped_ipv4_network`, `_IPV4_MAPPED_V6_NET`) are blocked even when `allow_private=True`.
   - Mixed public/private DNS answers are rejected, and hostnames are re-verified immediately before subprocess spawn (`verify_pinned_target`, `verify_pinned_web_target`) to defeat DNS rebinding.
   - `validate_redirect_in_scope()` enforces scope on HTTP redirects when enabled.
4. **Masscan Broker Gate**: `require_broker()` fails closed (`MasscanBrokerUnavailableError`); no privileged daemon or production signer is bundled in this repository.
