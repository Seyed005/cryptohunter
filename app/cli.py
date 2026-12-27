import argparse
import json
from pathlib import Path
import shlex
import sys
import urllib.error

from app.attacks.bruteforce_attacks import (
    bruteforce_hash,
    bruteforce_weak_seed,
    bruteforce_xor_key,
)
from app.attacks.ecc_attacks import ec_pohlig_hellman, ecdsa_nonce_reuse, smart_anomalous_attack
from app.attacks.hash_attacks import identify_hash
from app.attacks.hash_extension import hash_length_extend
from app.attacks.lattice_attacks import coppersmith_rsa_stereotyped, solve_knapsack_lll
from app.attacks.rsa_attacks import parse_pem_public_key, solve_rsa
from app.attacks.web_attacks import analyze_jwt
from app.core.challenge_solver import solve_challenge
from app.core.file_analyzer import analyze_file, analyze_string
from app.core.web_solver import crawl_web_url, solve_web_content, solve_web_url
from app.integrations.discovery import discover_tools
from app.integrations.nmap_adapter import NmapApprovalRequest, run_nmap_scan
from app.integrations.registry import list_integrations
from app.integrations.rustscan_adapter import (
    RustScanApprovalRequest,
    build_rustscan_plan,
    run_rustscan_scan,
)
from app.integrations.masscan_adapter import (
    MasscanBrokerUnavailableError,
    build_masscan_plan,
    require_broker,
)
from app.integrations.safety import (
    ApprovalRequiredError,
    OutputLimitExceededError,
    ScanCancelledError,
    ScanTimeoutError,
    UnsupportedPlatformError,
)
from app.integrations.tool_catalog import TOOL_CATALOG


def _add_solver_options(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--max-depth",
        type=int,
        default=5,
        help="Maximum decoding depth (default: 5).",
    )
    subparser.add_argument(
        "--top-k",
        type=int,
        default=3,
        help="Top candidates explored per layer in multi-path search (default: 3).",
    )
    subparser.add_argument(
        "--max-nodes",
        type=int,
        default=100,
        help="Maximum search nodes explored per string (default: 100).",
    )
    subparser.add_argument(
        "--flag-format",
        type=str,
        default=None,
        help="Optional custom flag prefix (e.g. picoCTF, DUCTF).",
    )
    subparser.add_argument(
        "--no-ciphers",
        action="store_true",
        help="Disable classical cipher and XOR guessing.",
    )
    subparser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )


def _print_item(item: dict) -> None:
    print(f"Source: {item['source']}")

    for candidate in item["analysis"]:
        print(
            f"  [{candidate['encoding']}] "
            f"{candidate['output']!r} "
            f"(score: {candidate['score']})"
        )

    for step in item["layers"]:
        if step["encoding"] is not None:
            print(
                f"  Layer {step['depth'] + 1}: "
                f"{step['encoding']} -> {step['output']!r}"
            )

    if item["flags"]:
        print(f"  Flags: {', '.join(item['flags'])}")

    print()


def _load_wordlist(path_str: str | None, max_lines: int = 200_000) -> list[str] | None:
    if not path_str:
        return None
    wp = Path(path_str)
    with wp.open("r", encoding="utf-8", errors="ignore") as fp:
        return [line.rstrip("\r\n") for _, line in zip(range(max_lines), fp)]


def _print_flags_summary(flags: list[str]) -> None:
    print("Discovered flags:")

    if flags:
        for flag in flags:
            print(f"  {flag}")
    else:
        print("  None found")


def _prompt_nmap_approval(req: NmapApprovalRequest, *, json_mode: bool = False) -> bool:
    if json_mode:
        approval_data = {
            "type": "nmap_approval_request",
            "target": req.target,
            "authorization_scope": list(req.allowed_scopes),
            "allow_private": req.allow_private,
            "resolved_ips": list(req.resolved_ips),
            "pinned_targets": list(req.pinned_targets),
            "profile": req.profile,
            "ports": req.ports,
            "timing": req.timing,
            "timeout_seconds": req.timeout,
            "max_output_bytes": req.max_output_bytes,
            "expected_activity": req.expected_activity,
            "commands": [list(command) for command in req.commands],
        }
        print(json.dumps(approval_data, ensure_ascii=False), file=sys.stderr)
    else:
        print("Nmap Scan Approval Required", file=sys.stderr)
        print(f"  Target:             {req.target}", file=sys.stderr)
        print(f"  Authorization scope: {', '.join(req.allowed_scopes)}", file=sys.stderr)
        print(f"  Private targets:    {'allowed' if req.allow_private else 'disallowed'}", file=sys.stderr)
        print(f"  Resolved IPs:       {', '.join(req.resolved_ips)}", file=sys.stderr)
        print(f"  Pinned targets:     {', '.join(req.pinned_targets)}", file=sys.stderr)
        print(f"  Profile:            {req.profile}", file=sys.stderr)
        print(f"  Ports:              {req.ports or 'profile default'}", file=sys.stderr)
        print(
            f"  Timing:             {f'T{req.timing}' if req.timing is not None else 'default'}",
            file=sys.stderr,
        )
        print(f"  Timeout:            {req.timeout:g}s total", file=sys.stderr)
        print(f"  Output limit:       {req.max_output_bytes} bytes total", file=sys.stderr)
        print(f"  Expected activity:  {req.expected_activity}", file=sys.stderr)
        for index, command in enumerate(req.commands, start=1):
            print(f"  Command {index}:         {shlex.join(command)}", file=sys.stderr)
    sys.stderr.write("Proceed with Nmap scan? [y/N]: ")
    sys.stderr.flush()
    try:
        answer = input()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


def _prompt_rustscan_approval(req: RustScanApprovalRequest, *, json_mode: bool = False) -> bool:
    if json_mode:
        approval_data = {
            "type": "rustscan_approval_request",
            "target": req.target,
            "authorization_scope": list(req.allowed_scopes),
            "allow_private": req.allow_private,
            "engagement_id": req.engagement_id,
            "resolved_ips": list(req.resolved_ips),
            "pinned_targets": list(req.pinned_targets),
            "ports": req.ports,
            "batch_size": req.batch_size,
            "scan_timeout_ms": req.scan_timeout_ms,
            "tries": req.tries,
            "timeout_seconds": req.timeout,
            "max_output_bytes": req.max_output_bytes,
            "expected_activity": req.expected_activity,
            "commands": [list(command) for command in req.commands],
        }
        print(json.dumps(approval_data, ensure_ascii=False), file=sys.stderr)
    else:
        print("RustScan Approval Required", file=sys.stderr)
        print(f"  Target:             {req.target}", file=sys.stderr)
        print(f"  Authorization scope: {', '.join(req.allowed_scopes)}", file=sys.stderr)
        print(f"  Private targets:    {'allowed' if req.allow_private else 'disallowed'}", file=sys.stderr)
        print(f"  Resolved IPs:       {', '.join(req.resolved_ips)}", file=sys.stderr)
        print(f"  Pinned targets:     {', '.join(req.pinned_targets)}", file=sys.stderr)
        print(f"  Ports:              {req.ports or 'default'}", file=sys.stderr)
        print(f"  Batch / tries:      {req.batch_size} / {req.tries}", file=sys.stderr)
        print(f"  Timeout:            {req.timeout:g}s total ({req.scan_timeout_ms}ms/socket)", file=sys.stderr)
        print(f"  Expected activity:  {req.expected_activity}", file=sys.stderr)
        for index, command in enumerate(req.commands, start=1):
            print(f"  Command {index}:         {shlex.join(command)}", file=sys.stderr)
    sys.stderr.write("Proceed with RustScan scan? [y/N]: ")
    sys.stderr.flush()
    try:
        answer = input()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="cryptohunter",
        description="Analyze CTF challenge strings and files for encodings, ciphers, and flags.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    file_parser = subparsers.add_parser(
        "analyze-file",
        help="Extract and analyze strings from a file.",
    )
    file_parser.add_argument("file_path")
    file_parser.add_argument(
        "--min-length",
        type=int,
        default=4,
        help="Minimum printable string length (default: 4).",
    )
    _add_solver_options(file_parser)

    solve_parser = subparsers.add_parser(
        "solve",
        help="Decode and solve a ciphertext string or stdin.",
    )
    solve_parser.add_argument(
        "text",
        nargs="?",
        help="Ciphertext string to solve (use '-' or --stdin to read from stdin).",
    )
    solve_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read ciphertext from standard input.",
    )
    _add_solver_options(solve_parser)

    auto_parser = subparsers.add_parser(
        "auto-solve",
        help="Autonomously solve a challenge file or directory (RSA, PRNG, DLog, AES, hashes, encodings).",
    )
    auto_parser.add_argument("target", help="Challenge file or directory path.")
    auto_parser.add_argument("--wordlist", default=None, help="Optional wordlist path for hash cracking.")
    auto_parser.add_argument("--flag-format", default=None, help="Optional custom flag prefix.")
    auto_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    rsa_parser = subparsers.add_parser(
        "rsa",
        help="Run automated RSA attacks on given parameters or PEM public key.",
    )
    rsa_parser.add_argument("--n", default=None, help="RSA modulus (decimal or 0x hex).")
    rsa_parser.add_argument("--e", default="65537", help="Public exponent (default: 65537).")
    rsa_parser.add_argument("--c", default=None, help="RSA ciphertext (decimal or 0x hex).")
    rsa_parser.add_argument("--p", default=None, help="Prime factor p.")
    rsa_parser.add_argument("--q", default=None, help="Prime factor q.")
    rsa_parser.add_argument("--dp", default=None, help="CRT dp parameter.")
    rsa_parser.add_argument("--dq", default=None, help="CRT dq parameter.")
    rsa_parser.add_argument("--pem", default=None, help="Optional PEM public key path.")
    rsa_parser.add_argument("--flag-format", default=None, help="Optional custom flag prefix.")
    rsa_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    hash_parser = subparsers.add_parser(
        "hash",
        help="Identify and attempt to crack a hash.",
    )
    hash_parser.add_argument("value", help="Hash string.")
    hash_parser.add_argument("--wordlist", default=None, help="Optional wordlist file path.")
    hash_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    web_parser = subparsers.add_parser(
        "web-solve",
        help="Analyze a Web CTF URL or saved HTML/HTTP file for flags, JWTs, cookies, and encodings.",
    )
    web_parser.add_argument("target", help="http(s):// URL or local HTML/HTTP dump file.")
    web_parser.add_argument("--wordlist", default=None, help="Optional wordlist path.")
    web_parser.add_argument("--flag-format", default=None, help="Optional custom flag prefix.")
    web_parser.add_argument("--timeout", type=float, default=8.0, help="HTTP request timeout in seconds.")
    web_parser.add_argument("--crawl", action="store_true", help="Crawl same-origin links with session cookies.")
    web_parser.add_argument("--max-pages", type=int, default=8, help="Max pages when --crawl is set.")
    web_parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/loopback/local CTF server IPs (blocked by default against SSRF).",
    )
    web_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    jwt_parser = subparsers.add_parser(
        "jwt",
        help="Decode a JWT, generate alg=none bypass, and crack weak HMAC secrets.",
    )
    jwt_parser.add_argument("token", help="JWT token string.")
    jwt_parser.add_argument("--wordlist", default=None, help="Optional wordlist path.")
    jwt_parser.add_argument("--brute-len", type=int, default=0, help="Optional brute-force max secret length.")
    jwt_parser.add_argument("--charset", default="lower", help="Brute-force charset (digits, lower, alnum).")
    jwt_parser.add_argument("--flag-format", default=None, help="Optional custom flag prefix.")
    jwt_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    bf_parser = subparsers.add_parser(
        "bruteforce",
        help="Run fast brute-force attacks (salted/charset hash, short XOR key, weak Python seed).",
    )
    bf_parser.add_argument("--hash", dest="target_hash", default=None, help="Target hex hash.")
    bf_parser.add_argument("--salt", default="", help="Optional salt for hash brute-forcing.")
    bf_parser.add_argument("--salt-pos", default="both", choices=["prefix", "suffix", "both"])
    bf_parser.add_argument("--charset", default=None, help="Charset name (digits, lower, alnum, hex) or literal.")
    bf_parser.add_argument("--max-len", type=int, default=4, help="Maximum brute-force length (default: 4).")
    bf_parser.add_argument("--wordlist", default=None, help="Optional wordlist path.")
    bf_parser.add_argument("--no-rules", action="store_true", help="Disable wordlist rule mutations.")
    bf_parser.add_argument("--xor-hex", default=None, help="Hex ciphertext for short-key XOR brute-force.")
    bf_parser.add_argument("--xor-len", type=int, default=2, help="Max XOR key length (1..3).")
    bf_parser.add_argument("--crib", default=None, help="Optional plaintext crib substring.")
    bf_parser.add_argument("--seed-start", type=int, default=None, help="Start seed for weak random.seed search.")
    bf_parser.add_argument("--seed-end", type=int, default=None, help="End seed for weak random.seed search.")
    bf_parser.add_argument("--seed-ct-hex", default=None, help="Hex ciphertext encrypted by random.randbytes/randint.")
    bf_parser.add_argument("--flag-format", default=None, help="Optional custom flag prefix.")
    bf_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    ext_parser = subparsers.add_parser(
        "hash-extend",
        help="Perform a MD5/SHA1/SHA256 hash length extension attack.",
    )
    ext_parser.add_argument("--algo", required=True, choices=["md5", "sha1", "sha256"])
    ext_parser.add_argument("--sig", required=True, help="Original hex signature.")
    ext_parser.add_argument("--data", required=True, help="Original data string.")
    ext_parser.add_argument("--append", required=True, help="Data to append.")
    ext_parser.add_argument("--key-len", required=True, type=int, help="Secret key length in bytes.")
    ext_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    ecc_parser = subparsers.add_parser(
        "ecc",
        help="Run ECC attacks (Smart anomalous curve, Pohlig-Hellman, ECDSA nonce reuse).",
    )
    ecc_parser.add_argument("--mode", required=True, choices=["smart", "pohlig", "ecdsa-reuse"])
    ecc_parser.add_argument("--p", default=None, help="Curve prime p.")
    ecc_parser.add_argument("--a", default=None, help="Curve coefficient a.")
    ecc_parser.add_argument("--b", default=None, help="Curve coefficient b.")
    ecc_parser.add_argument("--n", default=None, help="Subgroup / ECDSA order n.")
    ecc_parser.add_argument("--gx", default=None)
    ecc_parser.add_argument("--gy", default=None)
    ecc_parser.add_argument("--qx", default=None)
    ecc_parser.add_argument("--qy", default=None)
    ecc_parser.add_argument("--r", default=None)
    ecc_parser.add_argument("--s1", default=None)
    ecc_parser.add_argument("--z1", default=None)
    ecc_parser.add_argument("--s2", default=None)
    ecc_parser.add_argument("--z2", default=None)
    ecc_parser.add_argument("--json", action="store_true")

    lat_parser = subparsers.add_parser(
        "lattice",
        help="Run LLL lattice attacks (Knapsack subset-sum, Coppersmith RSA stereotyped message).",
    )
    lat_parser.add_argument("--mode", required=True, choices=["knapsack", "coppersmith-rsa"])
    lat_parser.add_argument("--weights", default=None, help="Comma-separated knapsack weights.")
    lat_parser.add_argument("--target", default=None, help="Target sum for knapsack.")
    lat_parser.add_argument("--n", default=None, help="RSA modulus.")
    lat_parser.add_argument("--e", default="3", help="RSA public exponent (default: 3).")
    lat_parser.add_argument("--c", default=None, help="RSA ciphertext.")
    lat_parser.add_argument("--prefix", default=None, help="Known plaintext prefix.")
    lat_parser.add_argument("--unknown-bytes", type=int, default=None, help="Number of unknown trailing bytes.")
    lat_parser.add_argument("--flag-format", default=None)
    lat_parser.add_argument("--json", action="store_true")

    unpack_parser = subparsers.add_parser(
        "unpack",
        help="Unpack archives or image stego/metadata and run autonomous solver.",
    )
    unpack_parser.add_argument("target", help="Archive or image file path.")
    unpack_parser.add_argument("--flag-format", default=None)
    unpack_parser.add_argument("--json", action="store_true")

    tools_parser = subparsers.add_parser(
        "tools",
        help="Discover installed Kali security tools.",
    )
    tools_parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )

    integrations_parser = subparsers.add_parser(
        "integrations",
        help="Inspect registered adapters, parsers, safety posture, and local availability.",
    )
    integrations_parser.add_argument(
        "--category",
        default=None,
        choices=[
            "network_recon",
            "web_enum",
            "vuln_assessment",
            "auth_audit",
            "network_analysis",
            "digital_forensics",
        ],
        help="Filter integrations by category.",
    )
    integrations_parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )

    nmap_parser = subparsers.add_parser(
        "nmap",
        help="Run a scope-validated, user-approved Nmap scan with XML parsing.",
    )
    nmap_parser.add_argument("target", help="Target IP, bounded CIDR, or hostname.")
    nmap_parser.add_argument(
        "--profile",
        default="quick",
        choices=["quick", "service", "ping"],
        help="Restrictive Nmap scan profile (default: quick).",
    )
    nmap_parser.add_argument(
        "--ports",
        default=None,
        help="Validated port list or range (e.g. 22,80,443 or 1-1024).",
    )
    nmap_parser.add_argument(
        "--timing",
        type=int,
        default=None,
        choices=[0, 1, 2, 3, 4],
        help="Nmap timing template -T0..-T4.",
    )
    nmap_parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Scan timeout in seconds (1..300, default: 60).",
    )
    nmap_parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/loopback targets when explicitly covered by --scope.",
    )
    nmap_parser.add_argument(
        "--scope",
        action="append",
        default=None,
        help="Authorized target IP, CIDR, or hostname scope (repeatable).",
    )
    nmap_parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )

    masscan_parser = subparsers.add_parser(
        "masscan",
        help="Preview a bounded Masscan plan; scope input is not authorization and execution is disabled.",
    )
    masscan_parser.add_argument("targets", nargs="+", help="Explicit IP, bounded CIDR, or hostname targets.")
    masscan_parser.add_argument("--scope", action="append", required=True, help="Matching authorization scope; repeatable.")
    masscan_parser.add_argument("--objective", required=True, help="Explicit testing objective.")
    masscan_parser.add_argument("--ports", required=True, help="Explicit TCP/UDP ports or ranges, e.g. 22,80-82.")
    masscan_parser.add_argument("--protocol", choices=["tcp", "udp"], default="tcp")
    masscan_parser.add_argument("--rate", type=int, default=100, help="Packet rate, 1..100 pps (default: 100).")
    masscan_parser.add_argument("--timeout", type=float, default=60.0, help="Execution timeout, 1..300 seconds.")
    masscan_parser.add_argument("--max-output-bytes", type=int, default=2_000_000)
    masscan_parser.add_argument("--allow-private", action="store_true")
    masscan_parser.add_argument("--interface", help="Optional validated network interface name.")
    masscan_parser.add_argument("--plan-only", action="store_true", help="Display a validated plan; never scans.")
    masscan_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    rustscan_parser = subparsers.add_parser(
        "rustscan",
        help="Run a scope-validated, explicitly approved RustScan greppable port discovery scan.",
    )
    rustscan_parser.add_argument("target", help="Single target IP, bounded CIDR, or hostname.")
    rustscan_parser.add_argument("--scope", action="append", default=None, help="Authorized IP, CIDR, or hostname scope (repeatable).")
    rustscan_parser.add_argument("--ports", default=None, help="Validated port list or range (e.g. 22,80,443 or 1-1024).")
    rustscan_parser.add_argument("--batch-size", type=int, default=500, help="Concurrent port batch size (1..1000, default: 500).")
    rustscan_parser.add_argument("--scan-timeout-ms", type=int, default=1500, help="Per-socket timeout in ms (100..5000, default: 1500).")
    rustscan_parser.add_argument("--tries", type=int, default=1, help="Connection retries (1..3, default: 1).")
    rustscan_parser.add_argument("--timeout", type=float, default=30.0, help="Total execution timeout in seconds (1..300, default: 30).")
    rustscan_parser.add_argument("--engagement-id", default=None, help="Optional engagement identifier for evidence provenance.")
    rustscan_parser.add_argument("--allow-private", action="store_true", help="Allow private/loopback targets when covered by --scope.")
    rustscan_parser.add_argument("--plan-only", action="store_true", help="Display a validated plan without launching RustScan.")
    rustscan_parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    args = parser.parse_args()

    if args.command == "analyze-file":
        try:
            result = analyze_file(
                args.file_path,
                min_length=args.min_length,
                max_depth=args.max_depth,
                top_k=args.top_k,
                max_nodes=args.max_nodes,
                include_ciphers=not args.no_ciphers,
                flag_format=args.flag_format,
            )
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0

        print(f"File: {result['file']}")
        print(f"Strings found: {result['strings_found']}")
        print()

        for item in result["results"]:
            _print_item(item)

        _print_flags_summary(result["flags_found"])
        return 0

    if args.command == "solve":
        raw_text = args.text
        if args.stdin or raw_text == "-":
            raw_text = sys.stdin.read().strip()

        if not raw_text:
            print("Error: Provide ciphertext text or use --stdin.", file=sys.stderr)
            return 1

        try:
            item = analyze_string(
                raw_text,
                max_depth=args.max_depth,
                top_k=args.top_k,
                max_nodes=args.max_nodes,
                include_ciphers=not args.no_ciphers,
                flag_format=args.flag_format,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(item, indent=2, ensure_ascii=False))
            return 0

        _print_item(item)
        _print_flags_summary(item["flags"])
        return 0

    if args.command == "auto-solve":
        try:
            result = solve_challenge(
                args.target,
                wordlist_path=args.wordlist,
                flag_format=args.flag_format,
            )
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            return 0

        print(f"Target: {result['target']}")
        print(f"Files scanned: {result['files_scanned']}")
        print(f"Attacks run: {', '.join(result['attacks_run']) or 'none'}")
        print(f"Parameters detected: {', '.join(result['parameters_detected']) or 'none'}")
        print()

        for sol in result["solutions"]:
            print(f"[{sol.get('type', 'unknown')}] {sol}")

        print()
        _print_flags_summary(result["flags_found"])
        return 0

    if args.command == "rsa":
        params: dict = {}
        if args.pem:
            try:
                pem_text = Path(args.pem).read_text(encoding="utf-8")
            except OSError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 1
            parsed = parse_pem_public_key(pem_text)
            if not parsed:
                print("Error: Invalid PEM RSA public key.", file=sys.stderr)
                return 1
            params.update(parsed)

        for key in ("n", "e", "c", "p", "q", "dp", "dq"):
            raw = getattr(args, key)
            if raw is not None:
                try:
                    params[key] = int(raw, 0)
                except ValueError:
                    print(f"Error: Invalid integer for --{key}: {raw}", file=sys.stderr)
                    return 1

        result = solve_rsa(params, flag_format=args.flag_format)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            return 0 if result.get("solved") else 1

        if result.get("solved"):
            print(f"Attack: {result['attack']}")
            print(f"Plaintext: {result.get('plaintext')!r}")
            print(f"Hex: {result.get('hex')}")
            _print_flags_summary(result.get("flags", []))
            return 0

        print(f"Error: {result.get('error', 'RSA solve failed.')}", file=sys.stderr)
        return 1

    if args.command == "hash":
        try:
            wordlist = _load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        possible = identify_hash(args.value)
        result = bruteforce_hash(args.value, wordlist=wordlist)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0

        print(f"Hash: {args.value}")
        print(f"Possible types: {', '.join(possible) or 'unknown'}")
        if result.get("cracked"):
            print(f"Cracked ({result['algorithm']}): {result['plaintext']!r}")
        else:
            print("Cracked: No match in dictionary")
        return 0

    if args.command == "web-solve":
        try:
            wordlist = _load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        try:
            if args.target.startswith(("http://", "https://")):
                if args.crawl:
                    result = crawl_web_url(
                        args.target,
                        max_pages=args.max_pages,
                        timeout=args.timeout,
                        wordlist=wordlist,
                        flag_format=args.flag_format,
                        allow_private=args.allow_private,
                    )
                else:
                    result = solve_web_url(
                        args.target,
                        timeout=args.timeout,
                        wordlist=wordlist,
                        flag_format=args.flag_format,
                        allow_private=args.allow_private,
                    )
            else:
                body = Path(args.target).read_text(encoding="utf-8", errors="replace")
                result = solve_web_content(
                    body,
                    wordlist=wordlist,
                    flag_format=args.flag_format,
                )
        except (OSError, ValueError, urllib.error.URLError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            return 0

        print(f"Target: {args.target}")
        if "pages_crawled" in result:
            print(f"Pages crawled: {result['pages_crawled']}")
        else:
            print(f"Candidates analyzed: {result['candidates_analyzed']}")
            print(f"JWTs found: {result['jwts_found']} | Flask cookies found: {result['flask_cookies_found']}")
        _print_flags_summary(result["flags_found"])
        return 0

    if args.command == "jwt":
        try:
            wordlist = _load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        result = analyze_jwt(
            args.token,
            wordlist=wordlist,
            brute_max_len=args.brute_len,
            charset=args.charset,
            flag_format=args.flag_format,
        )
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0 if result.get("valid") else 1

        if not result.get("valid"):
            print(f"Error: {result.get('error')}", file=sys.stderr)
            return 1

        print(f"Header: {result['header']}")
        print(f"Payload: {result['payload']}")
        print(f"alg=none token: {result['alg_none_token']}")
        if result.get("cracked"):
            print(f"Cracked secret: {result['secret']!r}")
        _print_flags_summary(result.get("flags", []))
        return 0

    if args.command == "bruteforce":
        try:
            wordlist = _load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        try:
            if args.target_hash:
                result = bruteforce_hash(
                    args.target_hash,
                    wordlist=wordlist,
                    charset=args.charset,
                    max_len=args.max_len,
                    salt=args.salt,
                    salt_position=args.salt_pos,
                    use_rules=not args.no_rules,
                )
            elif args.xor_hex:
                ct_bytes = bytes.fromhex(args.xor_hex.strip())
                hits = bruteforce_xor_key(
                    ct_bytes,
                    max_key_len=args.xor_len,
                    charset=args.charset or "alnum",
                    crib=args.crib.encode("utf-8") if args.crib else None,
                    flag_format=args.flag_format,
                )
                result = {"hits": hits, "solved": bool(hits)}
            elif args.seed_start is not None and args.seed_end is not None and args.seed_ct_hex:
                ct_bytes = bytes.fromhex(args.seed_ct_hex.strip())
                hit = bruteforce_weak_seed(
                    args.seed_start,
                    args.seed_end,
                    ciphertext=ct_bytes,
                    flag_format=args.flag_format,
                )
                result = hit or {"solved": False}
            else:
                print("Error: Specify --hash, --xor-hex, or --seed-start/--seed-end/--seed-ct-hex.", file=sys.stderr)
                return 1
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        return 0

    if args.command == "hash-extend":
        try:
            result = hash_length_extend(
                args.algo,
                args.sig,
                args.data.encode("utf-8"),
                args.append.encode("utf-8"),
                args.key_len,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            return 0

        print(f"Algorithm: {result['algorithm']}")
        print(f"Forged signature: {result['forged_signature']}")
        print(f"Forged data (hex): {result['forged_data_hex']}")
        return 0

    if args.command == "ecc":
        def _int_arg(name: str) -> int | None:
            raw = getattr(args, name)
            return int(raw, 0) if raw is not None else None

        try:
            if args.mode == "ecdsa-reuse":
                vals = {k: _int_arg(k) for k in ("n", "r", "s1", "z1", "s2", "z2")}
                if any(v is None for v in vals.values()):
                    print("Error: ecdsa-reuse requires --n --r --s1 --z1 --s2 --z2.", file=sys.stderr)
                    return 1
                res = ecdsa_nonce_reuse(**vals) or {"solved": False}
            else:
                p, a = _int_arg("p"), _int_arg("a")
                gx, gy, qx, qy = _int_arg("gx"), _int_arg("gy"), _int_arg("qx"), _int_arg("qy")
                if None in (p, a, gx, gy, qx, qy):
                    print("Error: Missing curve/point parameters.", file=sys.stderr)
                    return 1
                if args.mode == "smart":
                    b = _int_arg("b")
                    if b is None:
                        print("Error: smart mode requires --b.", file=sys.stderr)
                        return 1
                    k = smart_anomalous_attack((gx, gy), (qx, qy), a, b, p)
                else:
                    n = _int_arg("n")
                    if n is None:
                        print("Error: pohlig mode requires --n (curve order).", file=sys.stderr)
                        return 1
                    k = ec_pohlig_hellman((gx, gy), (qx, qy), a, p, n)
                res = {"solved": k is not None, "k": k}
        except ValueError as exc:
            print(f"Error: Invalid integer parameter: {exc}", file=sys.stderr)
            return 1

        print(json.dumps(res, indent=2, default=str))
        return 0 if res.get("solved") else 1

    if args.command == "lattice":
        try:
            if args.mode == "knapsack":
                if not args.weights or not args.target:
                    print("Error: knapsack requires --weights and --target.", file=sys.stderr)
                    return 1
                w = [int(x.strip(), 0) for x in args.weights.split(",") if x.strip()]
                res = solve_knapsack_lll(w, int(args.target, 0), flag_format=args.flag_format) or {"solved": False}
            else:
                if not (args.n and args.c and args.prefix is not None and args.unknown_bytes):
                    print("Error: coppersmith-rsa requires --n --c --prefix --unknown-bytes.", file=sys.stderr)
                    return 1
                res = coppersmith_rsa_stereotyped(
                    int(args.n, 0),
                    int(args.e, 0),
                    int(args.c, 0),
                    args.prefix.encode("utf-8"),
                    args.unknown_bytes,
                    flag_format=args.flag_format,
                ) or {"solved": False}
        except ValueError as exc:
            print(f"Error: Invalid lattice parameter: {exc}", file=sys.stderr)
            return 1

        print(json.dumps(res, indent=2, default=str))
        return 0 if res.get("solved") else 1

    if args.command == "unpack":
        try:
            result = solve_challenge(args.target, flag_format=args.flag_format)
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
            return 0

        print(f"Target: {result['target']}")
        print(f"Files scanned: {result['files_scanned']}")
        print(f"Attacks run: {', '.join(result['attacks_run']) or 'none'}")
        _print_flags_summary(result["flags_found"])
        return 0

    if args.command == "tools":
        results = discover_tools()
        if args.json:
            print(json.dumps(results, indent=2, ensure_ascii=False))
            return 0

        display_names = {
            tool.name: tool.display_name or tool.name for tool in TOOL_CATALOG
        }
        name_width = max(
            (len(display_names.get(item["name"], item["name"])) for item in results),
            default=12,
        )
        available_count = sum(1 for item in results if item["available"])
        print(f"Security tools: {available_count}/{len(results)} available")
        print()
        for item in results:
            label = display_names.get(item["name"], item["name"])
            if item["available"]:
                print(f"[FOUND]   {label:<{name_width}}  {item['path']}")
            else:
                print(f"[MISSING] {label}")
        return 0

    if args.command == "integrations":
        items = list_integrations(category=args.category)
        if args.json:
            print(json.dumps(items, indent=2, ensure_ascii=False))
            return 0
        print(f"Registered integrations: {len(items)}/19")
        print()
        for item in items:
            avail = item["path"] if item["available"] else "missing"
            print(
                f"{item['display_name']:<16}  [{item['category']}]  "
                f"{item['implementation_status']}  ({avail})"
            )
        return 0

    if args.command == "nmap":
        try:
            result = run_nmap_scan(
                args.target,
                profile=args.profile,
                ports=args.ports,
                timing=args.timing,
                timeout=args.timeout,
                allow_private=args.allow_private,
                allowed_scopes=args.scope,
                approval_callback=lambda req: _prompt_nmap_approval(req, json_mode=args.json),
            )
        except (
            ApprovalRequiredError,
            FileNotFoundError,
            OutputLimitExceededError,
            RuntimeError,
            ScanTimeoutError,
            ScanCancelledError,
            UnsupportedPlatformError,
            ValueError,
        ) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("Nmap scan cancelled.", file=sys.stderr)
            return 130

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0

        scan = result["scan"]
        summary = scan["summary"]
        print(f"Nmap scan ({result['profile']}) -> {result['target']}")
        print(
            f"Hosts: {summary['hosts_up']}/{summary['hosts_total']} up "
            f"(elapsed: {scan.get('elapsed') or 'n/a'}s)"
        )
        for host in scan["hosts"]:
            addrs = ", ".join(a["addr"] for a in host["addresses"]) or "unknown"
            print(f"\nHost: {addrs} [{host['status']}]")
            for port in host["ports"]:
                svc = port.get("service") or {}
                svc_parts = [p for p in (svc.get("name"), svc.get("product"), svc.get("version")) if p]
                svc_desc = " ".join(svc_parts)
                line = f"  {port['port']}/{port['protocol']}  {port['state']}"
                if svc_desc:
                    line += f"  ({svc_desc})"
                print(line)
        return 0

    if args.command == "masscan":
        try:
            plan = build_masscan_plan(
                args.targets,
                allowed_scopes=args.scope,
                objective=args.objective,
                ports=args.ports,
                protocol=args.protocol,
                rate_pps=args.rate,
                timeout_seconds=args.timeout,
                max_output_bytes=args.max_output_bytes,
                allow_private=args.allow_private,
                interface=args.interface,
            )
            require_broker()
        except (FileNotFoundError, MasscanBrokerUnavailableError, ValueError) as exc:
            if args.plan_only and isinstance(exc, MasscanBrokerUnavailableError):
                plan_data = {
                    "tool": "masscan",
                    "version": plan.masscan_version,
                    "executable": plan.masscan_path_preview,
                    "executable_sha256": plan.masscan_sha256,
                    "target_labels": list(plan.target_labels),
                    "scope_preview_not_authorization": list(plan.authorized_scopes),
                    "resolved_ips": list(plan.resolved_ips),
                    "pinned_targets": list(plan.pinned_targets),
                    "objective": plan.objective,
                    "ports": plan.ports_spec,
                    "protocol": args.protocol,
                    "rate_pps": plan.rate_pps,
                    "timeout_seconds": plan.timeout_seconds,
                    "max_output_bytes": plan.max_output_bytes,
                    "interface": plan.interface,
                    "randomized_host_order": True,
                    "broker_available": False,
                    "execution": "not available; preview only",
                    "preview_authority": "non-authorizing; no execution approval or broker request",
                    "executable_identity_status": "preview hash only; execution identity unverified",
                    "isolation_status": "not established",
                    "masscan_argv_preview": list(plan.masscan_argv()),
                    "plan_fingerprint": plan.fingerprint(),
                }
                if args.json:
                    print(json.dumps(plan_data, indent=2, ensure_ascii=False))
                else:
                    print("Masscan plan preview (no scan will run)")
                    print(f"  Tool:             Masscan {plan.masscan_version}")
                    print(f"  Executable:       {plan.masscan_path_preview} (preview identity only)")
                    print(f"  SHA-256 preview:  {plan.masscan_sha256}")
                    print(f"  Target(s):        {', '.join(plan.target_labels)}")
                    print(f"  Scope preview:    {', '.join(plan.authorized_scopes)} (not an authorization record)")
                    print(f"  Resolved/pinned:  {', '.join(plan.pinned_targets)}")
                    print(f"  Objective:        {plan.objective}")
                    print(f"  Ports:            {plan.ports_spec}")
                    print(f"  Rate:             {plan.rate_pps} pps (maximum policy: 100 pps)")
                    print(f"  Timeout/output:   {plan.timeout_seconds:g}s / {plan.max_output_bytes} bytes")
                    print("  Host order:       Masscan intrinsic randomization enabled")
                    print("  Config isolation: not established; privileged broker unavailable")
                    print(f"  Plan digest:      {plan.fingerprint()}")
                    print(f"  Display argv:     {list(plan.masscan_argv())!r}")
                    print("  Status:           NON-AUTHORIZING PREVIEW; not executable; no approval was requested")
                return 0
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        # This checkout intentionally has no active broker implementation.
        print("Error: active Masscan execution is disabled until the approved privileged broker is installed.", file=sys.stderr)
        return 1

    if args.command == "rustscan":
        try:
            if args.plan_only:
                req = build_rustscan_plan(
                    args.target,
                    ports=args.ports,
                    batch_size=args.batch_size,
                    scan_timeout_ms=args.scan_timeout_ms,
                    tries=args.tries,
                    timeout=args.timeout,
                    allow_private=args.allow_private,
                    allowed_scopes=args.scope,
                    engagement_id=args.engagement_id,
                )
                plan_out = {
                    "tool": "rustscan",
                    "target": req.target,
                    "authorization_scope": list(req.allowed_scopes),
                    "allow_private": req.allow_private,
                    "engagement_id": req.engagement_id,
                    "resolved_ips": list(req.resolved_ips),
                    "pinned_targets": list(req.pinned_targets),
                    "ports": req.ports,
                    "batch_size": req.batch_size,
                    "scan_timeout_ms": req.scan_timeout_ms,
                    "tries": req.tries,
                    "timeout_seconds": req.timeout,
                    "commands": [list(cmd) for cmd in req.commands],
                    "plan_fingerprint": req.fingerprint(),
                }
                if args.json:
                    print(json.dumps(plan_out, indent=2, ensure_ascii=False))
                else:
                    print(f"RustScan plan preview -> {req.target}")
                    print(f"  Pinned targets: {', '.join(req.pinned_targets)}")
                    print(f"  Plan digest:    {req.fingerprint()}")
                return 0

            result = run_rustscan_scan(
                args.target,
                ports=args.ports,
                batch_size=args.batch_size,
                scan_timeout_ms=args.scan_timeout_ms,
                tries=args.tries,
                timeout=args.timeout,
                allow_private=args.allow_private,
                allowed_scopes=args.scope,
                engagement_id=args.engagement_id,
                approval_callback=lambda req: _prompt_rustscan_approval(req, json_mode=args.json),
            )
        except (
            ApprovalRequiredError,
            FileNotFoundError,
            OutputLimitExceededError,
            RuntimeError,
            ScanTimeoutError,
            ScanCancelledError,
            UnsupportedPlatformError,
            ValueError,
        ) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("RustScan scan cancelled.", file=sys.stderr)
            return 130

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0

        scan = result["scan"]
        summary = scan["summary"]
        print(f"RustScan -> {result['target']} ({summary['hosts_found']} hosts, {summary['unique_open_ports']} open ports)")
        for host in scan["hosts"]:
            print(f"  {host['address']}: {', '.join(str(p) for p in host['open_ports']) or 'none'}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
