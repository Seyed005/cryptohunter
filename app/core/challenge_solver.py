"""Autonomous Crypto CTF challenge parser and multi-engine solver."""

import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import re
import shutil
import tempfile

from app.attacks.bruteforce_attacks import bruteforce_hash, bruteforce_rsa_small_message
from app.attacks.dlog_attacks import bsgs, pohlig_hellman
from app.attacks.ecc_attacks import ec_pohlig_hellman, ecdsa_nonce_reuse, smart_anomalous_attack
from app.attacks.hash_attacks import identify_hash
from app.attacks.lattice_attacks import coppersmith_rsa_stereotyped, solve_knapsack_lll
from app.attacks.prng_attacks import (
    predict_lcg_next,
    predict_mt19937,
    recover_lcg_params,
)
from app.attacks.rsa_attacks import int_to_text, parse_pem_public_key, solve_rsa
from app.attacks.symmetric_attacks import (
    break_many_time_pad,
    decrypt_aes,
    detect_ecb_repeats,
)
from app.attacks.web_attacks import analyze_jwt, crack_flask_cookie, find_tokens_in_text
from app.core.file_analyzer import analyze_file, analyze_string
from app.extractors.unpacker import _MAX_TOTAL_BYTES, extract_image_artifacts, unpack_archive
from app.flagfinder.flag_finder import find_flags

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PUBLIC KEY-----.*?-----END [A-Z ]*PUBLIC KEY-----",
    re.DOTALL,
)
_KV_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:)\s*(.+?)\s*$",
    re.MULTILINE,
)


def _coerce_int(value) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, bytes):
        return int.from_bytes(value, "big")
    if isinstance(value, str):
        s = value.strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", s):
            return int(s, 16)
        if re.fullmatch(r"[0-9]+", s):
            return int(s, 10)
        if re.fullmatch(r"[0-9a-fA-F]{16,}", s) and len(s) % 2 == 0:
            return int(s, 16)
    return None


def _coerce_bytes(value) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s.startswith("0x"):
            s = s[2:]
        if s and len(s) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
            return bytes.fromhex(s)
        return s.encode("utf-8")
    if isinstance(value, int) and value >= 0:
        length = max(1, (value.bit_length() + 7) // 8)
        return value.to_bytes(length, "big")
    return None


_MAX_AST_INT_BITS = 65536


def _safe_eval_expr(node: ast.AST, env: dict) -> object:
    """Safely evaluate constant expressions and bounded integer arithmetic formulas."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            if node.value.bit_length() > _MAX_AST_INT_BITS:
                raise ValueError("Integer literal exceeds allowed bit limit")
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.List):
        return [_safe_eval_expr(elt, env) for elt in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_safe_eval_expr(elt, env) for elt in node.elts)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        val = _safe_eval_expr(node.operand, env)
        if isinstance(val, int) and not isinstance(val, bool):
            if val.bit_length() > _MAX_AST_INT_BITS:
                raise ValueError("Integer exceeds allowed bit limit")
            return -val
    if isinstance(node, ast.BinOp):
        left = _safe_eval_expr(node.left, env)
        right = _safe_eval_expr(node.right, env)
        if (
            isinstance(left, int)
            and not isinstance(left, bool)
            and isinstance(right, int)
            and not isinstance(right, bool)
        ):
            res: int | None = None
            if isinstance(node.op, ast.Add):
                res = left + right
            elif isinstance(node.op, ast.Sub):
                res = left - right
            elif isinstance(node.op, ast.Mult):
                if left != 0 and right != 0 and (abs(left).bit_length() + abs(right).bit_length() - 2) > _MAX_AST_INT_BITS:
                    raise ValueError("Integer multiplication exceeds allowed bit limit")
                res = left * right
            elif isinstance(node.op, ast.FloorDiv) and right != 0:
                res = left // right
            elif isinstance(node.op, ast.Pow):
                if right < 0 or right > 4096:
                    raise ValueError("Exponent out of allowed bounds")
                if abs(left) > 1 and right * abs(left).bit_length() > _MAX_AST_INT_BITS:
                    raise ValueError("Integer exponentiation exceeds allowed bit limit")
                res = pow(left, right)
            elif isinstance(node.op, ast.Mod) and right != 0:
                res = left % right
            if res is not None:
                if res.bit_length() > _MAX_AST_INT_BITS:
                    raise ValueError("Integer result exceeds allowed bit limit")
                return res
    raise ValueError("Unsupported AST expression")


def extract_challenge_params(text: str) -> dict:
    """Safely extract cryptographic parameters from Python scripts, dumps, and PEM keys."""
    params: dict = {}
    env: dict = {}

    # 1. Extract PEM public keys if embedded.
    pem_matches = _PEM_RE.findall(text)
    if pem_matches:
        parsed_pems = []
        for pem in pem_matches:
            key_info = parse_pem_public_key(pem)
            if key_info:
                parsed_pems.append(key_info)
        if len(parsed_pems) == 1:
            params.setdefault("n", parsed_pems[0]["n"])
            params.setdefault("e", parsed_pems[0]["e"])
        elif len(parsed_pems) > 1:
            params["pem_keys"] = parsed_pems

    # 2. Parse Python AST assignments safely.
    try:
        tree = ast.parse(text)
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                name = stmt.targets[0].id
                try:
                    val = _safe_eval_expr(stmt.value, env)
                    env[name] = val
                    params[name] = val
                except ValueError:
                    continue
    except SyntaxError:
        pass

    # 3. Parse key = value / key: value lines (common in output.txt).
    for key, raw_val in _KV_RE.findall(text):
        if key in params:
            continue
        cleaned = raw_val.rstrip(",")
        try:
            parsed = ast.literal_eval(cleaned)
            params[key] = parsed
            continue
        except (ValueError, SyntaxError):
            pass

        coerced = _coerce_int(cleaned)
        if coerced is not None:
            params[key] = coerced

    # 4. Collect bare multi-line integer dumps if no explicit outputs list exists.
    if not any(k in params for k in ("outputs", "nums", "samples", "leak")):
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) >= 5 and all(re.fullmatch(r"[0-9]+", line) for line in lines):
            params["outputs"] = [int(line) for line in lines]

    return params


def _solve_inner_text(
    text: str,
    flag_format: str | None = None,
) -> list[str]:
    """Check decoded text directly and recursively through encoding/cipher solver."""
    flags = find_flags(text, flag_format=flag_format)
    if flags or not text.strip():
        return flags

    try:
        res = analyze_string(text, max_depth=4, flag_format=flag_format)
        return res.get("flags", [])
    except ValueError:
        return []


def _normalize_rsa_params(params: dict) -> dict | None:
    rsa_keys = {"n", "e", "c", "p", "q", "dp", "dq", "e1", "c1", "e2", "c2", "pairs", "n1", "n2"}
    if not any(k in params for k in rsa_keys):
        return None

    normalized: dict = {}
    for key in ("n", "e", "c", "p", "q", "dp", "dq", "e1", "c1", "e2", "c2"):
        if key in params:
            val = _coerce_int(params[key])
            if val is not None:
                normalized[key] = val

    # Support ct / ciphertext alias when n is present.
    if "c" not in normalized and "n" in normalized:
        for alias in ("ct", "ciphertext", "enc"):
            if alias in params:
                val = _coerce_int(params[alias])
                if val is not None:
                    normalized["c"] = val
                    break

    # Support pairs = [(n1, c1), ...] or parallel lists (ns, cs) or n1/n2 + c1/c2.
    if "pairs" in params and isinstance(params["pairs"], (list, tuple)):
        pairs = []
        for item in params["pairs"]:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                ni, ci = _coerce_int(item[0]), _coerce_int(item[1])
                if ni and ci is not None:
                    pairs.append((ni, ci))
        if pairs:
            normalized["pairs"] = pairs
    elif "n1" in params and "n2" in params and "c1" in params and "c2" in params and "e1" not in params:
        n1, c1 = _coerce_int(params["n1"]), _coerce_int(params["c1"])
        n2, c2 = _coerce_int(params["n2"]), _coerce_int(params["c2"])
        if n1 and n2 and c1 is not None and c2 is not None:
            normalized["pairs"] = [(n1, c1), (n2, c2)]
    elif isinstance(params.get("ns"), list) and isinstance(params.get("cs"), list):
        pairs = [
            (_coerce_int(ni), _coerce_int(ci))
            for ni, ci in zip(params["ns"], params["cs"])
        ]
        normalized["pairs"] = [(ni, ci) for ni, ci in pairs if ni and ci is not None]

    # Merge PEM keys with c / cs if present.
    if "pem_keys" in params and isinstance(params.get("cs"), list):
        pairs = [
            (k["n"], _coerce_int(ci))
            for k, ci in zip(params["pem_keys"], params["cs"])
        ]
        normalized["pairs"] = [(ni, ci) for ni, ci in pairs if ci is not None]
        normalized.setdefault("e", params["pem_keys"][0]["e"])

    return normalized if normalized else None


_MAX_CHALLENGE_FILES = 200
_MAX_ARCHIVE_DEPTH = 2
_MAX_WORDLIST_LINES = 200_000


def _collect_challenge_files(
    target_path: Path,
    temp_unpack_dirs: list[Path],
) -> list[Path]:
    """Collect regular files and safely unpack nested archives up to _MAX_ARCHIVE_DEPTH."""
    archive_exts = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz"}
    if target_path.is_dir():
        initial = sorted(p for p in target_path.rglob("*") if p.is_file() and not p.is_symlink())[:_MAX_CHALLENGE_FILES]
    else:
        initial = [target_path]

    expanded: list[Path] = []
    queue: list[tuple[Path, int]] = [(p, 0) for p in initial]
    remaining_bytes = _MAX_TOTAL_BYTES
    while queue and len(expanded) < _MAX_CHALLENGE_FILES:
        fpath, depth = queue.pop(0)
        expanded.append(fpath)
        if (
            depth < _MAX_ARCHIVE_DEPTH
            and remaining_bytes > 0
            and (fpath.suffix.lower() in archive_exts or ".tar." in fpath.name.lower())
        ):
            tdir = Path(tempfile.mkdtemp(prefix="cryptohunter_"))
            temp_unpack_dirs.append(tdir)
            try:
                unpacked = unpack_archive(str(fpath), dest_dir=str(tdir), max_total_bytes=remaining_bytes)
                remaining_bytes = max(0, remaining_bytes - unpacked.get("bytes_extracted", 0))
                for ufile in unpacked.get("extracted_files", []):
                    upath = Path(ufile)
                    if not upath.is_symlink():
                        queue.append((upath, depth + 1))
            except (OSError, ValueError):
                continue
    return expanded[:_MAX_CHALLENGE_FILES]


def solve_challenge(
    target: str,
    wordlist_path: str | None = None,
    flag_format: str | None = None,
) -> dict:
    """
    Autonomously analyze a challenge file or directory across encodings, ciphers,
    XOR, hashes, RSA, PRNGs, Discrete Log, Symmetric, ECC, Lattice, and Stego.
    """
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    temp_unpack_dirs: list[Path] = []
    try:
        return _solve_challenge_inner(target_path, temp_unpack_dirs, wordlist_path, flag_format)
    finally:
        for tdir in temp_unpack_dirs:
            shutil.rmtree(tdir, ignore_errors=True)


def _solve_challenge_inner(
    target_path: Path,
    temp_unpack_dirs: list[Path],
    wordlist_path: str | None,
    flag_format: str | None,
) -> dict:
    files = _collect_challenge_files(target_path, temp_unpack_dirs)
    image_exts = {".png", ".bmp", ".jpg", ".jpeg", ".gif", ".webp"}

    combined_params: dict = {}
    file_reports: list[dict] = []
    discovered_flags: list[str] = []
    attacks_run: list[str] = []
    solutions: list[dict] = []

    def _add_flags(new_flags: list[str]) -> None:
        for fl in new_flags:
            if fl not in discovered_flags:
                discovered_flags.append(fl)

    # Load optional wordlist with line limit.
    wordlist: list[str] | None = None
    if wordlist_path:
        wp = Path(wordlist_path)
        if wp.is_file():
            with wp.open("r", encoding="utf-8", errors="ignore") as wfp:
                wordlist = [line.rstrip("\r\n") for _, line in zip(range(_MAX_WORDLIST_LINES), wfp)]

    # 1. Read text files for parameters & run standard file string/encoding/cipher pipeline.
    for fpath in files:
        if fpath.suffix.lower() in image_exts:
            attacks_run.append("image_stego")
            try:
                img_res = extract_image_artifacts(str(fpath), flag_format=flag_format)
                if img_res["flags"] or img_res["metadata_strings"] or img_res["lsb_strings"]:
                    solutions.append({"type": "image_stego", **img_res})
                    _add_flags(img_res["flags"])
                    for candidate in img_res["metadata_strings"] + img_res["lsb_strings"]:
                        _add_flags(_solve_inner_text(candidate, flag_format))
            except (OSError, ValueError):
                pass
            continue

        try:
            with fpath.open("rb") as fp:
                raw_bytes = fp.read(5_000_000)
        except OSError:
            continue

        if raw_bytes and all(b < 128 for b in raw_bytes[:4096]):
            text = raw_bytes.decode("utf-8", errors="ignore")
            extracted = extract_challenge_params(text)
            for k, v in extracted.items():
                combined_params.setdefault(k, v)

        # Skip huge binary files > 2MB in string pipeline for responsiveness.
        if len(raw_bytes) <= 2_000_000:
            try:
                f_res = analyze_file(
                    str(fpath),
                    max_depth=5,
                    top_k=3,
                    max_nodes=80,
                    flag_format=flag_format,
                )
                file_reports.append({
                    "file": str(fpath),
                    "strings_found": f_res["strings_found"],
                    "flags_found": f_res["flags_found"],
                })
                _add_flags(f_res["flags_found"])

                # Check extracted strings as hashes or embedded JWT/Flask tokens.
                tokens = find_tokens_in_text(text if raw_bytes and all(b < 128 for b in raw_bytes[:4096]) else "")
                for jwt_tok in tokens["jwts"]:
                    attacks_run.append("jwt")
                    jwt_res = analyze_jwt(jwt_tok, wordlist=wordlist, flag_format=flag_format)
                    solutions.append({"type": "jwt", **jwt_res})
                    _add_flags(jwt_res.get("flags", []))
                for cookie_tok in tokens["flask_cookies"]:
                    attacks_run.append("flask_cookie")
                    flask_res = crack_flask_cookie(cookie_tok, wordlist=wordlist, flag_format=flag_format)
                    solutions.append({"type": "flask_cookie", **flask_res})
                    _add_flags(flask_res.get("flags", []))

                salt_val = str(combined_params.get("salt", "")) if "salt" in combined_params else ""
                for item in f_res["results"]:
                    src = item["source"].strip()
                    if identify_hash(src) and len(src) in (32, 40, 56, 64, 96, 128):
                        attacks_run.append("hash_bruteforce")
                        crack_res = bruteforce_hash(src, wordlist=wordlist, salt=salt_val)
                        if crack_res.get("cracked"):
                            solutions.append({"type": "hash", **crack_res})
                            _add_flags(_solve_inner_text(crack_res["plaintext"], flag_format))
            except (OSError, ValueError):
                continue

    # Run independent crypto attack engines concurrently.
    def _task_rsa() -> tuple[str | None, dict | None, list[str]]:
        rsa_params = _normalize_rsa_params(combined_params)
        if not (rsa_params and ("c" in rsa_params or "pairs" in rsa_params)):
            return None, None, []
        rsa_res = solve_rsa(rsa_params, flag_format=flag_format)
        if not rsa_res.get("solved") and rsa_params.get("n") and rsa_params.get("c") is not None:
            bf_res = bruteforce_rsa_small_message(
                rsa_params["n"],
                rsa_params.get("e", 65537),
                rsa_params["c"],
                max_value=50_000,
                flag_format=flag_format,
            )
            if bf_res:
                rsa_res = bf_res
        if rsa_res.get("solved"):
            fl = list(rsa_res.get("flags", []))
            if rsa_res.get("plaintext") and not fl:
                fl.extend(_solve_inner_text(rsa_res["plaintext"], flag_format))
            return "rsa", {"type": "rsa", **rsa_res}, fl
        return "rsa", None, []

    def _task_prng() -> list[tuple[str, dict]]:
        found: list[tuple[str, dict]] = []
        seq = None
        for seq_key in ("outputs", "nums", "samples", "leak"):
            val = combined_params.get(seq_key)
            if isinstance(val, list) and val and all(isinstance(x, int) for x in val):
                seq = val
                break
        if seq is None:
            return found

        if len(seq) >= 624:
            try:
                preds = predict_mt19937(seq, count=4)
                found.append(("mt19937", {"type": "mt19937", "solved": True, "predicted_next": preds}))
            except ValueError:
                pass
        if len(seq) >= 3:
            lcg_mod = _coerce_int(combined_params.get("m") or combined_params.get("modulus"))
            if lcg_mod or len(seq) >= 5:
                lcg_res = recover_lcg_params(seq, modulus=lcg_mod)
                if lcg_res:
                    next_vals = predict_lcg_next(
                        seq[-1], lcg_res["a"], lcg_res["c"], lcg_res["m"], count=3
                    )
                    found.append(("lcg", {"type": "lcg", "solved": True, **lcg_res, "predicted_next": next_vals}))
        return found

    def _task_dlog() -> tuple[str | None, dict | None, list[str]]:
        dh_p = _coerce_int(combined_params.get("p"))
        dh_g = _coerce_int(combined_params.get("g"))
        dh_h = _coerce_int(
            combined_params.get("A")
            or combined_params.get("h")
            or combined_params.get("y")
            or combined_params.get("pub")
        )
        if not (dh_p and dh_g and dh_h and "n" not in combined_params):
            return None, None, []

        x = pohlig_hellman(dh_g, dh_h, dh_p)
        if x is None and dh_p.bit_length() <= 40:
            x = bsgs(dh_g, dh_h, dh_p)
        if x is None:
            return "dlog", None, []

        dlog_sol: dict = {"type": "dlog", "solved": True, "x": x}
        fl: list[str] = []
        dh_b = _coerce_int(combined_params.get("B"))
        if dh_b:
            shared = pow(dh_b, x, dh_p)
            dlog_sol["shared_secret"] = shared
            shared_text = int_to_text(shared)
            if shared_text:
                dlog_sol["shared_text"] = shared_text
                fl.extend(_solve_inner_text(shared_text, flag_format))
            ct_raw = _coerce_bytes(combined_params.get("ct") or combined_params.get("enc"))
            if ct_raw and len(ct_raw) % 16 == 0:
                iv_raw = _coerce_bytes(combined_params.get("iv"))
                for key_cand in (
                    hashlib.sha256(str(shared).encode()).digest()[:16],
                    hashlib.sha1(str(shared).encode()).digest()[:16],
                ):
                    try:
                        pt = decrypt_aes(
                            ct_raw,
                            key_cand,
                            mode="CBC" if iv_raw else "ECB",
                            iv=iv_raw,
                        )
                        pt_text = pt.decode("utf-8", errors="ignore")
                        if pt_text:
                            dlog_sol["decrypted_aes"] = pt_text
                            fl.extend(_solve_inner_text(pt_text, flag_format))
                            break
                    except ValueError:
                        continue
        return "dlog", dlog_sol, fl

    def _task_symmetric() -> tuple[list[str], list[dict], list[str]]:
        atk: list[str] = []
        sols: list[dict] = []
        fl: list[str] = []

        ct_list = None
        for list_key in ("cts", "ciphertexts", "ciphers"):
            val = combined_params.get(list_key)
            if isinstance(val, list) and len(val) >= 2:
                coerced_list = [_coerce_bytes(item) for item in val]
                if all(item is not None for item in coerced_list):
                    ct_list = [item for item in coerced_list if item is not None]
                    break

        if ct_list:
            atk.append("many_time_pad")
            mtp_res = break_many_time_pad(ct_list, flag_format=flag_format)
            if mtp_res["keystream_known_bytes"] > 0:
                sols.append({"type": "many_time_pad", "solved": True, **mtp_res})
                fl.extend(mtp_res["flags"])

        ct_single = _coerce_bytes(
            combined_params.get("ct") or combined_params.get("ciphertext") or combined_params.get("enc")
        )
        key_single = _coerce_bytes(combined_params.get("key"))
        iv_single = _coerce_bytes(combined_params.get("iv"))
        if ct_single and key_single and len(key_single) in (16, 24, 32) and len(ct_single) % 16 == 0:
            atk.append("aes_decrypt")
            try:
                mode = "CBC" if iv_single else "ECB"
                pt = decrypt_aes(ct_single, key_single, mode=mode, iv=iv_single)
                pt_text = pt.decode("utf-8", errors="ignore")
                sols.append({"type": "aes", "solved": True, "mode": mode, "plaintext": pt_text})
                fl.extend(_solve_inner_text(pt_text, flag_format))
            except ValueError:
                pass
        elif ct_single and len(ct_single) >= 32 and len(ct_single) % 16 == 0:
            ecb_info = detect_ecb_repeats(ct_single)
            if ecb_info["is_ecb_likely"]:
                atk.append("ecb_detect")
                sols.append({"type": "aes_ecb_detection", **ecb_info})

        return atk, sols, fl

    with ThreadPoolExecutor(max_workers=4) as executor:
        fut_rsa = executor.submit(_task_rsa)
        fut_prng = executor.submit(_task_prng)
        fut_dlog = executor.submit(_task_dlog)
        fut_sym = executor.submit(_task_symmetric)

        rsa_atk, rsa_sol, rsa_fl = fut_rsa.result()
        if rsa_atk:
            attacks_run.append(rsa_atk)
        if rsa_sol:
            solutions.append(rsa_sol)
        _add_flags(rsa_fl)

        for prng_atk, prng_sol in fut_prng.result():
            attacks_run.append(prng_atk)
            solutions.append(prng_sol)

        dlog_atk, dlog_sol, dlog_fl = fut_dlog.result()
        if dlog_atk:
            attacks_run.append(dlog_atk)
        if dlog_sol:
            solutions.append(dlog_sol)
        _add_flags(dlog_fl)

        sym_atks, sym_sols, sym_fl = fut_sym.result()
        attacks_run.extend(sym_atks)
        solutions.extend(sym_sols)
        _add_flags(sym_fl)

    # 6. ECC & Lattice (Knapsack / ECDSA Nonce Reuse / Coppersmith) checks.
    if all(k in combined_params for k in ("r", "s1", "z1", "s2", "z2")) and (
        "n" in combined_params or "order" in combined_params
    ):
        attacks_run.append("ecdsa_nonce_reuse")
        ec_n = _coerce_int(combined_params.get("n") or combined_params.get("order"))
        if ec_n:
            ecdsa_res = ecdsa_nonce_reuse(
                ec_n,
                _coerce_int(combined_params["r"]) or 0,
                _coerce_int(combined_params["s1"]) or 0,
                _coerce_int(combined_params["z1"]) or 0,
                _coerce_int(combined_params["s2"]) or 0,
                _coerce_int(combined_params["z2"]) or 0,
            )
            if ecdsa_res:
                solutions.append({"type": "ecdsa", **ecdsa_res})

    ec_p = _coerce_int(combined_params.get("p"))
    ec_a = _coerce_int(combined_params.get("a"))
    ec_b = _coerce_int(combined_params.get("b"))
    ec_g = combined_params.get("G")
    ec_q = combined_params.get("Q")
    if ec_p and ec_a is not None and ec_b is not None and isinstance(ec_g, (list, tuple)) and isinstance(ec_q, (list, tuple)):
        attacks_run.append("ecc")
        g_pt = (int(ec_g[0]), int(ec_g[1]))
        q_pt = (int(ec_q[0]), int(ec_q[1]))
        k_found = smart_anomalous_attack(g_pt, q_pt, ec_a, ec_b, ec_p)
        if k_found is None and "order" in combined_params:
            ord_val = _coerce_int(combined_params["order"])
            if ord_val:
                k_found = ec_pohlig_hellman(g_pt, q_pt, ec_a, ec_p, ord_val)
        if k_found is not None:
            k_text = int_to_text(k_found)
            solutions.append({"type": "ecc", "solved": True, "k": k_found, "plaintext": k_text})
            if k_text:
                _add_flags(_solve_inner_text(k_text, flag_format))

    weights = combined_params.get("weights") or combined_params.get("pub_key")
    target_sum = _coerce_int(combined_params.get("target_sum") or combined_params.get("s") or combined_params.get("c"))
    if isinstance(weights, list) and len(weights) >= 8 and all(isinstance(w, int) for w in weights) and target_sum is not None:
        attacks_run.append("knapsack_lll")
        knap_res = solve_knapsack_lll(weights, target_sum, flag_format=flag_format)
        if knap_res:
            solutions.append({"type": "lattice", **knap_res})
            _add_flags(knap_res.get("flags", []))

    if all(k in combined_params for k in ("n", "e", "c", "prefix", "unknown_bytes")):
        attacks_run.append("coppersmith_rsa")
        pref = _coerce_bytes(combined_params["prefix"])
        unk = _coerce_int(combined_params["unknown_bytes"])
        if pref is not None and unk:
            cop_res = coppersmith_rsa_stereotyped(
                _coerce_int(combined_params["n"]) or 0,
                _coerce_int(combined_params["e"]) or 3,
                _coerce_int(combined_params["c"]) or 0,
                pref,
                unk,
                flag_format=flag_format,
            )
            if cop_res:
                solutions.append({"type": "lattice", **cop_res})
                _add_flags(cop_res.get("flags", []))

    return {
        "target": str(target_path),
        "files_scanned": len(files),
        "attacks_run": sorted(set(attacks_run)),
        "parameters_detected": sorted(combined_params.keys()),
        "solutions": solutions,
        "file_reports": file_reports,
        "flags_found": discovered_flags,
    }
