"""Symmetric & stream cipher analysis: AES-ECB detection, AES decryption, Many-Time Pad."""

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.analyzer.scorer import _ENGLISH_FREQ, score_output
from app.flagfinder.flag_finder import find_flags


def detect_ecb_repeats(data: bytes, block_size: int = 16) -> dict:
    """Detect repeated ciphertext blocks indicative of ECB mode."""
    if len(data) < block_size * 2:
        return {"is_ecb_likely": False, "total_blocks": len(data) // block_size, "repeated_blocks": 0}

    blocks = [data[i:i + block_size] for i in range(0, len(data) - (len(data) % block_size), block_size)]
    unique_count = len(set(blocks))
    repeats = len(blocks) - unique_count
    return {
        "is_ecb_likely": repeats > 0,
        "total_blocks": len(blocks),
        "unique_blocks": unique_count,
        "repeated_blocks": repeats,
    }


def decrypt_aes(
    ciphertext: bytes,
    key: bytes,
    mode: str = "ECB",
    iv: bytes | None = None,
    unpad: bool = True,
) -> bytes:
    """Decrypt AES-ECB or AES-CBC ciphertext with optional PKCS7 unpadding."""
    upper_mode = mode.upper()
    if upper_mode == "ECB":
        cipher = Cipher(algorithms.AES(key), modes.ECB())
    elif upper_mode == "CBC":
        if iv is None or len(iv) != 16:
            raise ValueError("AES-CBC requires a 16-byte IV.")
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    else:
        raise ValueError(f"Unsupported AES mode: {mode}")

    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    if unpad:
        unpadder = sym_padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(plaintext) + unpadder.finalize()
    return plaintext


def _score_column_key(active: list[int], k_cand: int) -> float | None:
    """Score a candidate keystream byte against English + CTF plaintext distribution."""
    total = 0.0
    for b in active:
        ch = b ^ k_cand
        if not (0x20 <= ch <= 0x7E):
            return None
        if ch == 0x20:
            total += 0.16
        elif 97 <= ch <= 122:
            total += 0.04 + _ENGLISH_FREQ.get(chr(ch), 0.0)
        elif 65 <= ch <= 90:
            total += 0.02 + _ENGLISH_FREQ.get(chr(ch).lower(), 0.0) * 0.5
        elif chr(ch) in "0123456789_{}":
            total += 0.015
        elif chr(ch) in ".,!?'-:":
            total += 0.008
        else:
            total -= 0.15
    return total


def break_many_time_pad(
    ciphertexts: list[bytes],
    crib: bytes | None = None,
    flag_format: str | None = None,
) -> dict:
    """
    Recover keystream bytes from reused-nonce stream ciphertexts (Many-Time Pad).

    Uses statistical English/space column scoring across aligned ciphertext bytes
    plus optional known-plaintext crib placement.
    """
    if len(ciphertexts) < 2:
        return {
            "keystream_known_bytes": 0,
            "keystream_length": max((len(ct) for ct in ciphertexts), default=0),
            "plaintexts": ["?" * len(ct) for ct in ciphertexts],
            "flags": [],
        }

    max_len = max(len(ct) for ct in ciphertexts)
    keystream: list[int | None] = [None] * max_len

    for pos in range(max_len):
        active = [ct[pos] for ct in ciphertexts if pos < len(ct)]
        if len(active) < 2:
            continue

        best_k: int | None = None
        best_col_score = -float("inf")
        for k_cand in range(256):
            col_score = _score_column_key(active, k_cand)
            if col_score is not None and col_score > best_col_score:
                best_col_score = col_score
                best_k = k_cand

        if best_k is not None:
            keystream[pos] = best_k

    # Apply crib at position 0 of the ciphertext yielding the cleanest plaintexts across all messages.
    if crib:
        best_crib_key: list[int] | None = None
        best_crib_score = -1.0
        for ct in ciphertexts:
            if len(ct) < len(crib):
                continue
            cand_key = [ct[i] ^ crib[i] for i in range(len(crib))]
            decoded_slices: list[str] = []
            valid = True
            for other in ciphertexts:
                chars = []
                for i in range(min(len(other), len(cand_key))):
                    ch = other[i] ^ cand_key[i]
                    if not (0x20 <= ch <= 0x7E):
                        valid = False
                        break
                    chars.append(chr(ch))
                if not valid:
                    break
                decoded_slices.append("".join(chars))
            if valid and decoded_slices:
                avg_score = sum(score_output(s, flag_format=flag_format) for s in decoded_slices) / len(decoded_slices)
                if avg_score > best_crib_score:
                    best_crib_score = avg_score
                    best_crib_key = cand_key

        if best_crib_key is not None:
            for i, kbyte in enumerate(best_crib_key):
                keystream[i] = kbyte

    recovered_plaintexts: list[str] = []
    flags: list[str] = []
    for ct in ciphertexts:
        chars = []
        for pos, byte in enumerate(ct):
            k = keystream[pos]
            if k is None:
                chars.append("?")
            else:
                dec = byte ^ k
                chars.append(chr(dec) if 0x20 <= dec <= 0x7E else "?")
        text = "".join(chars)
        recovered_plaintexts.append(text)
        for flag in find_flags(text, flag_format=flag_format):
            if flag not in flags:
                flags.append(flag)

    return {
        "keystream_known_bytes": sum(1 for k in keystream if k is not None),
        "keystream_length": max_len,
        "plaintexts": recovered_plaintexts,
        "flags": flags,
    }
