"""Pure-Python Hash Length Extension Attack for MD5, SHA1, and SHA256."""

import math
import struct


def _md_padding(msg_len_bytes: int, big_endian_len: bool) -> bytes:
    bit_len = msg_len_bytes * 8
    pad_len = (56 - (msg_len_bytes + 1) % 64) % 64
    len_fmt = ">Q" if big_endian_len else "<Q"
    return b"\x80" + (b"\x00" * pad_len) + struct.pack(len_fmt, bit_len)


# --- MD5 Compression ---
_MD5_S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]
_MD5_K = [int(abs(math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]


def _rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _md5_compress(state: tuple[int, int, int, int], block: bytes) -> tuple[int, int, int, int]:
    a, b, c, d = state
    m = struct.unpack("<16I", block)
    for i in range(64):
        if i < 16:
            f = (b & c) | ((~b) & d)
            g = i
        elif i < 32:
            f = (d & b) | ((~d) & c)
            g = (5 * i + 1) % 16
        elif i < 48:
            f = b ^ c ^ d
            g = (3 * i + 5) % 16
        else:
            f = c ^ (b | (~d))
            g = (7 * i) % 16

        f = (f + a + _MD5_K[i] + m[g]) & 0xFFFFFFFF
        a, d, c, b = d, c, b, (b + _rotl32(f, _MD5_S[i])) & 0xFFFFFFFF

    return (
        (state[0] + a) & 0xFFFFFFFF,
        (state[1] + b) & 0xFFFFFFFF,
        (state[2] + c) & 0xFFFFFFFF,
        (state[3] + d) & 0xFFFFFFFF,
    )


# --- SHA1 Compression ---
def _sha1_compress(state: tuple[int, int, int, int, int], block: bytes) -> tuple[int, int, int, int, int]:
    w = list(struct.unpack(">16I", block))
    for i in range(16, 80):
        w.append(_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))

    a, b, c, d, e = state
    for i in range(80):
        if i < 20:
            f = (b & c) | ((~b) & d)
            k = 0x5A827999
        elif i < 40:
            f = b ^ c ^ d
            k = 0x6ED9EBA1
        elif i < 60:
            f = (b & c) | (b & d) | (c & d)
            k = 0x8F1BBCDC
        else:
            f = b ^ c ^ d
            k = 0xCA62C1D6

        temp = (_rotl32(a, 5) + f + e + k + w[i]) & 0xFFFFFFFF
        e, d, c, b, a = d, c, _rotl32(b, 30), a, temp

    return (
        (state[0] + a) & 0xFFFFFFFF,
        (state[1] + b) & 0xFFFFFFFF,
        (state[2] + c) & 0xFFFFFFFF,
        (state[3] + d) & 0xFFFFFFFF,
        (state[4] + e) & 0xFFFFFFFF,
    )


# --- SHA256 Compression ---
_SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


def _sha256_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + S1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
        S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & 0xFFFFFFFF

        h, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF

    return tuple((s + v) & 0xFFFFFFFF for s, v in zip(state, (a, b, c, d, e, f, g, h)))


def hash_length_extend(
    algorithm: str,
    original_sig_hex: str,
    original_data: bytes,
    append_data: bytes,
    key_length: int,
) -> dict:
    """
    Perform a Hash Length Extension attack for MD5, SHA1, or SHA256.

    Returns dict with `forged_signature` (hex) and `forged_data` (bytes).
    """
    algo = algorithm.lower().strip()
    sig_bytes = bytes.fromhex(original_sig_hex.strip())
    if key_length < 0:
        raise ValueError("key_length cannot be negative.")

    if algo == "md5":
        if len(sig_bytes) != 16:
            raise ValueError("MD5 signature must be 16 bytes (32 hex chars).")
        big_endian = False
        state = struct.unpack("<4I", sig_bytes)
        compress = _md5_compress
        out_fmt = "<4I"
    elif algo == "sha1":
        if len(sig_bytes) != 20:
            raise ValueError("SHA1 signature must be 20 bytes (40 hex chars).")
        big_endian = True
        state = struct.unpack(">5I", sig_bytes)
        compress = _sha1_compress
        out_fmt = ">5I"
    elif algo == "sha256":
        if len(sig_bytes) != 32:
            raise ValueError("SHA256 signature must be 32 bytes (64 hex chars).")
        big_endian = True
        state = struct.unpack(">8I", sig_bytes)
        compress = _sha256_compress
        out_fmt = ">8I"
    else:
        raise ValueError(f"Unsupported algorithm for length extension: {algorithm}")

    glue_pad = _md_padding(key_length + len(original_data), big_endian_len=big_endian)
    forged_data = original_data + glue_pad + append_data
    total_len = key_length + len(forged_data)
    final_padded_append = append_data + _md_padding(total_len, big_endian_len=big_endian)

    for idx in range(0, len(final_padded_append), 64):
        state = compress(state, final_padded_append[idx:idx + 64])

    forged_sig = struct.pack(out_fmt, *state).hex()
    return {
        "algorithm": algo.upper(),
        "forged_signature": forged_sig,
        "forged_data": forged_data,
        "forged_data_hex": forged_data.hex(),
        "key_length": key_length,
    }
