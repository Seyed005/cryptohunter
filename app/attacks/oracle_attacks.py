"""Interactive cryptographic oracle attacks: CBC Padding Oracle, ECB Byte-at-a-Time, RSA LSB Oracle."""

from fractions import Fraction
import socket
from typing import Callable

from app.attacks.rsa_attacks import int_to_text
from app.flagfinder.flag_finder import find_flags


class TcpLineClient:
    """Minimal TCP socket client for interactive CTF crypto services."""

    def __init__(self, host: str, port: int, timeout: float = 5.0) -> None:
        if not host:
            raise ValueError("Host cannot be empty.")
        if not (1 <= port <= 65535):
            raise ValueError("Port must be in 1..65535.")
        if timeout <= 0:
            raise ValueError("Timeout must be positive.")
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: socket.socket | None = None

    def __enter__(self) -> "TcpLineClient":
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def send_line(self, data: str | bytes) -> None:
        if self._sock is None:
            raise RuntimeError("Socket is not connected.")
        payload = data.encode("utf-8") if isinstance(data, str) else data
        if not payload.endswith(b"\n"):
            payload += b"\n"
        self._sock.sendall(payload)

    def recv_until(self, marker: bytes = b"\n", max_bytes: int = 65536) -> bytes:
        if self._sock is None:
            raise RuntimeError("Socket is not connected.")
        if max_bytes < 1:
            raise ValueError("max_bytes must be at least 1.")
        buf = bytearray()
        while len(buf) < max_bytes:
            chunk = self._sock.recv(1024)
            if not chunk:
                break
            buf.extend(chunk)
            if marker in buf:
                break
        return bytes(buf)


def cbc_padding_oracle(
    ciphertext: bytes,
    iv: bytes,
    oracle_fn: Callable[[bytes, bytes], bool],
    block_size: int = 16,
    unpad: bool = True,
) -> bytes:
    """
    Decrypt AES-CBC ciphertext using a padding oracle `oracle_fn(test_iv, block) -> bool`.
    """
    if len(ciphertext) == 0 or len(ciphertext) % block_size != 0:
        raise ValueError("Ciphertext length must be a non-zero multiple of block_size.")
    if len(iv) != block_size:
        raise ValueError("IV length must equal block_size.")

    blocks = [iv] + [
        ciphertext[i:i + block_size]
        for i in range(0, len(ciphertext), block_size)
    ]
    recovered = bytearray()

    for block_idx in range(1, len(blocks)):
        prev_block = blocks[block_idx - 1]
        cur_block = blocks[block_idx]
        intermediate = bytearray(block_size)
        plain_block = bytearray(block_size)

        for pad_len in range(1, block_size + 1):
            pos = block_size - pad_len
            prefix = bytearray(prev_block[:pos])
            suffix = bytes(intermediate[j] ^ pad_len for j in range(pos + 1, block_size))

            found = False
            for guess in range(256):
                test_iv = bytes(prefix) + bytes([guess]) + suffix
                if not oracle_fn(test_iv, cur_block):
                    continue

                # Disambiguate pad_len=1 false positive caused by natural '\x02\x02' ending.
                if pad_len == 1 and pos > 0:
                    alt_iv = bytearray(test_iv)
                    alt_iv[pos - 1] ^= 1
                    if not oracle_fn(bytes(alt_iv), cur_block):
                        continue

                inter_byte = guess ^ pad_len
                intermediate[pos] = inter_byte
                plain_block[pos] = inter_byte ^ prev_block[pos]
                found = True
                break

            if not found:
                raise ValueError(f"Padding oracle failed at block {block_idx}, byte {pos}.")

        recovered.extend(plain_block)

    result = bytes(recovered)
    if unpad and result:
        pad_val = result[-1]
        if 1 <= pad_val <= block_size and result.endswith(bytes([pad_val]) * pad_val):
            return result[:-pad_val]
    return result


def ecb_byte_at_a_time(
    oracle_fn: Callable[[bytes], bytes],
    block_size: int = 16,
    max_secret_len: int = 256,
) -> bytes:
    """
    Recover an unknown appended secret from an AES-ECB chosen-prefix oracle:
    `oracle_fn(chosen_prefix) -> ECB_encrypt(chosen_prefix || secret)`.
    """
    if block_size < 1 or max_secret_len < 1:
        raise ValueError("block_size and max_secret_len must be at least 1.")
    base_len = len(oracle_fn(b""))
    if base_len == 0 or base_len % block_size != 0:
        raise ValueError("Oracle output length must be a non-zero multiple of block_size.")
    secret_len = base_len
    for extra in range(1, block_size + 1):
        new_len = len(oracle_fn(b"A" * extra))
        if new_len > base_len:
            secret_len = base_len - extra
            break

    secret_len = min(secret_len, max_secret_len)
    recovered = bytearray()

    for idx in range(secret_len):
        block_index = idx // block_size
        pad_len = block_size - 1 - (idx % block_size)
        prefix = b"A" * pad_len
        target_ct = oracle_fn(prefix)
        start = block_index * block_size
        target_block = target_ct[start:start + block_size]

        probe_prefix = (prefix + bytes(recovered))[-(block_size - 1):]
        matched = False
        for byte_val in range(256):
            cand_ct = oracle_fn(probe_prefix + bytes([byte_val]))
            if cand_ct[:block_size] == target_block:
                recovered.append(byte_val)
                matched = True
                break

        if not matched:
            break

    return bytes(recovered)


def rsa_lsb_oracle(
    n: int,
    e: int,
    c: int,
    parity_oracle_fn: Callable[[int], int],
    flag_format: str | None = None,
) -> dict:
    """
    Recover RSA plaintext using an LSB parity oracle `parity_oracle_fn(c_prime) -> (m' % 2)`.

    Uses exact Fraction interval bounds to avoid floating-point loss on large moduli.
    """
    if n <= 2 or e < 1 or c < 0 or c >= n:
        raise ValueError("Invalid RSA LSB oracle parameters (require n > 2, e >= 1, 0 <= c < n).")
    lo = Fraction(0)
    hi = Fraction(n)
    c_cur = c % n
    mult = pow(2, e, n)

    for _ in range(n.bit_length()):
        c_cur = (c_cur * mult) % n
        bit = parity_oracle_fn(c_cur) & 1
        mid = (lo + hi) / 2
        if bit == 1:
            lo = mid
        else:
            hi = mid

    # Check floor/ceil around converged interval.
    base_m = int(hi)
    for offset in range(-2, 3):
        cand = base_m + offset
        if 0 <= cand < n and pow(cand, e, n) == c % n:
            text = int_to_text(cand)
            return {
                "solved": True,
                "attack": "rsa_lsb_oracle",
                "m": cand,
                "plaintext": text,
                "flags": find_flags(text, flag_format=flag_format) if text else [],
            }

    return {"solved": False, "attack": "rsa_lsb_oracle", "estimate": base_m}
