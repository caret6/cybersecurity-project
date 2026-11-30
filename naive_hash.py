"""
naive_hash.py
Custom naive hash function with configurable bit-width, plus truncated
wrappers around Python's standard hashlib (MD5, SHA-1, SHA-256) for
controlled comparisons.
"""

import hashlib
from collections.abc import Callable


def naive_hash(data: bytes, bits: int = 24) -> int:
    """
    Compute a simple, non-cryptographic hash truncated to `bits` (1..32).

    Intentional structural weakness:
    - Multiplication by 65599 only carries bits leftward (no right-shift or
      rotation), causing weak diffusion (poor avalanche effect), especially
      on trailing bytes and high-order bit flips.
    """
    if not (1 <= bits <= 32):
        raise ValueError("bits must be between 1 and 32 for naive_hash")

    state = 0x5A5A5A5A  # Fixed 32-bit initial state (IV)

    for byte in data:
        # Mix each input byte into state and constrain to 32 bits
        state = ((state ^ byte) * 31) & 0xFFFFFFFF

    # Compress output space down to the requested bit-width
    mask = (1 << bits) - 1
    return state & mask


def truncated_hashlib(algorithm: str, data: bytes, bits: int = 24) -> int:
    """
    Compute a standard cryptographic hash (md5, sha1, sha256) and return
    its most-significant `bits` bits as an integer.
    """
    digest_bytes = hashlib.new(algorithm, data).digest()
    total_bits = len(digest_bytes) * 8
    if not (1 <= bits <= total_bits):
        raise ValueError(f"bits must be between 1 and {total_bits} for {algorithm}")

    full_int = int.from_bytes(digest_bytes, byteorder="big")
    return full_int >> (total_bits - bits)


def make_hash_fn(algorithm: str, bits: int = 24) -> Callable[[bytes], int]:
    """Return a uniform (bytes -> int) hash function for any supported algorithm."""
    algo = algorithm.lower()
    if algo == "naive":
        return lambda data: naive_hash(data, bits)
    if algo in ("md5", "sha1", "sha256"):
        return lambda data: truncated_hashlib(algo, data, bits)
    raise ValueError(f"Unsupported algorithm: {algorithm}")


def format_bits(value: int, bits: int) -> str:
    """Format an integer digest as a zero-padded binary string."""
    return f"{value:0{bits}b}"


def format_hex(value: int, bits: int) -> str:
    """Format an integer digest as a zero-padded hex string."""
    hex_chars = (bits + 3) // 4
    return f"{value:0{hex_chars}x}"


def hamming_distance(a: int, b: int) -> int:
    """Count the number of differing bits between two integer digests."""
    return (a ^ b).bit_count()


def bit_diff_visual(a: int, b: int, bits: int) -> str:
    """Return a visual marker string ('^' where bits differ, '.' where equal)."""
    bin_a = format_bits(a, bits)
    bin_b = format_bits(b, bits)
    return "".join("^" if ca != cb else "." for ca, cb in zip(bin_a, bin_b))
