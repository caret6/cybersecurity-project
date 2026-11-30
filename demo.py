"""
demo.py
Interactive 5-part live presentation driver for CSCE 377 Hashing Project.

Usage:
  python3 demo.py               # Interactive step-by-step mode (Enter to advance)
  python3 demo.py --part 3     # Run only Part 3
  python3 demo.py --seed 42     # Set deterministic seed for reproducible live timing
"""

import argparse
import hashlib
import math
import random
import statistics
import time

from attacks import (
    birthday_collision_attack,
    first_preimage_attack,
    floyd_collision_attack,
    second_preimage_attack,
)
from naive_hash import (
    bit_diff_visual,
    format_bits,
    format_hex,
    hamming_distance,
    make_hash_fn,
    naive_hash,
)


def banner(title: str) -> None:
    line = "=" * 74
    print(f"\n{line}\n  {title}\n{line}")


def format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024**2:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024**2):.2f} MB"


def format_duration(seconds: float) -> str:
    if seconds < 1e-3:
        return f"{seconds * 1e6:.1f} us"
    if seconds < 1:
        return f"{seconds * 1e3:.1f} ms"
    if seconds < 60:
        return f"{seconds:.2f} sec"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    years = seconds / (365.25 * 86400)
    if years < 1e6:
        return f"{years:,.1f} years"
    return f"{years:.2e} years"


def part_1_naive_walkthrough(bits: int = 32) -> None:
    banner(f"PART 1: Naive Hash Properties ({bits}-bit)")

    # 1. Determinism & Fixed Output Length
    short_msg = b"Hi"
    long_msg = b"Hash functions map arbitrary input lengths to a fixed-size digest."

    h_short_1 = naive_hash(short_msg, bits)
    h_short_2 = naive_hash(short_msg, bits)
    h_long_1 = naive_hash(long_msg, bits)
    h_long_2 = naive_hash(long_msg, bits)

    print("[1] Determinism & Fixed-Length Output:")
    print(f"    Input 1 ({len(short_msg)} bytes): {short_msg.decode()!r}")
    print(f"      Hash 1 -> 0x{format_hex(h_short_1, bits)}")
    print(f"      Hash 2 -> 0x{format_hex(h_short_2, bits)}")
    print(f"      Hash 1 == Hash 2: {h_short_1 == h_short_2}")
    print()
    print(f"    Input 2 ({len(long_msg)} bytes): {long_msg.decode()!r}")
    print(f"      Hash 1  -> 0x{format_hex(h_long_1, bits)}")
    print(f"      Hash 2  -> 0x{format_hex(h_long_2, bits)}")
    print(f"      Hash 1 == Hash 2: {h_long_1 == h_long_2}")

    input("\n>> Press Enter to continue...")

    # 2. Single-bit input flip comparison (Naive vs SHA-256 truncated)
    msg_a = b"password0"
    msg_b = b"password1"

    na = naive_hash(msg_a, bits)
    nb = naive_hash(msg_b, bits)
    naive_flips = hamming_distance(na, nb)

    sha_256 = make_hash_fn("sha256", bits)
    sa = sha_256(msg_a)
    sb = sha_256(msg_b)
    sha_flips = hamming_distance(sa, sb)

    print("\n[2] Single-Bit Flip Test ('password0' vs 'password1'):")
    print(f"    Naive ({bits}-bit):")
    print(f"      h('password0') = {format_bits(na, bits)}  (0x{format_hex(na, bits)})")
    print(f"      h('password1') = {format_bits(nb, bits)}  (0x{format_hex(nb, bits)})")
    print(
        f"      Bit diffs      = {bit_diff_visual(na, nb, bits)}  -> {naive_flips}/{bits} bits ({100 * naive_flips / bits:.1f}%)"
    )

    print(f"\n    SHA-256 (top {bits} bits):")
    print(f"      h('password0') = {format_bits(sa, bits)}  (0x{format_hex(sa, bits)})")
    print(f"      h('password1') = {format_bits(sb, bits)}  (0x{format_hex(sb, bits)})")
    print(
        f"      Bit diffs      = {bit_diff_visual(sa, sb, bits)}  -> {sha_flips}/{bits} bits ({100 * sha_flips / bits:.1f}%)"
    )


def part_2_preimage_attacks(bits: int = 18, seed: int = 42) -> None:
    banner(
        f"PART 2: Breaking First & Second Pre-Image Resistance ({bits}-bit Naive Hash)"
    )

    hash_fn = make_hash_fn("naive", bits)

    # First Pre-Image Attack: attacker only sees the digest
    secret_msg = b"admin_secret_2026"
    target_digest = hash_fn(secret_msg)
    print("[1] First Pre-Image Attack")
    print(f"    Target digest observed : 0x{format_hex(target_digest, bits)}")

    res1 = first_preimage_attack(
        hash_fn, target_digest, bits, algorithm="naive", start_nonce=seed * 1000
    )
    print(
        f"    Generated pre-image    : {res1.input1.decode()!r} -> 0x{format_hex(hash_fn(res1.input1), bits)}"
    )
    print(
        f"    Evaluations & Time     : {res1.evaluations:,} hashes in {res1.elapsed_sec:.3f} s"
    )

    input("\n>> Press Enter to continue...")

    # Second Pre-Image Attack: attacker knows legitimate message and forges a replacement
    legit_msg = b"Pay Alice $10"
    legit_digest = hash_fn(legit_msg)
    print("\n[2] Second Pre-Image Attack:")
    print(
        f"    Original message       : {legit_msg.decode()!r} -> 0x{format_hex(legit_digest, bits)}"
    )

    res2 = second_preimage_attack(
        hash_fn,
        legit_msg,
        bits,
        algorithm="naive",
        prefix=b"Pay Eve $9999 #",
        start_nonce=seed * 1000,
    )
    print(
        f"    Forged message         : {res2.input2.decode()!r} -> 0x{format_hex(hash_fn(res2.input2), bits)}"
    )
    print(f"    Distinct inputs?       : {res2.input1 != res2.input2}")
    print(
        f"    Evaluations & Time     : {res2.evaluations:,} hashes in {res2.elapsed_sec:.3f} s"
    )


def part_3_collision_attacks(bits: int = 26, seed: int = 42) -> None:
    banner(f"PART 3: Collision Attacks (Birthday & Floyd's) ({bits}-bit Naive Hash)")

    hash_fn = make_hash_fn("naive", bits)

    print("Running Birthday Attack (hash table)...")
    b_res = birthday_collision_attack(hash_fn, bits, algorithm="naive", seed=seed)

    print("Running Floyd's Cycle-Finding (Tortoise & Hare)...")
    f_res = floyd_collision_attack(hash_fn, bits, algorithm="naive", seed=seed)

    print("\n--- Side-by-Side Comparison ---")
    header = (
        f"{'Metric':<24} | {'Birthday (Hash Table)':<24} | {'Floyd Cycle-Finding':<24}"
    )
    print(header)
    print("-" * len(header))
    print(f"{'Time Complexity':<24} | {'O(2^(n/2))':<24} | {'O(2^(n/2))':<24}")
    print(f"{'Space Complexity':<24} | {'O(2^(n/2))':<24} | {'O(1)':<24}")
    print(
        f"{'Hash Evaluations':<24} | {b_res.evaluations:<24,} | {f_res.evaluations:<24,}"
    )
    print(
        f"{'Elapsed Time':<24} | {format_duration(b_res.elapsed_sec):<24} | {format_duration(f_res.elapsed_sec):<24}"
    )
    print(
        f"{'Peak RAM Used':<24} | {format_bytes(b_res.peak_memory_bytes):<24} | {format_bytes(f_res.peak_memory_bytes):<24}"
    )

    print("\nVerified Colliding Pairs:")
    print("  Birthday:")
    print(f"    {b_res.input1.decode()!r} -> 0x{format_hex(b_res.digest, bits)}")
    print(f"    {b_res.input2.decode()!r} -> 0x{format_hex(b_res.digest, bits)}")
    print("  Floyd's:")
    print(f"    {f_res.input1.decode()!r} -> 0x{format_hex(f_res.digest, bits)}")
    print(f"    {f_res.input2.decode()!r} -> 0x{format_hex(f_res.digest, bits)}")


def measure_avalanche(
    algorithm: str, bits: int, samples: int = 500, seed: int = 42
) -> tuple[float, float]:
    rng = random.Random(seed)
    hash_fn = make_hash_fn(algorithm, bits)
    percentages = []
    for _ in range(samples):
        data = bytearray(rng.getrandbits(8) for _ in range(8))
        h1 = hash_fn(bytes(data))
        # Flip one random bit in the 8-byte input
        byte_idx = rng.randrange(len(data))
        bit_idx = rng.randrange(8)
        data[byte_idx] ^= 1 << bit_idx
        h2 = hash_fn(bytes(data))
        percentages.append(100.0 * hamming_distance(h1, h2) / bits)
    return statistics.mean(percentages), statistics.stdev(percentages)


def part_4_standard_comparison(
    speed_iters: int = 100_000, trunc_bits: int = 20, seed: int = 42
) -> None:
    banner("PART 4: Naive vs. MD5, SHA-1, and SHA-256")

    payload = b"CSCE377_benchmark_payload_2026"
    algos = [
        ("Naive (Python)", "naive", 24),
        ("MD5 (hashlib)", "md5", 128),
        ("SHA-1 (hashlib)", "sha1", 160),
        ("SHA-256 (hashlib)", "sha256", 256),
    ]

    rates: dict[str, float] = {}
    print(
        f"[1] Throughput ({speed_iters:,} hashes) & Avalanche Effect (500 x 1-bit flip pair):\n"
    )
    hdr = f"{'Algorithm':<20} | {'Full Bits':<9} | {'Hashes / sec':<14} | {'Avg Latency':<12} | {'Avalanche (Mean +/- SD)'}"
    print(hdr)
    print("-" * len(hdr))

    for label, key, full_bits in algos:
        t0 = time.perf_counter()
        if key == "naive":
            for _ in range(speed_iters):
                naive_hash(payload, 24)
        else:
            constructor = getattr(hashlib, key)
            for _ in range(speed_iters):
                constructor(payload).digest()
        dt = time.perf_counter() - t0
        rate = speed_iters / dt
        rates[key] = rate
        latency_us = (dt / speed_iters) * 1e6

        # Measure avalanche on matching 24-bit width for a fair apples-to-apples check
        mean_av, sd_av = measure_avalanche(key, bits=24, samples=500, seed=seed)
        print(
            f"{label:<20} | {full_bits:<9} | {rate:>14,.0f} | {latency_us:>9.2f} us | {mean_av:5.1f}% +/- {sd_av:4.1f}%"
        )

    input("\n>> Press Enter to continue...")

    # Truncated SHA-256 live attacks (1st pre-image, 2nd pre-image, and Floyd's collision)
    print(f"\n[2] Live Attacks on Truncated ({trunc_bits}-bit) SHA-256\n")
    sha_trunc_fn = make_hash_fn("sha256", trunc_bits)

    secret_target = sha_trunc_fn(b"sha256_secret_2026")
    p1_res = first_preimage_attack(
        sha_trunc_fn,
        secret_target,
        trunc_bits,
        algorithm="sha256",
        start_nonce=seed * 1000,
    )

    legit_msg = b"Pay Alice $10"
    p2_res = second_preimage_attack(
        sha_trunc_fn,
        legit_msg,
        trunc_bits,
        algorithm="sha256",
        prefix=b"Pay Eve $9999 #",
        start_nonce=seed * 1000,
    )

    col_res = floyd_collision_attack(
        sha_trunc_fn, trunc_bits, algorithm="sha256", seed=seed
    )

    atk_hdr = (
        f"{'Attack':<22} | {'Complexity':<10} | {'Evaluations':>12} | "
        f"{'Time':>10} | {'Digest':<10}"
    )
    print(atk_hdr)
    print("-" * len(atk_hdr))

    rows = [
        ("1st Pre-Image", "O(2^n)", p1_res),
        ("2nd Pre-Image", "O(2^n)", p2_res),
        ("Floyd's Collision", "O(2^(n/2))", col_res),
    ]
    for label, complexity, res in rows:
        digest_str = f"0x{format_hex(res.digest, trunc_bits)}"
        print(
            f"{label:<22} | {complexity:<10} | {res.evaluations:>12,} | "
            f"{format_duration(res.elapsed_sec):>10} | {digest_str:<10}"
        )

    print("\nVerified Outputs:")
    print(
        f"  1st Pre-Image : {p1_res.input1.decode()!r} -> 0x{format_hex(p1_res.digest, trunc_bits)}"
    )
    print(
        f"  2nd Pre-Image : {p2_res.input1.decode()!r} vs {p2_res.input2.decode()!r} -> 0x{format_hex(p2_res.digest, trunc_bits)}"
    )
    print(
        f"  Collision     : {col_res.input1.decode()!r} vs {col_res.input2.decode()!r} -> 0x{format_hex(col_res.digest, trunc_bits)}"
    )

    input("\n>> Press Enter to continue...")

    # Extrapolation to full digest sizes on this machine's single-core rate
    print(
        "\n[3] Extrapolated Brute-Force Time at Full Bit-Width (This CPU, Single Thread):"
    )
    ext_hdr = f"{'Algorithm':<10} | {'Bits':<5} | {'1st Pre-Image (2^n)':<24} | {'Birthday Collision (sqrt(pi/2) * 2^(n/2))'}"
    print(ext_hdr)
    print("-" * len(ext_hdr))
    for key, full_bits in [("md5", 128), ("sha1", 160), ("sha256", 256)]:
        r = rates[key]
        preimage_sec = (2**full_bits) / r
        collision_sec = (math.sqrt(math.pi / 2) * (2 ** (full_bits / 2))) / r
        print(
            f"{key.upper():<10} | {full_bits:<5} | {format_duration(preimage_sec):<24} | {format_duration(collision_sec)}"
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--part", type=int, choices=[1, 2, 3, 4, 5])
    args = parser.parse_args()

    parts = {
        1: lambda: part_1_naive_walkthrough(),
        2: lambda: part_2_preimage_attacks(),
        3: lambda: part_3_collision_attacks(),
        4: lambda: part_4_standard_comparison(),
    }

    if args.part:
        parts[args.part]()
        return

    for idx in range(1, 5):
        parts[idx]()
        if idx < 4:
            input("\n>> Press Enter to continue...")


if __name__ == "__main__":
    main()
