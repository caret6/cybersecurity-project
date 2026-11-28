"""
attacks.py
From-scratch implementations of generic hash attacks:
  1. First pre-image brute-force attack   - O(2^n) time, O(1) memory
  2. Second pre-image brute-force attack  - O(2^n) time, O(1) memory
  3. Birthday (hash-table) collision      - O(2^(n/2)) time, O(2^(n/2)) memory
  4. Floyd's Cycle-Finding collision      - O(2^(n/2)) time, O(1) memory
"""

import time
import tracemalloc
from collections.abc import Callable
from dataclasses import dataclass


@dataclass
class AttackResult:
    attack_type: str
    algorithm: str
    bits: int
    found: bool
    input1: bytes | None
    input2: bytes | None
    digest: int | None
    evaluations: int
    elapsed_sec: float
    peak_memory_bytes: int


def _reset_tracemalloc() -> None:
    if tracemalloc.is_tracing():
        tracemalloc.stop()
    tracemalloc.start()


def first_preimage_attack(
    hash_fn: Callable[[bytes], int],
    target_digest: int,
    bits: int,
    algorithm: str = "naive",
    prefix: bytes = b"guess_",
    start_nonce: int = 0,
    max_attempts: int | None = None,
) -> AttackResult:
    """
    Given only a target digest H, find any input x such that h(x) == H.
    Expected evaluations: ~2^(n-1) average, 2^n worst-case (for unique mapping).
    """
    _reset_tracemalloc()
    start_time = time.perf_counter()

    nonce = start_nonce
    evaluations = 0
    found_input: bytes | None = None

    while max_attempts is None or evaluations < max_attempts:
        candidate = prefix + str(nonce).encode("ascii")
        evaluations += 1
        if hash_fn(candidate) == target_digest:
            found_input = candidate
            break
        nonce += 1

    elapsed = time.perf_counter() - start_time
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return AttackResult(
        attack_type="First Pre-Image",
        algorithm=algorithm,
        bits=bits,
        found=found_input is not None,
        input1=found_input,
        input2=None,
        digest=target_digest if found_input is not None else None,
        evaluations=evaluations,
        elapsed_sec=elapsed,
        peak_memory_bytes=peak_mem,
    )


def second_preimage_attack(
    hash_fn: Callable[[bytes], int],
    original_message: bytes,
    bits: int,
    algorithm: str = "naive",
    prefix: bytes = b"forged_",
    start_nonce: int = 0,
    max_attempts: int | None = None,
) -> AttackResult:
    """
    Given a known message x1, find a distinct message x2 != x1 with h(x2) == h(x1).
    """
    target_digest = hash_fn(original_message)

    _reset_tracemalloc()
    start_time = time.perf_counter()

    nonce = start_nonce
    evaluations = 0
    forged_input: bytes | None = None

    while max_attempts is None or evaluations < max_attempts:
        candidate = prefix + str(nonce).encode("ascii")
        if candidate == original_message:
            nonce += 1
            continue
        evaluations += 1
        if hash_fn(candidate) == target_digest:
            forged_input = candidate
            break
        nonce += 1

    elapsed = time.perf_counter() - start_time
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return AttackResult(
        attack_type="Second Pre-Image",
        algorithm=algorithm,
        bits=bits,
        found=forged_input is not None,
        input1=original_message,
        input2=forged_input,
        digest=target_digest if forged_input is not None else None,
        evaluations=evaluations,
        elapsed_sec=elapsed,
        peak_memory_bytes=peak_mem,
    )


def birthday_collision_attack(
    hash_fn: Callable[[bytes], int],
    bits: int,
    algorithm: str = "naive",
    seed: int = 0,
) -> AttackResult:
    """
    Find any pair (x1, x2) with x1 != x2 and h(x1) == h(x2) using a hash table.
    Time: O(2^(n/2)), Memory: O(2^(n/2)).
    """
    _reset_tracemalloc()
    start_time = time.perf_counter()

    seen: dict[int, bytes] = {}
    evaluations = 0
    counter = 0
    prefix = f"b{seed}_".encode("ascii")

    while True:
        candidate = prefix + str(counter).encode("ascii")
        digest = hash_fn(candidate)
        evaluations += 1

        if digest in seen and seen[digest] != candidate:
            elapsed = time.perf_counter() - start_time
            _, peak_mem = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return AttackResult(
                attack_type="Birthday (Hash Table)",
                algorithm=algorithm,
                bits=bits,
                found=True,
                input1=seen[digest],
                input2=candidate,
                digest=digest,
                evaluations=evaluations,
                elapsed_sec=elapsed,
                peak_memory_bytes=peak_mem,
            )

        seen[digest] = candidate
        counter += 1


def floyd_collision_attack(
    hash_fn: Callable[[bytes], int],
    bits: int,
    algorithm: str = "naive",
    seed: int = 0,
) -> AttackResult:
    """
    Find a collision (x1 != x2, h(x1) == h(x2)) using Floyd's Cycle-Finding
    (Tortoise and Hare) algorithm in O(1) memory.

    Chaining rule:
      - Start at x0 = b"seed_<seed>" (guaranteed outside the 'node_' image space).
      - Step function f(x) = b"node_<hex(h(x))>" (injective encoding of digest).
      - When two distinct inputs map to the same next state, their digests match.
    """
    hex_width = (bits + 3) // 4
    evaluations = 0

    def step(msg: bytes) -> bytes:
        nonlocal evaluations
        evaluations += 1
        d = hash_fn(msg)
        return f"node_{d:0{hex_width}x}".encode("ascii")

    _reset_tracemalloc()
    start_time = time.perf_counter()

    x0 = f"seed_{seed}".encode("ascii")

    # Stage 1: Advance tortoise (1 step) and hare (2 steps) until they meet in the cycle
    tortoise = step(x0)
    hare = step(step(x0))
    while tortoise != hare:
        tortoise = step(tortoise)
        hare = step(step(hare))

    # Stage 2: Reset tortoise to x0 and advance both 1 step at a time to locate
    # the exact two distinct predecessors of the cycle entry point.
    tortoise = x0
    next_t = step(tortoise)
    next_h = step(hare)
    while next_t != next_h:
        tortoise = next_t
        hare = next_h
        next_t = step(tortoise)
        next_h = step(hare)

    elapsed = time.perf_counter() - start_time
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    collision_digest = hash_fn(tortoise)
    assert tortoise != hare and collision_digest == hash_fn(hare), (
        "Floyd verification failed"
    )

    return AttackResult(
        attack_type="Floyd's Cycle-Finding",
        algorithm=algorithm,
        bits=bits,
        found=True,
        input1=tortoise,
        input2=hare,
        digest=collision_digest,
        evaluations=evaluations,
        elapsed_sec=elapsed,
        peak_memory_bytes=peak_mem,
    )
