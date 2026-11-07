"""
Module 4b: Low-Entropy Key Recovery Exploit
Demonstrates how deriving an AES-256 key by hashing an unverified 20-bit integer seed
with SHA-256 allows an attacker enumerating all 2^20 seeds to recover the key in seconds,
whereas a gated, HKDF-conditioned key from passing sources resists the same attack.
"""

import hashlib
import os
import secrets
import time
from typing import Any, Callable, Dict, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEARCH_SPACE = 1 << 20  # 2^20 = 1,048,576 candidate seeds
PROGRESS_STEP = 1 << 14  # report progress every 16,384 candidates


def derive_weak_sha256_key(seed: int) -> bytes:
    """Hashes a 20-bit integer seed directly with SHA-256 to form a 32-byte AES-256 key."""
    seed_bytes = (seed & 0xFFFFF).to_bytes(4, "big")
    return hashlib.sha256(seed_bytes).digest()


def run_low_entropy_exploit(
    conditioned_aes_key: Optional[bytes] = None,
    sample_message: bytes = b"CONFIDENTIAL: Transfer $50,000 to Account #98412",
    weak_seed: Optional[int] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
) -> Dict[str, Any]:
    """
    1. Picks a 20-bit integer seed (or uses weak_seed) and derives an AES-256 key via SHA-256
       without any entropy check.
    2. Encrypts sample_message with AES-GCM using that weak key.
    3. Attacker enumerates all 2^20 candidate seeds, derives each SHA-256 candidate key,
       and recovers the key and plaintext in seconds.
    4. Repeats the exact same 2^20 enumeration against a gated, HKDF-conditioned key
       and shows that key recovery fails.

    progress_cb(phase, done, total) is optional (used by the desktop GUI progress bar);
    phase is "weak" or "strong". The attack logic itself is unchanged.
    """
    if weak_seed is None:
        # Choose a random 20-bit seed in upper half so enumeration performs a realistic walk
        weak_seed = secrets.randbelow(SEARCH_SPACE // 2) + (SEARCH_SPACE // 3)
    else:
        weak_seed = weak_seed & 0xFFFFF

    weak_key = derive_weak_sha256_key(weak_seed)
    weak_nonce = os.urandom(12)
    weak_ciphertext = AESGCM(weak_key).encrypt(weak_nonce, sample_message, None)

    # Phase 1: Attacker brute-forces the 20-bit weak seed space [0, 2^20)
    t0 = time.perf_counter()
    recovered_seed: Optional[int] = None
    recovered_key: Optional[bytes] = None
    recovered_plaintext: Optional[str] = None
    weak_attempts = 0

    sha256 = hashlib.sha256
    for candidate in range(SEARCH_SPACE):
        weak_attempts += 1
        if progress_cb is not None and candidate % PROGRESS_STEP == 0:
            progress_cb("weak", candidate, SEARCH_SPACE)
        cand_key = sha256(candidate.to_bytes(4, "big")).digest()
        if cand_key == weak_key:
            dec = AESGCM(cand_key).decrypt(weak_nonce, weak_ciphertext, None)
            recovered_seed = candidate
            recovered_key = cand_key
            recovered_plaintext = dec.decode("utf-8", errors="replace")
            break

    weak_elapsed = time.perf_counter() - t0
    if progress_cb is not None:
        progress_cb("weak", SEARCH_SPACE, SEARCH_SPACE)

    # Phase 2: Repeat the same 2^20 enumeration against the gated HKDF-conditioned key
    if conditioned_aes_key is None:
        conditioned_aes_key = os.urandom(32)

    strong_nonce = os.urandom(12)
    strong_ciphertext = AESGCM(conditioned_aes_key).encrypt(strong_nonce, sample_message, None)

    t1 = time.perf_counter()
    strong_recovered = False
    strong_attempts = 0

    for candidate in range(SEARCH_SPACE):
        strong_attempts += 1
        if progress_cb is not None and candidate % PROGRESS_STEP == 0:
            progress_cb("strong", candidate, SEARCH_SPACE)
        cand_key = sha256(candidate.to_bytes(4, "big")).digest()
        if cand_key == conditioned_aes_key:
            strong_recovered = True
            break

    strong_elapsed = time.perf_counter() - t1
    if progress_cb is not None:
        progress_cb("strong", SEARCH_SPACE, SEARCH_SPACE)

    return {
        "search_space": SEARCH_SPACE,
        "sample_message": sample_message.decode("utf-8", errors="replace"),
        "weak_seed": weak_seed,
        "weak_key_hex": weak_key.hex(),
        "weak_ciphertext_hex": weak_ciphertext.hex(),
        "weak_compromised": recovered_key is not None,
        "weak_recovered_seed": recovered_seed,
        "weak_recovered_key_hex": recovered_key.hex() if recovered_key else None,
        "weak_recovered_plaintext": recovered_plaintext,
        "weak_attempts": weak_attempts,
        "weak_elapsed_sec": weak_elapsed,
        "strong_key_hex": conditioned_aes_key.hex(),
        "strong_ciphertext_hex": strong_ciphertext.hex(),
        "strong_compromised": strong_recovered,
        "strong_attempts": strong_attempts,
        "strong_elapsed_sec": strong_elapsed,
    }
