"""
Module 4b: Low-Entropy Key Recovery Exploit
Demonstrates a genuine ciphertext-only AES-256-GCM brute-force attack:
  1. Encrypts the user's message with an unverified 20-bit seed key (SHA-256(seed))
     and with the gate-approved 256-bit HKDF key.
  2. The attacker receives ONLY (nonce, ciphertext) — never either key — and tries
     real AESGCM(candidate_key).decrypt(nonce, ciphertext, None) across all 2^20
     candidate seeds.
  3. Wrong keys fail AES-GCM's 128-bit authentication tag (InvalidTag); the weak
     key's tag verifies and exposes the plaintext in seconds, while all 2^20
     attempts against the 256-bit HKDF key fail with InvalidTag.
"""

import hashlib
import os
import secrets
import time
from typing import Any, Callable, Dict, Optional, Tuple
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEARCH_SPACE = 1 << 20  # 2^20 = 1,048,576 candidate seeds
PROGRESS_STEP = 1 << 13  # report progress every 8,192 candidates


def derive_weak_sha256_key(seed: int) -> bytes:
    """Hashes a 20-bit integer seed directly with SHA-256 to form a 32-byte AES-256 key."""
    seed_bytes = (seed & 0xFFFFF).to_bytes(4, "big")
    return hashlib.sha256(seed_bytes).digest()


def _brute_force_gcm_ciphertext(
    nonce: bytes,
    ciphertext: bytes,
    phase: str,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
) -> Tuple[Optional[int], Optional[bytes], Optional[str], int, float]:
    """
    Genuine ciphertext-only brute force over the 2^20 seed space.
    The attacker ONLY sees (nonce, ciphertext) and detects the right key solely
    when AES-256-GCM's 128-bit authentication tag verifies without InvalidTag.
    """
    sha256 = hashlib.sha256
    t0 = time.perf_counter()
    recovered_seed: Optional[int] = None
    recovered_key: Optional[bytes] = None
    recovered_plaintext: Optional[str] = None
    attempts = 0

    for candidate in range(SEARCH_SPACE):
        attempts += 1
        if progress_cb is not None and candidate % PROGRESS_STEP == 0:
            progress_cb(phase, candidate, SEARCH_SPACE)
        cand_key = sha256(candidate.to_bytes(4, "big")).digest()
        try:
            dec = AESGCM(cand_key).decrypt(nonce, ciphertext, None)
            recovered_seed = candidate
            recovered_key = cand_key
            recovered_plaintext = dec.decode("utf-8", errors="replace")
            break
        except InvalidTag:
            continue

    elapsed = time.perf_counter() - t0
    if progress_cb is not None:
        progress_cb(phase, SEARCH_SPACE, SEARCH_SPACE)

    return recovered_seed, recovered_key, recovered_plaintext, attempts, elapsed


def run_low_entropy_exploit(
    conditioned_aes_key: Optional[bytes] = None,
    sample_message: bytes = b"CONFIDENTIAL: Transfer $50,000 to Account #98412",
    weak_seed: Optional[int] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    setup_cb: Optional[Callable[[Dict[str, str]], None]] = None,
) -> Dict[str, Any]:
    """
    1. Encrypts sample_message under two AES-256-GCM keys:
       - Insecure key: SHA-256 of a 20-bit seed (2^20 keyspace).
       - Secure key:   Gate-approved 256-bit HKDF key (2^256 keyspace).
    2. Hands ONLY (nonce, ciphertext) for each target to the attacker.
    3. Attacker enumerates all 2^20 candidate seeds using real AESGCM.decrypt():
       - Weak target: GCM tag verifies at the matching seed -> plaintext exposed.
       - Strong target: all 2^20 trials raise InvalidTag -> ciphertext stays secure.
    """
    if weak_seed is None:
        weak_seed = secrets.randbelow(SEARCH_SPACE // 2) + (SEARCH_SPACE // 3)
    else:
        weak_seed = weak_seed & 0xFFFFF

    weak_key = derive_weak_sha256_key(weak_seed)
    weak_nonce = os.urandom(12)
    weak_ciphertext = AESGCM(weak_key).encrypt(weak_nonce, sample_message, None)

    if conditioned_aes_key is None:
        conditioned_aes_key = os.urandom(32)

    strong_nonce = os.urandom(12)
    strong_ciphertext = AESGCM(conditioned_aes_key).encrypt(strong_nonce, sample_message, None)

    if setup_cb is not None:
        setup_cb({
            "weak_nonce_hex": weak_nonce.hex(),
            "weak_ciphertext_hex": weak_ciphertext.hex(),
            "strong_nonce_hex": strong_nonce.hex(),
            "strong_ciphertext_hex": strong_ciphertext.hex(),
        })

    # Phase 1: Attacker brute-forces weak ciphertext with real AES-GCM decryption
    recovered_seed, recovered_key, recovered_plaintext, weak_attempts, weak_elapsed = (
        _brute_force_gcm_ciphertext(weak_nonce, weak_ciphertext, "weak", progress_cb)
    )

    # Phase 2: Attacker runs the exact same 2^20 AES-GCM decryption loop on the HKDF ciphertext
    strong_seed, strong_rec_key, strong_rec_plain, strong_attempts, strong_elapsed = (
        _brute_force_gcm_ciphertext(strong_nonce, strong_ciphertext, "strong", progress_cb)
    )

    return {
        "search_space": SEARCH_SPACE,
        "sample_message": sample_message.decode("utf-8", errors="replace"),
        "weak_seed": weak_seed,
        "weak_key_hex": weak_key.hex(),
        "weak_nonce_hex": weak_nonce.hex(),
        "weak_ciphertext_hex": weak_ciphertext.hex(),
        "weak_compromised": recovered_key is not None,
        "weak_recovered_seed": recovered_seed,
        "weak_recovered_key_hex": recovered_key.hex() if recovered_key else None,
        "weak_recovered_plaintext": recovered_plaintext,
        "weak_attempts": weak_attempts,
        "weak_elapsed_sec": weak_elapsed,
        "strong_key_hex": conditioned_aes_key.hex(),
        "strong_nonce_hex": strong_nonce.hex(),
        "strong_ciphertext_hex": strong_ciphertext.hex(),
        "strong_compromised": strong_rec_key is not None,
        "strong_recovered_seed": strong_seed,
        "strong_recovered_plaintext": strong_rec_plain,
        "strong_attempts": strong_attempts,
        "strong_elapsed_sec": strong_elapsed,
    }
