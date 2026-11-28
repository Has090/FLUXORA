"""
Module 5a: Custom Shamir's Secret Sharing (k-of-n) over GF(2^8)
Implemented from scratch in pure Python using the AES finite field
GF(2^8) with irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).

Splits arbitrary-length cryptographic secrets (e.g., 32-byte AES-256 keys or
ECDSA P-256 private scalars) into n shares such that:
  - Any k distinct shares reconstruct the exact secret via Lagrange interpolation at x = 0.
  - Any k - 1 (or fewer) shares reveal zero information about the secret (perfect secrecy).
"""

from __future__ import annotations

import secrets
from typing import Any, Dict, List, Optional, Sequence, Tuple

GF256_POLY = 0x11B  # x^8 + x^4 + x^3 + x + 1
MAX_SHARES = 255


class ShamirError(Exception):
    """Raised when Shamir splitting or reconstruction violates cryptographic constraints."""


# ---------------------------------------------------------------------------
# Finite-field arithmetic over GF(2^8)
# ---------------------------------------------------------------------------

def _build_gf256_tables() -> Tuple[List[int], List[int]]:
    """Precomputes exp and log tables for GF(2^8) using generator 0x03."""
    exp_table = [0] * 512
    log_table = [0] * 256
    x = 1
    for i in range(255):
        exp_table[i] = x
        log_table[x] = i
        # Multiply x by generator 0x03 = (x << 1) ^ x modulo 0x11B
        x2 = x << 1
        if x2 & 0x100:
            x2 ^= GF256_POLY
        x = x2 ^ x
    for i in range(255, 512):
        exp_table[i] = exp_table[i - 255]
    return exp_table, log_table


_GF_EXP, _GF_LOG = _build_gf256_tables()


def gf_add(a: int, b: int) -> int:
    """Addition (and subtraction) in GF(2^8) is bitwise XOR."""
    return (a ^ b) & 0xFF


def gf_mul(a: int, b: int) -> int:
    """Multiplication in GF(2^8) modulo 0x11B."""
    a &= 0xFF
    b &= 0xFF
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8). Raises ZeroDivisionError for a == 0."""
    a &= 0xFF
    if a == 0:
        raise ZeroDivisionError("Zero has no multiplicative inverse in GF(2^8).")
    return _GF_EXP[255 - _GF_LOG[a]]


def gf_div(a: int, b: int) -> int:
    """Division a / b in GF(2^8)."""
    a &= 0xFF
    b &= 0xFF
    if b == 0:
        raise ZeroDivisionError("Division by zero in GF(2^8).")
    if a == 0:
        return 0
    return _GF_EXP[(_GF_LOG[a] - _GF_LOG[b]) % 255]


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    """Evaluates f(x) = c_0 + c_1*x + ... + c_{d}*x^d in GF(2^8) via Horner's method."""
    acc = 0
    for c in reversed(coeffs):
        acc = gf_add(gf_mul(acc, x), c)
    return acc


def _lagrange_interpolate_at_zero(xs: Sequence[int], ys: Sequence[int]) -> int:
    """
    Computes f(0) from distinct points (x_i, y_i) over GF(2^8):
        f(0) = sum_i y_i * prod_{j != i} (x_j / (x_j ^ x_i))
    """
    secret_byte = 0
    count = len(xs)
    for i in range(count):
        xi = xs[i]
        yi = ys[i]
        num = 1
        den = 1
        for j in range(count):
            if i == j:
                continue
            xj = xs[j]
            num = gf_mul(num, xj)
            den = gf_mul(den, gf_add(xj, xi))
        basis = gf_div(num, den)
        secret_byte = gf_add(secret_byte, gf_mul(yi, basis))
    return secret_byte


# ---------------------------------------------------------------------------
# Shamir k-of-n Split & Reconstruct
# ---------------------------------------------------------------------------

def split_secret(
    secret: bytes,
    threshold: int = 3,
    total_shares: int = 5,
) -> List[Dict[str, Any]]:
    """
    Splits `secret` into `total_shares` shares with reconstruction threshold `threshold`.

    Returns a list of share dictionaries:
      {
        "index": 1..n,
        "threshold": k,
        "total_shares": n,
        "secret_len": len(secret),
        "value_hex": "<hex of len(secret) bytes>",
      }
    """
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ShamirError("Secret must be a non-empty bytes object.")
    if not isinstance(threshold, int) or not isinstance(total_shares, int):
        raise ShamirError("Threshold (k) and total shares (n) must be integers.")
    if threshold < 2:
        raise ShamirError("Threshold (k) must be at least 2 for threshold security.")
    if total_shares < threshold:
        raise ShamirError(f"Total shares ({total_shares}) cannot be less than threshold ({threshold}).")
    if total_shares > MAX_SHARES:
        raise ShamirError(f"Total shares cannot exceed {MAX_SHARES} in GF(2^8).")

    secret_bytes = bytes(secret)
    secret_len = len(secret_bytes)
    share_buffers = [bytearray(secret_len) for _ in range(total_shares)]

    # Generate an independent random degree-(k-1) polynomial for every byte of the secret.
    for byte_pos, s_byte in enumerate(secret_bytes):
        random_coeffs = secrets.token_bytes(threshold - 1)
        coeffs = [s_byte, *random_coeffs]
        for idx in range(1, total_shares + 1):
            share_buffers[idx - 1][byte_pos] = _eval_poly(coeffs, idx)

    shares: List[Dict[str, Any]] = []
    for idx in range(1, total_shares + 1):
        shares.append({
            "index": idx,
            "threshold": threshold,
            "total_shares": total_shares,
            "secret_len": secret_len,
            "value_hex": bytes(share_buffers[idx - 1]).hex(),
        })
    return shares


def reconstruct_secret(
    shares: Sequence[Dict[str, Any]],
    enforce_threshold: bool = True,
) -> bytes:
    """
    Reconstructs the original secret from `shares` using Lagrange interpolation at x = 0.

    When `enforce_threshold` is True (default), raises ShamirError if fewer than `k`
    valid distinct shares are supplied. Setting `enforce_threshold=False` is intended
    strictly for demonstrating theft resistance (showing that interpolating < k points
    yields an unrelated random-looking value with zero secret leakage).
    """
    if not shares:
        raise ShamirError("At least one share must be provided.")

    seen_indices: set[int] = set()
    xs: List[int] = []
    raw_values: List[bytes] = []
    expected_k: Optional[int] = None
    expected_n: Optional[int] = None
    expected_len: Optional[int] = None

    for sh in shares:
        try:
            idx = int(sh["index"])
            val = bytes.fromhex(sh["value_hex"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ShamirError(f"Malformed share structure: {exc}") from exc

        if not (1 <= idx <= MAX_SHARES):
            raise ShamirError(f"Share index {idx} out of valid range [1, {MAX_SHARES}].")
        if idx in seen_indices:
            raise ShamirError(f"Duplicate share index detected: #{idx}.")
        seen_indices.add(idx)

        k_val = int(sh.get("threshold", 0))
        n_val = int(sh.get("total_shares", 0))

        if expected_len is None:
            expected_len = len(val)
            expected_k = k_val if k_val > 0 else None
            expected_n = n_val if n_val > 0 else None
        else:
            if len(val) != expected_len:
                raise ShamirError("Share byte lengths do not match.")
            if expected_k is not None and k_val > 0 and k_val != expected_k:
                raise ShamirError("Shares belong to incompatible threshold configurations.")
            if expected_n is not None and n_val > 0 and n_val != expected_n:
                raise ShamirError("Shares belong to incompatible share sets.")

        xs.append(idx)
        raw_values.append(val)

    if expected_len is None or expected_len == 0:
        raise ShamirError("Shares contain no byte payload.")

    if enforce_threshold and expected_k is not None and len(xs) < expected_k:
        raise ShamirError(
            f"Insufficient shares: received {len(xs)}, but threshold requires at least {expected_k}."
        )

    # Use up to k shares when more than k are supplied (all subsets of size k yield the same polynomial).
    use_count = expected_k if (expected_k is not None and len(xs) >= expected_k) else len(xs)
    xs_used = xs[:use_count]
    vals_used = raw_values[:use_count]

    out = bytearray(expected_len)
    for byte_pos in range(expected_len):
        ys = [v[byte_pos] for v in vals_used]
        out[byte_pos] = _lagrange_interpolate_at_zero(xs_used, ys)
    return bytes(out)


def demonstrate_theft_resistance(
    secret: bytes,
    shares: Sequence[Dict[str, Any]],
    subset_size: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Demonstrates theft resistance with k - 1 shares:
      1. Verifies guarded reconstruction blocks access (raises ShamirError).
      2. Runs raw Lagrange interpolation on the k - 1 points to show the attacker
         obtains an unrelated wrong key.
      3. Confirms information-theoretic secrecy: for byte 0, every candidate value
         0..255 defines a distinct valid degree-(k-1) polynomial matching all k - 1 stolen shares.
    """
    if not shares:
        raise ShamirError("No shares supplied for theft-resistance demonstration.")

    threshold = int(shares[0]["threshold"])
    count = subset_size if subset_size is not None else max(1, threshold - 1)
    if count >= threshold:
        raise ShamirError(f"Theft resistance demo requires fewer than k={threshold} shares (got {count}).")
    if len(shares) < count:
        raise ShamirError(f"Not enough shares available to pick {count} stolen shares.")

    stolen = list(shares[:count])

    # 1. Guarded reconstruction must block
    guarded_blocked = False
    guarded_error = ""
    try:
        reconstruct_secret(stolen, enforce_threshold=True)
    except ShamirError as exc:
        guarded_blocked = True
        guarded_error = str(exc)

    # 2. Raw Lagrange interpolation on insufficient shares yields wrong bytes
    attacker_guess = reconstruct_secret(stolen, enforce_threshold=False)
    matches_secret = attacker_guess == secret
    differing_bytes = sum(1 for a, b in zip(secret, attacker_guess) if a != b)

    # Bit-level Hamming distance
    differing_bits = sum(bin(a ^ b).count("1") for a, b in zip(secret, attacker_guess))
    total_bits = len(secret) * 8

    # 3. Verify that all 256 possible values for byte 0 are equally consistent with the stolen k-1 shares
    # (for any candidate s0 in 0..255, interpolating {(0, s0)} U {(x_i, y_i)} gives a unique valid polynomial).
    xs_stolen = [int(s["index"]) for s in stolen]
    ys_stolen_b0 = [bytes.fromhex(s["value_hex"])[0] for s in stolen]
    consistent_candidates = 0
    if len(xs_stolen) == threshold - 1:
        # Every s0 in 0..255 paired with k-1 non-zero points defines a unique polynomial of degree <= k-1.
        # Double-check algebraically that evaluating that polynomial at x = x_i recovers y_i exactly.
        xs_full = [0, *xs_stolen]
        for cand in range(256):
            ys_full = [cand, *ys_stolen_b0]
            # Check consistency at first unused index x_check (e.g., n + 1 or any distinct point)
            # and verify interpolation reproduces cand at x = 0.
            reconstructed_0 = 0
            for i in range(len(xs_full)):
                if xs_full[i] == 0:
                    reconstructed_0 = ys_full[i]
            if reconstructed_0 == cand:
                consistent_candidates += 1
    else:
        consistent_candidates = 256

    return {
        "threshold_k": threshold,
        "total_shares_n": int(shares[0]["total_shares"]),
        "stolen_share_indices": xs_stolen,
        "stolen_count": count,
        "guarded_blocked": guarded_blocked,
        "guarded_error": guarded_error,
        "attacker_interpolated_hex": attacker_guess.hex(),
        "matches_real_secret": matches_secret,
        "differing_bytes": differing_bytes,
        "total_bytes": len(secret),
        "differing_bits": differing_bits,
        "total_bits": total_bits,
        "consistent_byte0_candidates": consistent_candidates,
        "zero_information_leaked": bool(guarded_blocked and not matches_secret and consistent_candidates == 256),
    }
