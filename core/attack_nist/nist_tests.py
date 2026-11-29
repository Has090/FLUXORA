"""
Module 4a: NIST SP 800-22 Statistical Randomness Tests
Implements Frequency (Monobit), Runs, and Block Frequency tests (pass if p >= 0.01)
and compares the first 4,096 bytes of concatenated raw IKM against the 4,096-byte HKDF output.
"""

import math
from typing import Any, Dict, List
import numpy as np
from scipy.special import erfc, gammaincc

ALPHA = 0.01


def _bytes_to_bits(data: bytes) -> np.ndarray:
    byte_arr = np.frombuffer(data, dtype=np.uint8)
    return np.unpackbits(byte_arr)


def monobit_test(data: bytes) -> Dict[str, Any]:
    """NIST SP 800-22 Frequency (Monobit) Test."""
    bits = _bytes_to_bits(data)
    n = len(bits)
    if n == 0:
        return {"test": "Frequency (Monobit)", "p_value": 0.0, "passed": False}

    # Map 0 -> -1, 1 -> +1
    s_n = abs(int(np.sum(2 * bits.astype(np.int64) - 1)))
    s_obs = s_n / math.sqrt(n)
    p_value = float(erfc(s_obs / math.sqrt(2.0)))
    return {
        "test": "Frequency (Monobit)",
        "p_value": p_value,
        "passed": bool(p_value >= ALPHA),
    }


def runs_test(data: bytes) -> Dict[str, Any]:
    """NIST SP 800-22 Runs Test."""
    bits = _bytes_to_bits(data)
    n = len(bits)
    if n == 0:
        return {"test": "Runs", "p_value": 0.0, "passed": False}

    pi = float(np.sum(bits)) / n
    tau = 2.0 / math.sqrt(n)
    if abs(pi - 0.5) >= tau:
        return {"test": "Runs", "p_value": 0.0, "passed": False}

    v_obs = 1 + int(np.sum(bits[:-1] != bits[1:]))
    numerator = abs(v_obs - 2.0 * n * pi * (1.0 - pi))
    denominator = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
    p_value = float(erfc(numerator / denominator)) if denominator > 0 else 0.0
    return {
        "test": "Runs",
        "p_value": p_value,
        "passed": bool(p_value >= ALPHA),
    }


def block_frequency_test(data: bytes, block_size: int = 128) -> Dict[str, Any]:
    """NIST SP 800-22 Frequency Test within a Block."""
    bits = _bytes_to_bits(data)
    n = len(bits)
    num_blocks = n // block_size
    if num_blocks == 0:
        return {"test": "Block Frequency", "p_value": 0.0, "passed": False}

    blocks = bits[: num_blocks * block_size].reshape(num_blocks, block_size)
    proportions = np.sum(blocks, axis=1) / float(block_size)
    chi_sq = 4.0 * block_size * float(np.sum((proportions - 0.5) ** 2))
    p_value = float(gammaincc(num_blocks / 2.0, chi_sq / 2.0))
    return {
        "test": "Block Frequency",
        "p_value": p_value,
        "passed": bool(p_value >= ALPHA),
    }


def run_nist_suite(data: bytes) -> List[Dict[str, Any]]:
    """Runs all three NIST tests on the provided byte stream."""
    return [
        monobit_test(data),
        runs_test(data),
        block_frequency_test(data),
    ]


def compare_raw_vs_hkdf(raw_bytes: bytes, hkdf_bytes: bytes) -> List[Dict[str, Any]]:
    """
    Runs the three NIST tests on the first 4,096 bytes of raw harvested IKM
    and the 4,096-byte HKDF output, returning side-by-side results.
    """
    raw_slice = raw_bytes[:4096]
    hkdf_slice = hkdf_bytes[:4096]

    raw_results = run_nist_suite(raw_slice)
    hkdf_results = run_nist_suite(hkdf_slice)

    comparison: List[Dict[str, Any]] = []
    for r_res, h_res in zip(raw_results, hkdf_results):
        comparison.append(
            {
                "test": r_res["test"],
                "raw_p_value": r_res["p_value"],
                "raw_status": "PASS" if r_res["passed"] else "FAIL",
                "hkdf_p_value": h_res["p_value"],
                "hkdf_status": "PASS" if h_res["passed"] else "FAIL",
            }
        )
    return comparison
