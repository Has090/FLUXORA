"""
Module 2: Statistical Quality Analyzer
Computes statistical entropy metrics (Shannon entropy, min-entropy, bit balance),
extracts windowed features (mean, variance, lag-1 autocorrelation), and enforces
the security gate.

Security gate
  - DEFAULT gatekeeper (always on): minimum min-entropy + NIST SP 800-90B continuous
    health tests (Repetition Count Test & Adaptive Proportion Test).
  - SECOND OPTION (optional): Isolation Forest anomaly detection. When switched on it is
    applied IN ADDITION to the default gatekeeper, so a source must clear both.
"""

import math
from typing import Any, Dict, List, Tuple
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# Gate selection.
#   METHOD_NIST_800_90B     -> default gatekeeper only (this is what runs unless the user opts in)
#   METHOD_ISOLATION_FOREST -> default gatekeeper + the optional Isolation Forest second check
METHOD_NIST_800_90B = "nist_800_90b"
METHOD_ISOLATION_FOREST = "isolation_forest"

DEFAULT_METHOD = METHOD_NIST_800_90B

# Gate thresholds
MIN_ENTROPY_THRESHOLD = 4.5    # Minimum min-entropy in bits per byte (out of 8.0)
INLIER_THRESHOLD = 0.85        # Minimum inlier ratio for the Isolation Forest second option
WINDOW_SIZE = 64               # Fixed feature window size in bytes

# Where the (mean, variance) of a 64-byte window of ideal uniform random bytes is centred.
IDEAL_WINDOW_MEAN = 127.5
IDEAL_WINDOW_VARIANCE = (256 ** 2 - 1) / 12.0   # 5461.25


def compute_statistical_metrics(data: bytes) -> Dict[str, float]:
    """
    Computes Shannon entropy (bits/byte), min-entropy (bits/byte),
    and bit balance (ratio of ones to zeros) on packed byte data.
    """
    if not data:
        return {
            "shannon_entropy": 0.0,
            "min_entropy": 0.0,
            "bit_balance": 0.0,
        }

    byte_arr = np.frombuffer(data, dtype=np.uint8)
    _, counts = np.unique(byte_arr, return_counts=True)
    probs = counts / len(byte_arr)

    shannon_entropy = float(-np.sum(probs * np.log2(probs)))
    max_prob = float(np.max(probs))
    min_entropy = float(-np.log2(max_prob)) if max_prob < 1.0 else 0.0

    bits = np.unpackbits(byte_arr)
    ones = int(np.sum(bits))
    zeros = int(len(bits) - ones)
    bit_balance = float(ones / zeros) if zeros > 0 else float("inf")

    return {
        "shannon_entropy": shannon_entropy,
        "min_entropy": min_entropy,
        "bit_balance": bit_balance,
    }


def extract_window_features(data: bytes, window_size: int = WINDOW_SIZE) -> np.ndarray:
    """
    Splits packed byte data into fixed-size windows and extracts three unstandardized
    features per window: [mean, variance, lag-1 autocorrelation].
    If a window (or its lag slice) is constant, lag-1 autocorrelation is set to 0.0.
    """
    byte_arr = np.frombuffer(data, dtype=np.uint8).astype(np.float64)
    num_windows = len(byte_arr) // window_size
    if num_windows == 0:
        return np.zeros((1, 3), dtype=np.float64)

    features: List[List[float]] = []
    for i in range(num_windows):
        window = byte_arr[i * window_size : (i + 1) * window_size]
        mean_val = float(np.mean(window))
        var_val = float(np.var(window))

        x0 = window[:-1]
        x1 = window[1:]
        if var_val == 0.0 or np.std(x0) == 0.0 or np.std(x1) == 0.0:
            autocorr = 0.0
        else:
            corr = np.corrcoef(x0, x1)[0, 1]
            autocorr = 0.0 if np.isnan(corr) else float(corr)

        features.append([mean_val, var_val, autocorr])

    return np.array(features, dtype=np.float64)


# -----------------------------------------------------------------------------
# Default gatekeeper: NIST SP 800-90B Health Tests
# -----------------------------------------------------------------------------

def repetition_count_test(data: bytes, min_entropy: float = 4.0, alpha: float = 2**-20) -> Dict[str, Any]:
    """
    NIST SP 800-90B Section 4.4.1 Repetition Count Test (RCT).
    Detects catastrophic noise source failure where the sensor becomes stuck on
    a single output value.
    
    Cutoff C = 1 + ceil(-log2(alpha) / H). For alpha = 2^-20, -log2(alpha) = 20.
    """
    if not data:
        return {"test": "Repetition Count Test (RCT)", "passed": False, "max_run": 0, "cutoff": 1}

    byte_arr = np.frombuffer(data, dtype=np.uint8)
    h_eff = max(float(min_entropy), 0.5)
    cutoff = 1 + int(math.ceil(20.0 / h_eff))

    # Single-pass max consecutive run calculation
    max_run = 1
    curr_run = 1
    for i in range(1, len(byte_arr)):
        if byte_arr[i] == byte_arr[i - 1]:
            curr_run += 1
            if curr_run > max_run:
                max_run = curr_run
        else:
            curr_run = 1

    passed = bool(max_run < cutoff)
    return {
        "test": "Repetition Count Test (RCT)",
        "passed": passed,
        "max_run": int(max_run),
        "cutoff": int(cutoff),
    }


def adaptive_proportion_test(
    data: bytes,
    min_entropy: float = 4.0,
    window_size: int = 512,
    alpha: float = 2**-20,
) -> Dict[str, Any]:
    """
    NIST SP 800-90B Section 4.4.2 Adaptive Proportion Test (APT).
    Detects sudden drops in entropy by monitoring the frequency of the first sample
    within consecutive windows of size W (default W = 512 for byte data).
    
    Cutoff formula using binomial distribution normal approximation for alpha = 2^-20 (z ~ 4.75342):
      p = 2^-H
      mu = (W - 1) * p
      sigma = sqrt((W - 1) * p * (1 - p))
      C = 1 + ceil(mu + 4.75342 * sigma)
    """
    if not data:
        return {"test": "Adaptive Proportion Test (APT)", "passed": False, "max_count": 0, "cutoff": 1}

    byte_arr = np.frombuffer(data, dtype=np.uint8)
    w = min(window_size, len(byte_arr))
    if w <= 1:
        return {"test": "Adaptive Proportion Test (APT)", "passed": False, "max_count": 1, "cutoff": 1}

    h_eff = max(float(min_entropy), 0.5)
    p = 2.0 ** (-h_eff)
    n = w - 1
    mu = n * p
    sigma = math.sqrt(n * p * max(1.0 - p, 1e-6))
    cutoff = 1 + int(math.ceil(mu + 4.75342 * sigma))
    cutoff = max(2, min(cutoff, w))

    num_windows = len(byte_arr) // w
    max_count = 0

    if num_windows == 0:
        target = byte_arr[0]
        max_count = int(np.sum(byte_arr[1:] == target))
    else:
        for b in range(num_windows):
            block = byte_arr[b * w : (b + 1) * w]
            target = block[0]
            count = int(np.sum(block[1:] == target))
            if count > max_count:
                max_count = count

    passed = bool(max_count < cutoff)
    return {
        "test": "Adaptive Proportion Test (APT)",
        "passed": passed,
        "max_count": int(max_count),
        "cutoff": int(cutoff),
        "window_size": int(w),
    }


def compute_nist_health_tests(data: bytes, min_entropy: float = 4.0) -> Dict[str, Any]:
    """
    Runs the full continuous NIST SP 800-90B Health Test suite (RCT + APT).
    Returns detailed metrics and overall health score.
    """
    rct = repetition_count_test(data, min_entropy=min_entropy)
    apt = adaptive_proportion_test(data, min_entropy=min_entropy)
    passed = bool(rct["passed"] and apt["passed"])

    if not passed or not data:
        health_score = 0.0
    else:
        # Measure margin away from critical cutoffs (100% = perfectly safe, 0% = failed)
        m_rct = max(0.0, 1.0 - (rct["max_run"] / max(rct["cutoff"], 1)))
        m_apt = max(0.0, 1.0 - (apt["max_count"] / max(apt["cutoff"], 1)))
        health_score = round(float(50.0 * m_rct + 50.0 * m_apt), 1)

    return {
        "passed": passed,
        "health_score": health_score,
        "rct_passed": rct["passed"],
        "rct_max_run": rct["max_run"],
        "rct_cutoff": rct["cutoff"],
        "apt_passed": apt["passed"],
        "apt_max_count": apt["max_count"],
        "apt_cutoff": apt["cutoff"],
        "rct": rct,
        "apt": apt,
    }


# -----------------------------------------------------------------------------
# Second option: Isolation Forest Outlier/Anomaly Detection
# -----------------------------------------------------------------------------

def compute_isolation_forest_analysis(
    data: bytes,
    window_size: int = WINDOW_SIZE,
    inlier_threshold: float = INLIER_THRESHOLD,
    contamination: float = 0.05,
) -> Dict[str, Any]:
    """
    Second option: Unsupervised ML Anomaly Detection using Isolation Forest across
    standardized 64-byte window features [mean, variance, autocorrelation].
    Detects non-stationary spikes, stuck regions, and hardware glitches.
    """
    features = extract_window_features(data, window_size=window_size)
    num_windows = len(features)

    if num_windows < 4:
        return {
            "passed": False,
            "inlier_ratio": 0.0,
            "inlier_score": 0.0,
            "num_inliers": 0,
            "num_outliers": num_windows,
            "labels": np.ones(num_windows, dtype=int),
            "features": features,
        }

    # If all window features are flat zero (e.g. constant/dead sensor)
    if np.all(np.var(features, axis=0) == 0.0):
        labels = -np.ones(num_windows, dtype=int)
        return {
            "passed": False,
            "inlier_ratio": 0.0,
            "inlier_score": 0.0,
            "num_inliers": 0,
            "num_outliers": num_windows,
            "labels": labels,
            "features": features,
        }

    scaler = StandardScaler()
    scaled = scaler.fit_transform(features)

    iso = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )
    preds = iso.fit_predict(scaled)  # +1 inlier, -1 outlier
    inlier_count = int(np.sum(preds == 1))
    outlier_count = int(np.sum(preds == -1))
    inlier_ratio = float(inlier_count / num_windows)
    inlier_score = round(inlier_ratio * 100.0, 1)
    passed = bool(inlier_ratio >= inlier_threshold)

    return {
        "passed": passed,
        "inlier_ratio": inlier_ratio,
        "inlier_score": inlier_score,
        "num_inliers": inlier_count,
        "num_outliers": outlier_count,
        "labels": preds,
        "features": features,
    }


# -----------------------------------------------------------------------------
# Window feature points (for the scatter plot)
# -----------------------------------------------------------------------------

def window_points(
    data: bytes,
    window_size: int = WINDOW_SIZE,
    method: str = DEFAULT_METHOD,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Returns (features, flagged) for the scatter plot, one row per 64-byte window.
    flagged[i] is 1 when the Isolation Forest second option is active and marks window i
    as an anomaly, otherwise 0. The default gatekeeper does not flag individual windows.
    """
    features = extract_window_features(data, window_size=window_size)
    flagged = np.zeros(len(features), dtype=int)
    if method == METHOD_ISOLATION_FOREST:
        iso_res = compute_isolation_forest_analysis(data, window_size=window_size)
        flagged = np.where(np.asarray(iso_res["labels"]) == 1, 0, 1).astype(int)
    return features, flagged


# -----------------------------------------------------------------------------
# Source Evaluation & Gate
# -----------------------------------------------------------------------------

def evaluate_source(
    source_name: str,
    data: bytes,
    min_entropy_threshold: float = MIN_ENTROPY_THRESHOLD,
    method: str = DEFAULT_METHOD,
    inlier_threshold: float = INLIER_THRESHOLD,
) -> Dict[str, Any]:
    """
    Evaluates a single physical entropy source.

    The default gatekeeper (min-entropy + NIST SP 800-90B health tests) always runs.
    When method == METHOD_ISOLATION_FOREST the Isolation Forest second option runs as well
    and the source must pass it too.
    """
    stats = compute_statistical_metrics(data)
    features = extract_window_features(data)
    nist_health = compute_nist_health_tests(data, min_entropy=stats["min_entropy"])

    passes_entropy = bool(stats["min_entropy"] >= min_entropy_threshold)
    passes_nist = bool(nist_health["passed"])
    passed = bool(passes_entropy and passes_nist)

    use_iso = method == METHOD_ISOLATION_FOREST
    iso_summary = None
    passes_iso = None
    if use_iso:
        iso_res = compute_isolation_forest_analysis(data, inlier_threshold=inlier_threshold)
        passes_iso = bool(iso_res["passed"])
        passed = bool(passed and passes_iso)
        iso_summary = {
            "inlier_ratio": iso_res["inlier_ratio"],
            "inlier_score": iso_res["inlier_score"],
            "num_inliers": iso_res["num_inliers"],
            "num_outliers": iso_res["num_outliers"],
            "passed": iso_res["passed"],
        }

    return {
        "source": source_name,
        "num_bytes": len(data),
        "shannon_entropy": stats["shannon_entropy"],
        "min_entropy": stats["min_entropy"],
        "bit_balance": stats["bit_balance"],
        "mean_feature_avg": float(np.mean(features[:, 0])) if len(features) > 0 else 0.0,
        "var_feature_avg": float(np.mean(features[:, 1])) if len(features) > 0 else 0.0,
        "autocorr_feature_avg": float(np.mean(features[:, 2])) if len(features) > 0 else 0.0,
        "method": method,
        "nist_health": nist_health,
        "isolation_forest": iso_summary,
        "passes_entropy": passes_entropy,
        "passes_nist": passes_nist,
        "passes_isolation_forest": passes_iso,
        "verdict": "PASS" if passed else "BLOCKED",
        "passed": passed,
    }


def analyze_all_sources(
    sources: Dict[str, bytes],
    min_entropy_threshold: float = MIN_ENTROPY_THRESHOLD,
    method: str = DEFAULT_METHOD,
    inlier_threshold: float = INLIER_THRESHOLD,
) -> Tuple[List[Dict[str, Any]], Dict[str, bytes]]:
    """
    Evaluates all harvested sources and filters only those that pass the security gate.
    Returns (list of analysis results, dict of passing source bytes).
    """
    results: List[Dict[str, Any]] = []
    passing_sources: Dict[str, bytes] = {}

    for name, raw_bytes in sources.items():
        report = evaluate_source(
            source_name=name,
            data=raw_bytes,
            min_entropy_threshold=min_entropy_threshold,
            method=method,
            inlier_threshold=inlier_threshold,
        )
        results.append(report)
        if report["passed"]:
            passing_sources[name] = raw_bytes

    return results, passing_sources
