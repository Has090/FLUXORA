"""
Module 2: ML & Statistical Quality Analyzer
Computes statistical entropy metrics (Shannon entropy, min-entropy, bit balance),
extracts unstandardized windowed features (mean, variance, lag-1 autocorrelation),
scores cluster dispersion with KMeans (k = 2), and applies the security gate.
"""

import warnings
from typing import Any, Dict, List, Tuple
import numpy as np
from sklearn.cluster import KMeans
from sklearn.exceptions import ConvergenceWarning

# Editable gate thresholds for tuning on good vs. covered/silent captures
MIN_ENTROPY_THRESHOLD = 4.5   # Minimum min-entropy in bits per byte (out of 8.0)
DISPERSION_THRESHOLD = 50.0   # Minimum KMeans (k=2) average distance from cluster centres
WINDOW_SIZE = 64              # Fixed window size in bytes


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


def compute_kmeans_dispersion(data: bytes, window_size: int = WINDOW_SIZE) -> Tuple[float, np.ndarray]:
    """
    Runs KMeans (k = 2) directly on unstandardized window features and computes
    the dispersion score: the average Euclidean distance of windows from their
    assigned cluster centres.
    """
    features = extract_window_features(data, window_size=window_size)
    if len(features) < 2:
        return 0.0, features

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ConvergenceWarning)
        kmeans = KMeans(n_clusters=2, n_init=10, random_state=42)
        labels = kmeans.fit_predict(features)
        centres = kmeans.cluster_centers_

    assigned_centres = centres[labels]
    distances = np.linalg.norm(features - assigned_centres, axis=1)
    dispersion_score = float(np.mean(distances))
    return dispersion_score, features


def cluster_windows(data: bytes, window_size: int = WINDOW_SIZE) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """
    Same KMeans (k = 2) run as compute_kmeans_dispersion(), but also returns the cluster
    labels and centres so the desktop GUI can draw the cluster plot.
    Returns (features, labels, centres). For fewer than 2 windows, everything is one cluster.
    """
    features = extract_window_features(data, window_size=window_size)
    if len(features) < 2:
        return features, np.zeros(len(features), dtype=int), features.copy()

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ConvergenceWarning)
        kmeans = KMeans(n_clusters=2, n_init=10, random_state=42)
        labels = kmeans.fit_predict(features)
        centres = kmeans.cluster_centers_
    return features, labels, centres


def evaluate_source(
    source_name: str,
    data: bytes,
    min_entropy_threshold: float = MIN_ENTROPY_THRESHOLD,
    dispersion_threshold: float = DISPERSION_THRESHOLD,
) -> Dict[str, Any]:
    """
    Evaluates a single physical entropy source using statistical metrics,
    KMeans (k = 2) dispersion scoring, and the security gate.
    """
    stats = compute_statistical_metrics(data)
    dispersion_score, features = compute_kmeans_dispersion(data)

    passes_entropy = stats["min_entropy"] >= min_entropy_threshold
    passes_dispersion = dispersion_score >= dispersion_threshold
    passed = bool(passes_entropy and passes_dispersion)

    return {
        "source": source_name,
        "num_bytes": len(data),
        "shannon_entropy": stats["shannon_entropy"],
        "min_entropy": stats["min_entropy"],
        "bit_balance": stats["bit_balance"],
        "mean_feature_avg": float(np.mean(features[:, 0])),
        "var_feature_avg": float(np.mean(features[:, 1])),
        "autocorr_feature_avg": float(np.mean(features[:, 2])),
        "dispersion_score": dispersion_score,
        "verdict": "PASS" if passed else "BLOCKED",
        "passed": passed,
    }


def analyze_all_sources(
    sources: Dict[str, bytes],
    min_entropy_threshold: float = MIN_ENTROPY_THRESHOLD,
    dispersion_threshold: float = DISPERSION_THRESHOLD,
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
            dispersion_threshold=dispersion_threshold,
        )
        results.append(report)
        if report["passed"]:
            passing_sources[name] = raw_bytes

    return results, passing_sources
