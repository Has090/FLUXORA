"""
Session report export (new in the desktop version).

Builds a plain Markdown report of everything the software measured, so the numbers can be
pasted straight into the course report. Secret keys are NEVER written to the report.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional


def _fmt(value: Any, digits: int = 4) -> str:
    if isinstance(value, float):
        if value == float("inf"):
            return "inf"
        return f"{value + 0.0:.{digits}f}"  # "+ 0.0" turns -0.0 into 0.0
    return str(value)


def build_report(
    analyses: List[Dict[str, Any]],
    min_entropy_threshold: float,
    dispersion_threshold: float,
    window_size: int,
    simulated: Optional[List[str]] = None,
    vault: Optional[Dict[str, Any]] = None,
    nist_rows: Optional[List[Dict[str, Any]]] = None,
    exploit: Optional[Dict[str, Any]] = None,
) -> str:
    simulated = simulated or []
    lines: List[str] = []
    lines.append("# Entropy Quality & Key Vault - Session Report")
    lines.append("")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("FLUXORA Cryptographic Audit & Entropy Quality Session Report")
    lines.append("")

    lines.append("## 1. Entropy sources and security gate")
    lines.append("")
    lines.append(
        f"Gate thresholds: min-entropy >= {min_entropy_threshold} bits/byte, "
        f"KMeans (k=2) dispersion >= {dispersion_threshold}, window size = {window_size} bytes."
    )
    lines.append("")
    if analyses:
        lines.append(
            "| Source | Bytes | Shannon | Min-entropy | Bit balance | Win. mean | Win. variance "
            "| Lag-1 autocorr | KMeans dispersion | Verdict |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for r in analyses:
            name = r["source"] + (" (SIMULATED)" if r["source"] in simulated else "")
            lines.append(
                f"| {name} | {r['num_bytes']} | {_fmt(r['shannon_entropy'])} | {_fmt(r['min_entropy'])} "
                f"| {_fmt(r['bit_balance'])} | {_fmt(r['mean_feature_avg'], 2)} "
                f"| {_fmt(r['var_feature_avg'], 2)} | {_fmt(r['autocorr_feature_avg'])} "
                f"| {_fmt(r['dispersion_score'], 2)} | {r['verdict']} |"
            )
    else:
        lines.append("No entropy was captured in this session.")
    lines.append("")

    lines.append("## 2. Key derivation (HKDF-SHA256, RFC 5869)")
    lines.append("")
    if vault:
        lines.append(f"- Sources used: {', '.join(vault['passing_source_names'])}")
        lines.append(f"- IKM size: {len(vault['ikm']):,} bytes")
        lines.append(f"- ECDSA P-256 public key: `{vault['ecdsa_public_key_hex']}`")
        lines.append(f"- AES-GCM round-trip check: {'passed' if vault['gcm_verified'] else 'FAILED'}")
        lines.append("- Secret keys are not included in this report on purpose.")
    else:
        lines.append("Keys were not derived in this session.")
    lines.append("")

    lines.append("## 3. NIST SP 800-22 tests (raw IKM vs HKDF output, 4,096 bytes each)")
    lines.append("")
    if nist_rows:
        lines.append("| Test | Raw p-value | Raw | HKDF p-value | HKDF |")
        lines.append("|---|---|---|---|---|")
        for row in nist_rows:
            lines.append(
                f"| {row['test']} | {row['raw_p_value']:.6f} | {row['raw_status']} "
                f"| {row['hkdf_p_value']:.6f} | {row['hkdf_status']} |"
            )
    else:
        lines.append("NIST tests were not run in this session.")
    lines.append("")

    lines.append("## 4. Exploit demonstration (2^20 brute force)")
    lines.append("")
    if exploit:
        lines.append(
            f"- Weak key (SHA-256 of a 20-bit seed): recovered seed {exploit['weak_recovered_seed']} "
            f"after {exploit['weak_attempts']:,} of {exploit['search_space']:,} candidates "
            f"in {exploit['weak_elapsed_sec']:.3f} s. Compromised: {exploit['weak_compromised']}."
        )
        lines.append(
            f"- Gated HKDF key: {exploit['strong_attempts']:,} candidates tried in "
            f"{exploit['strong_elapsed_sec']:.3f} s. Compromised: {exploit['strong_compromised']}."
        )
    else:
        lines.append("The exploit demonstration was not run in this session.")
    lines.append("")
    return "\n".join(lines)
