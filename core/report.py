"""
Session report export.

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
    window_size: int,
    simulated: Optional[List[str]] = None,
    vault: Optional[Dict[str, Any]] = None,
    nist_rows: Optional[List[Dict[str, Any]]] = None,
    exploit: Optional[Dict[str, Any]] = None,
    method: str = "nist_800_90b",
    custody_keys: Optional[List[Dict[str, Any]]] = None,
    custody_events: Optional[List[Dict[str, Any]]] = None,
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
    
    use_iso = method == "isolation_forest"
    lines.append(
        "Default gatekeeper (always on): **NIST SP 800-90B Continuous Health Tests "
        "(Repetition Count Test & Adaptive Proportion Test)**"
    )
    if use_iso:
        lines.append("Second option enabled: **Isolation Forest anomaly detection** (source must also keep >= 85% inlier windows)")
    else:
        lines.append("Second option (Isolation Forest): not enabled in this session")
    lines.append(
        f"Gate thresholds: min-entropy >= {min_entropy_threshold} bits/byte, window size = {window_size} bytes."
    )
    lines.append("")
    if analyses:
        lines.append(
            "| Source | Bytes | Shannon | Min-entropy | Bit balance | Win. mean | Win. variance "
            "| Lag-1 autocorr | Gate Metric | Verdict |"
        )
        lines.append("|---|---|---|---|---|---|---|---|---|---|")
        for r in analyses:
            name = r["source"] + (" (SIMULATED)" if r["source"] in simulated else "")
            
            # Gate metric: default NIST health tests, plus inliers when the second option is on
            nh = r["nist_health"]
            gate_str = f"RCT {nh['rct_max_run']}/{nh['rct_cutoff']}, APT {nh['apt_max_count']}/{nh['apt_cutoff']}"
            if use_iso and r.get("isolation_forest"):
                gate_str += f", Inliers {r['isolation_forest']['inlier_score']}%"

            lines.append(
                f"| {name} | {r['num_bytes']} | {_fmt(r['shannon_entropy'])} | {_fmt(r['min_entropy'])} "
                f"| {_fmt(r['bit_balance'])} | {_fmt(r['mean_feature_avg'], 2)} "
                f"| {_fmt(r['var_feature_avg'], 2)} | {_fmt(r['autocorr_feature_avg'])} "
                f"| {gate_str} | {r['verdict']} |"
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
        lines.append("Exploit test was not run in this session.")
    lines.append("")

    if custody_keys is not None:
        lines.append("## 5. Threshold Key Protection & Lifecycle Management")
        lines.append("")
        if custody_keys:
            lines.append("Plaintext keys stored in custody vault: **0 (metadata & Argon2id+AES-256-GCM encrypted shares only)**.")
            lines.append("")
            lines.append("| Key ID | Version | Type | Policy (k-of-n) | Status | Expires (UTC) | SHA-256 Fingerprint |")
            lines.append("|---|---|---|---|---|---|---|")
            for k in custody_keys:
                fp_short = str(k.get("fingerprint_sha256", ""))[:16] + "..."
                lines.append(
                    f"| `{k['key_id']}` | v{k['version']} | {k['key_type']} "
                    f"| {k['threshold_k']}-of-{k['total_shares_n']} | {k['status']} "
                    f"| {k['expires_utc']} | `{fp_short}` |"
                )
            if custody_events:
                lines.append("")
                lines.append(f"Recorded lifecycle audit events: **{len(custody_events)}**.")
        else:
            lines.append("No keys were split into threshold custody in this session.")
        lines.append("")

    return "\n".join(lines)
