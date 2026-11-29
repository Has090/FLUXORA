"""
Module 5c: Key Lifecycle Management & Metadata Vault (SQLite + JSON Export)
Manages the full lifecycle of cryptographic keys produced downstream of Module 3
while storing ZERO plaintext key material anywhere in the vault database.

Capabilities:
  - Stores key metadata (key_id, version, fingerprint SHA-256, k-of-n policy, TTL,
    lifecycle state, rotation chain, source provenance) in SQLite.
  - Stores only Argon2id + AES-256-GCM encrypted `.eshare` envelopes (never plaintext keys).
  - Configurable Time-to-Live (TTL) expiration enforced dynamically on every access.
  - Manual revocation of compromised keys with audit reason and immediate access lockout.
  - Automated key rotation to fresh version (v+1) with fresh Shamir shares, salts, and nonces.
  - Immutable audit log of every creation, recovery, blocked access, tamper check,
    revocation, expiration, and rotation event.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

from core import shamir, share_custody

STATUS_ACTIVE = "ACTIVE"
STATUS_EXPIRED = "EXPIRED"
STATUS_REVOKED = "REVOKED"
STATUS_ROTATED = "ROTATED"

DEFAULT_TTL_SECONDS = 3600  # 1 hour default configurable TTL


class LifecycleVaultError(Exception):
    """Base error for Module 5 lifecycle vault operations."""


class LifecyclePolicyError(LifecycleVaultError):
    """Raised when access to a key is blocked because it is EXPIRED, REVOKED, or ROTATED."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def key_fingerprint(secret: bytes) -> str:
    """Computes a non-reversible SHA-256 fingerprint for integrity verification without storing plaintext."""
    return hashlib.sha256(secret).hexdigest()


class KeyLifecycleVault:
    """
    Lightweight SQLite-backed key metadata & encrypted share custody vault.
    Guarantees zero plaintext cryptographic keys are persisted in SQLite or JSON exports.
    """

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS key_records (
                    key_id TEXT PRIMARY KEY,
                    family_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    key_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    fingerprint_sha256 TEXT NOT NULL,
                    secret_len INTEGER NOT NULL,
                    threshold_k INTEGER NOT NULL,
                    total_shares_n INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    expires_utc TEXT NOT NULL,
                    ttl_seconds INTEGER NOT NULL,
                    revoked_utc TEXT,
                    revocation_reason TEXT,
                    rotated_from_id TEXT,
                    rotated_to_id TEXT,
                    source_names_json TEXT NOT NULL,
                    kdf_backend TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS encrypted_shares (
                    key_id TEXT NOT NULL,
                    share_index INTEGER NOT NULL,
                    envelope_json TEXT NOT NULL,
                    PRIMARY KEY (key_id, share_index),
                    FOREIGN KEY (key_id) REFERENCES key_records(key_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS lifecycle_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _log_event(self, key_id: str, event_type: str, outcome: str, detail: str) -> None:
        self._conn.execute(
            """
            INSERT INTO lifecycle_events (timestamp_utc, key_id, event_type, outcome, detail)
            VALUES (?, ?, ?, ?, ?)
            """,
            (_iso_utc(_utc_now()), key_id, event_type, outcome, detail),
        )
        self._conn.commit()

    def _refresh_status_if_expired(self, row: sqlite3.Row) -> str:
        """Dynamically transitions ACTIVE keys to EXPIRED once current UTC time passes expires_utc."""
        status = str(row["status"])
        if status == STATUS_ACTIVE:
            expires_dt = _parse_iso(row["expires_utc"])
            if _utc_now() >= expires_dt:
                status = STATUS_EXPIRED
                self._conn.execute(
                    "UPDATE key_records SET status = ? WHERE key_id = ? AND status = ?",
                    (STATUS_EXPIRED, row["key_id"], STATUS_ACTIVE),
                )
                self._log_event(
                    row["key_id"],
                    "TTL_EXPIRED",
                    "BLOCKED",
                    f"Key v{row['version']} reached TTL expiration at {row['expires_utc']}.",
                )
        return status

    def _serialize_key_row(self, row: sqlite3.Row) -> Dict[str, Any]:
        status = self._refresh_status_if_expired(row)
        expires_dt = _parse_iso(row["expires_utc"])
        remaining = max(0, int((expires_dt - _utc_now()).total_seconds()))
        if status != STATUS_ACTIVE:
            remaining = 0

        share_rows = self._conn.execute(
            "SELECT share_index, envelope_json FROM encrypted_shares WHERE key_id = ? ORDER BY share_index ASC",
            (row["key_id"],),
        ).fetchall()

        shares_meta: List[Dict[str, Any]] = []
        for srow in share_rows:
            env = json.loads(srow["envelope_json"])
            shares_meta.append({
                "share_index": int(srow["share_index"]),
                "label": env.get("label", f"Share #{srow['share_index']}"),
                "kdf": env["kdf"]["name"],
                "kdf_memory_kib": env["kdf"]["memory_cost_kib"],
                "kdf_time_cost": env["kdf"]["time_cost"],
                "kdf_backend": env["kdf"].get("backend", ""),
                "cipher": env["cipher"]["name"],
                "nonce_preview": env["cipher"]["nonce_hex"][:12] + "...",
                "ciphertext_bytes": len(bytes.fromhex(env["cipher"]["ciphertext_hex"])),
                "created_utc": env.get("created_utc", ""),
            })

        return {
            "key_id": row["key_id"],
            "family_id": row["family_id"],
            "version": int(row["version"]),
            "key_type": row["key_type"],
            "label": row["label"],
            "fingerprint_sha256": row["fingerprint_sha256"],
            "secret_len": int(row["secret_len"]),
            "threshold_k": int(row["threshold_k"]),
            "total_shares_n": int(row["total_shares_n"]),
            "status": status,
            "created_utc": row["created_utc"],
            "expires_utc": row["expires_utc"],
            "ttl_seconds": int(row["ttl_seconds"]),
            "ttl_remaining_seconds": remaining,
            "revoked_utc": row["revoked_utc"],
            "revocation_reason": row["revocation_reason"],
            "rotated_from_id": row["rotated_from_id"],
            "rotated_to_id": row["rotated_to_id"],
            "source_names": json.loads(row["source_names_json"]),
            "kdf_backend": row["kdf_backend"],
            "plaintext_stored": False,
            "shares": shares_meta,
        }

    # -----------------------------------------------------------------------
    # Registration (Split + Encrypt + Store Metadata Only)
    # -----------------------------------------------------------------------

    def register_key(
        self,
        secret: bytes,
        passphrase: str,
        threshold_k: int = 3,
        total_shares_n: int = 5,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        key_type: str = "aes-256",
        label: Optional[str] = None,
        source_names: Optional[Sequence[str]] = None,
        family_id: Optional[str] = None,
        version: int = 1,
        rotated_from_id: Optional[str] = None,
        kdf_params: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        """
        Splits `secret` into `total_shares_n` Shamir shares (threshold `threshold_k`),
        wraps each share with Argon2id + AES-256-GCM, and registers only metadata +
        encrypted share envelopes in SQLite. Zero plaintext key bytes are stored.
        """
        if not secret:
            raise LifecycleVaultError("Secret key material must not be empty.")
        if ttl_seconds < 1:
            raise LifecycleVaultError("TTL must be at least 1 second.")

        raw_shares = shamir.split_secret(secret, threshold=threshold_k, total_shares=total_shares_n)
        fam = family_id or f"key-{secrets.token_hex(4)}"
        key_id = f"{fam}-v{version}"
        key_label = label or f"{key_type.upper()} Custody Key (v{version})"

        envelopes: List[Dict[str, Any]] = []
        for sh in raw_shares:
            env = share_custody.encrypt_share(
                share=sh,
                passphrase=passphrase,
                key_id=key_id,
                version=version,
                key_type=key_type,
                kdf_params=kdf_params,
            )
            envelopes.append(env)

        now = _utc_now()
        expires = now + timedelta(seconds=int(ttl_seconds))
        fp = key_fingerprint(secret)
        backend = envelopes[0]["kdf"]["backend"]
        sources_list = list(source_names) if source_names else []

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO key_records (
                    key_id, family_id, version, key_type, label,
                    fingerprint_sha256, secret_len, threshold_k, total_shares_n,
                    status, created_utc, expires_utc, ttl_seconds,
                    revoked_utc, revocation_reason, rotated_from_id, rotated_to_id,
                    source_names_json, kdf_backend
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key_id, fam, int(version), key_type, key_label,
                    fp, len(secret), int(threshold_k), int(total_shares_n),
                    STATUS_ACTIVE, _iso_utc(now), _iso_utc(expires), int(ttl_seconds),
                    None, None, rotated_from_id, None,
                    json.dumps(sources_list), backend,
                ),
            )
            for env in envelopes:
                self._conn.execute(
                    """
                    INSERT INTO encrypted_shares (key_id, share_index, envelope_json)
                    VALUES (?, ?, ?)
                    """,
                    (key_id, int(env["share_index"]), json.dumps(env)),
                )
            self._log_event(
                key_id,
                "KEY_PROTECTED",
                "SUCCESS",
                f"Split {key_type.upper()} v{version} into {threshold_k}-of-{total_shares_n} Argon2id+AES-256-GCM shares (TTL {ttl_seconds}s). Zero plaintext stored.",
            )
            row = self._conn.execute("SELECT * FROM key_records WHERE key_id = ?", (key_id,)).fetchone()
            return self._serialize_key_row(row)

    # -----------------------------------------------------------------------
    # Querying Keys, Encrypted Shares & Audit Log
    # -----------------------------------------------------------------------

    def get_key(self, key_id: str) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM key_records WHERE key_id = ?", (key_id,)).fetchone()
            if row is None:
                raise LifecycleVaultError(f"Key '{key_id}' not found in custody vault.")
            return self._serialize_key_row(row)

    def list_keys(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM key_records ORDER BY created_utc DESC, version DESC"
            ).fetchall()
            return [self._serialize_key_row(r) for r in rows]

    def get_encrypted_share(self, key_id: str, share_index: int) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT envelope_json FROM encrypted_shares WHERE key_id = ? AND share_index = ?",
                (key_id, int(share_index)),
            ).fetchone()
            if row is None:
                raise LifecycleVaultError(f"Share #{share_index} for key '{key_id}' not found.")
            return json.loads(row["envelope_json"])

    def get_all_encrypted_shares(self, key_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT envelope_json FROM encrypted_shares WHERE key_id = ? ORDER BY share_index ASC",
                (key_id,),
            ).fetchall()
            if not rows:
                raise LifecycleVaultError(f"No shares found for key '{key_id}'.")
            return [json.loads(r["envelope_json"]) for r in rows]

    def get_audit_log(self, key_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            if key_id:
                rows = self._conn.execute(
                    "SELECT * FROM lifecycle_events WHERE key_id = ? ORDER BY id DESC LIMIT ?",
                    (key_id, int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM lifecycle_events ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "timestamp_utc": r["timestamp_utc"],
                    "key_id": r["key_id"],
                    "event_type": r["event_type"],
                    "outcome": r["outcome"],
                    "detail": r["detail"],
                }
                for r in rows
            ]

    # -----------------------------------------------------------------------
    # Reconstruction (Enforces Lifecycle Policy + Argon2id/GCM + Shamir k-of-n)
    # -----------------------------------------------------------------------

    def reconstruct_key(
        self,
        key_id: str,
        share_indices: Sequence[int],
        passphrase: str,
        override_envelopes: Optional[Dict[int, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Reconstructs a key strictly if:
          1. Key status is ACTIVE (not EXPIRED, REVOKED, or ROTATED).
          2. At least `k` distinct encrypted shares decrypt cleanly via Argon2id + AES-256-GCM.
          3. Shamir Lagrange interpolation recovers bytes matching the stored SHA-256 fingerprint.
        """
        with self._lock:
            meta = self.get_key(key_id)
            status = meta["status"]
            if status != STATUS_ACTIVE:
                reason = f"Access blocked: key '{key_id}' is {status}."
                if status == STATUS_REVOKED and meta.get("revocation_reason"):
                    reason += f" Reason: {meta['revocation_reason']}."
                self._log_event(key_id, "RECONSTRUCT_ATTEMPT", "BLOCKED", reason)
                raise LifecyclePolicyError(reason)

            unique_indices = list(dict.fromkeys(int(i) for i in share_indices))
            if len(unique_indices) < meta["threshold_k"]:
                msg = (
                    f"Threshold blocked: supplied {len(unique_indices)} share(s) ({unique_indices}), "
                    f"but key requires at least k={meta['threshold_k']}."
                )
                self._log_event(key_id, "RECONSTRUCT_ATTEMPT", "BLOCKED", msg)
                raise shamir.ShamirError(msg)

            decrypted_shares: List[Dict[str, Any]] = []
            for idx in unique_indices:
                if override_envelopes and idx in override_envelopes:
                    env = override_envelopes[idx]
                else:
                    env = self.get_encrypted_share(key_id, idx)
                try:
                    decrypted = share_custody.decrypt_share(env, passphrase)
                except share_custody.ShareCustodyError as exc:
                    self._log_event(
                        key_id,
                        "SHARE_DECRYPT_FAILED",
                        "REJECTED",
                        f"Share #{idx} failed Argon2id/AES-256-GCM verification: {exc}",
                    )
                    raise
                decrypted_shares.append(decrypted)

            recovered = shamir.reconstruct_secret(decrypted_shares, enforce_threshold=True)
            recovered_fp = key_fingerprint(recovered)
            fingerprint_ok = recovered_fp == meta["fingerprint_sha256"]
            if not fingerprint_ok:
                msg = "Reconstructed key fingerprint does not match vault metadata."
                self._log_event(key_id, "RECONSTRUCT_ATTEMPT", "REJECTED", msg)
                raise LifecycleVaultError(msg)

            self._log_event(
                key_id,
                "RECONSTRUCT_SUCCESS",
                "SUCCESS",
                f"Reconstructed {meta['key_type'].upper()} v{meta['version']} from shares {unique_indices} (k={meta['threshold_k']}/{meta['total_shares_n']}); SHA-256 fingerprint verified.",
            )
            return {
                "key_id": key_id,
                "version": meta["version"],
                "key_type": meta["key_type"],
                "used_share_indices": unique_indices,
                "threshold_k": meta["threshold_k"],
                "total_shares_n": meta["total_shares_n"],
                "recovered_key_bytes": recovered,
                "recovered_key_hex": recovered.hex(),
                "fingerprint_sha256": recovered_fp,
                "fingerprint_verified": fingerprint_ok,
            }

    # -----------------------------------------------------------------------
    # Live Demos Against Vault-Managed Keys (Theft Resistance & Tamper Detection)
    # -----------------------------------------------------------------------

    def run_theft_resistance_demo(
        self,
        key_id: str,
        passphrase: str,
        stolen_indices: Optional[Sequence[int]] = None,
    ) -> Dict[str, Any]:
        """
        Demo 2 (Theft Resistance):
        Uses k - 1 shares of a vault key, decrypts them with the passphrase to simulate
        an attacker who compromised k - 1 shares, and demonstrates both:
          - Guarded reconstruction is BLOCKED.
          - Forced Lagrange interpolation on k - 1 shares produces a completely wrong key
            whose SHA-256 fingerprint does not match and leaks zero information.
        """
        with self._lock:
            meta = self.get_key(key_id)
            k = meta["threshold_k"]
            all_envs = self.get_all_encrypted_shares(key_id)
            if len(all_envs) < k:
                raise LifecycleVaultError("Not enough shares stored to run theft-resistance demo.")

            # Decrypt k shares in memory solely to verify the real key for comparison metrics
            all_dec = [share_custody.decrypt_share(e, passphrase) for e in all_envs]
            real_secret = shamir.reconstruct_secret(all_dec[:k], enforce_threshold=True)

            if stolen_indices:
                chosen_idx = list(dict.fromkeys(int(i) for i in stolen_indices))
                if len(chosen_idx) >= k:
                    chosen_idx = chosen_idx[: max(1, k - 1)]
                dec_by_idx = {int(s["index"]): s for s in all_dec}
                stolen_shares = [dec_by_idx[i] for i in chosen_idx if i in dec_by_idx]
                if len(stolen_shares) < 1:
                    raise LifecycleVaultError("Selected share indices are invalid.")
                demo = shamir.demonstrate_theft_resistance(real_secret, stolen_shares, subset_size=len(stolen_shares))
            else:
                demo = shamir.demonstrate_theft_resistance(real_secret, all_dec, subset_size=max(1, k - 1))

            # Verify AES-GCM decryption with the attacker's interpolated key fails
            gcm_attack_failed = False
            if len(real_secret) == 32:
                from cryptography.exceptions import InvalidTag
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                nonce = os.urandom(12)
                ct = AESGCM(real_secret).encrypt(nonce, b"FLUXORA Threshold Custody Verification", None)
                attacker_key = bytes.fromhex(demo["attacker_interpolated_hex"])
                try:
                    AESGCM(attacker_key).decrypt(nonce, ct, None)
                except InvalidTag:
                    gcm_attack_failed = True
            else:
                gcm_attack_failed = not demo["matches_real_secret"]

            demo["key_id"] = key_id
            demo["version"] = meta["version"]
            demo["expected_fingerprint_sha256"] = meta["fingerprint_sha256"]
            demo["attacker_fingerprint_sha256"] = key_fingerprint(bytes.fromhex(demo["attacker_interpolated_hex"]))
            demo["gcm_decrypt_rejected"] = gcm_attack_failed

            self._log_event(
                key_id,
                "DEMO_THEFT_RESISTANCE",
                "BLOCKED",
                f"Attempted recovery with {demo['stolen_count']} of {k} required shares ({demo['stolen_share_indices']}): blocked with 0 key leakage.",
            )
            return demo

    def run_tamper_detection_demo(
        self,
        key_id: str,
        share_index: int,
        passphrase: str,
        byte_offset: int = 0,
    ) -> Dict[str, Any]:
        """
        Demo 3 (Tamper Detection):
        Flips a single byte inside an encrypted `.eshare` envelope and proves AES-256-GCM
        immediately detects and rejects the tampering without modifying the stored share.
        """
        with self._lock:
            self.get_key(key_id)
            env = self.get_encrypted_share(key_id, share_index)
            result = share_custody.verify_share_tamper_detection(env, passphrase, byte_offset=byte_offset)
            self._log_event(
                key_id,
                "DEMO_TAMPER_DETECTION",
                "REJECTED" if result["tamper_detected"] else "FAILED",
                f"Flipped byte #{result['byte_offset']} ({result['original_byte_hex']} -> {result['modified_byte_hex']}) in Share #{share_index}: AES-256-GCM rejected.",
            )
            return result

    # -----------------------------------------------------------------------
    # Lifecycle Controls: Expiration, Revocation & Rotation
    # -----------------------------------------------------------------------

    def revoke_key(self, key_id: str, reason: str = "Key marked compromised") -> Dict[str, Any]:
        """Manually revokes a key immediately so any subsequent reconstruction is blocked."""
        with self._lock:
            meta = self.get_key(key_id)
            now_iso = _iso_utc(_utc_now())
            self._conn.execute(
                """
                UPDATE key_records
                SET status = ?, revoked_utc = ?, revocation_reason = ?
                WHERE key_id = ?
                """,
                (STATUS_REVOKED, now_iso, reason, key_id),
            )
            self._log_event(
                key_id,
                "KEY_REVOKED",
                "REVOKED",
                f"Key v{meta['version']} manually revoked ({reason}). Access is now permanently blocked.",
            )
            return self.get_key(key_id)

    def expire_key_now(self, key_id: str) -> Dict[str, Any]:
        """Forces immediate TTL expiration on a key (for live expiration demonstrations)."""
        with self._lock:
            meta = self.get_key(key_id)
            if meta["status"] == STATUS_REVOKED:
                raise LifecyclePolicyError(f"Key '{key_id}' is already REVOKED.")
            past_iso = _iso_utc(_utc_now() - timedelta(seconds=1))
            self._conn.execute(
                """
                UPDATE key_records
                SET status = ?, expires_utc = ?
                WHERE key_id = ?
                """,
                (STATUS_EXPIRED, past_iso, key_id),
            )
            self._log_event(
                key_id,
                "KEY_EXPIRED",
                "EXPIRED",
                f"Key v{meta['version']} marked EXPIRED (TTL elapsed). Subsequent access is blocked.",
            )
            return self.get_key(key_id)

    def rotate_key(
        self,
        key_id: str,
        new_secret: bytes,
        passphrase: str,
        ttl_seconds: Optional[int] = None,
        threshold_k: Optional[int] = None,
        total_shares_n: Optional[int] = None,
        source_names: Optional[Sequence[str]] = None,
        kdf_params: Optional[Dict[str, int]] = None,
    ) -> Dict[str, Any]:
        """
        Rotates an existing key to version + 1 with fresh secret material, fresh Shamir shares,
        fresh Argon2id salts, and fresh AES-256-GCM nonces. Marks the superseded key ROTATED
        (unless it was already REVOKED, preserving the revocation record).
        """
        with self._lock:
            old_meta = self.get_key(key_id)
            family_id = old_meta["family_id"]
            # Find highest version in this family so multiple rotations never collide
            max_ver_row = self._conn.execute(
                "SELECT MAX(version) AS mv FROM key_records WHERE family_id = ?",
                (family_id,),
            ).fetchone()
            next_version = int(max_ver_row["mv"] or old_meta["version"]) + 1

            new_meta = self.register_key(
                secret=new_secret,
                passphrase=passphrase,
                threshold_k=threshold_k or old_meta["threshold_k"],
                total_shares_n=total_shares_n or old_meta["total_shares_n"],
                ttl_seconds=ttl_seconds or old_meta["ttl_seconds"],
                key_type=old_meta["key_type"],
                label=f"{old_meta['key_type'].upper()} Custody Key (v{next_version})",
                source_names=source_names if source_names is not None else old_meta["source_names"],
                family_id=family_id,
                version=next_version,
                rotated_from_id=key_id,
                kdf_params=kdf_params,
            )

            next_old_status = old_meta["status"] if old_meta["status"] == STATUS_REVOKED else STATUS_ROTATED
            self._conn.execute(
                "UPDATE key_records SET status = ?, rotated_to_id = ? WHERE key_id = ?",
                (next_old_status, new_meta["key_id"], key_id),
            )
            self._log_event(
                key_id,
                "KEY_ROTATED",
                "ROTATED",
                f"Rotated {key_id} ({next_old_status}) -> fresh {new_meta['key_id']} (v{next_version}).",
            )
            return {
                "previous_key": self.get_key(key_id),
                "new_key": self.get_key(new_meta["key_id"]),
            }

    # -----------------------------------------------------------------------
    # Zero-Plaintext JSON Metadata Export
    # -----------------------------------------------------------------------

    def export_metadata_json(self) -> str:
        """Exports the full vault metadata and audit log as JSON (guaranteed zero plaintext keys)."""
        with self._lock:
            payload = {
                "format": "fluxora-lifecycle-vault-1",
                "exported_utc": _iso_utc(_utc_now()),
                "plaintext_keys_stored": False,
                "keys": self.list_keys(),
                "audit_log": self.get_audit_log(limit=200),
            }
            return json.dumps(payload, indent=2)
