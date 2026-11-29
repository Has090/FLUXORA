"""Automated tests for Module 5: Threshold Key Protection & Lifecycle Management.

Covers:
  - Custom Shamir's Secret Sharing (k-of-n) over GF(2^8)
  - Argon2id (RFC 9106) + AES-256-GCM encrypted share custody & single-byte tamper detection
  - SQLite key lifecycle vault (zero plaintext stored, TTL expiry, revocation, rotation, audit log)
  - FastAPI Module 5 endpoints & Tab 5 UI hooks
"""

import itertools
import json
import os

import pytest

from core import lifecycle_vault, shamir, share_custody
from core.key_vault import keyderive


# ---------------------------------------------------------------------------
# 1. Custom Shamir's Secret Sharing over GF(2^8)
# ---------------------------------------------------------------------------

def test_gf256_field_laws_and_inverses():
    for a in range(1, 256):
        inv = shamir.gf_inv(a)
        assert shamir.gf_mul(a, inv) == 1
        assert shamir.gf_div(a, a) == 1
        assert shamir.gf_add(a, a) == 0


def test_shamir_3_of_5_reconstructs_from_every_valid_subset():
    secret = os.urandom(32)
    shares = shamir.split_secret(secret, threshold=3, total_shares=5)
    assert len(shares) == 5

    # Every combination of 3 out of 5 shares (all 10 subsets) must recover the exact key
    for subset in itertools.combinations(shares, 3):
        assert shamir.reconstruct_secret(subset) == secret

    # Any 4 or 5 shares also recover the exact key
    assert shamir.reconstruct_secret(shares[:4]) == secret
    assert shamir.reconstruct_secret(shares) == secret


def test_shamir_theft_resistance_with_k_minus_1_shares():
    secret = os.urandom(32)
    shares = shamir.split_secret(secret, threshold=3, total_shares=5)

    with pytest.raises(shamir.ShamirError):
        shamir.reconstruct_secret(shares[:2], enforce_threshold=True)

    demo = shamir.demonstrate_theft_resistance(secret, shares, subset_size=2)
    assert demo["guarded_blocked"] is True
    assert demo["matches_real_secret"] is False
    assert demo["consistent_byte0_candidates"] == 256
    assert demo["zero_information_leaked"] is True


def test_shamir_rejects_invalid_parameters_and_duplicates():
    with pytest.raises(shamir.ShamirError):
        shamir.split_secret(b"", 3, 5)
    with pytest.raises(shamir.ShamirError):
        shamir.split_secret(b"abc", 1, 3)
    with pytest.raises(shamir.ShamirError):
        shamir.split_secret(b"abc", 4, 3)

    shares = shamir.split_secret(os.urandom(16), threshold=2, total_shares=3)
    with pytest.raises(shamir.ShamirError):
        shamir.reconstruct_secret([shares[0], shares[0]])


# ---------------------------------------------------------------------------
# 2. Argon2id (RFC 9106) + AES-256-GCM Share Custody & Tamper Detection
# ---------------------------------------------------------------------------

def test_rfc9106_argon2id_official_test_vector():
    """Verifies pure-Python Argon2id matches RFC 9106 Section 5.3 vector exactly."""
    tag = share_custody.argon2id_pure_python(
        password=bytes([0x01] * 32),
        salt=bytes([0x02] * 16),
        time_cost=3,
        memory_cost=32,
        parallelism=4,
        hash_len=32,
        secret=bytes([0x03] * 8),
        associated_data=bytes([0x04] * 12),
    )
    assert tag.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"


def test_encrypted_share_roundtrip_wrong_passphrase_and_tampering(tmp_path):
    secret = os.urandom(32)
    shares = shamir.split_secret(secret, threshold=3, total_shares=5)
    env = share_custody.encrypt_share(shares[0], "correct-custody-pass", key_id="key-abc-v1", version=1)

    # Share file must not contain plaintext share bytes
    path = str(tmp_path / "share1.eshare")
    share_custody.save_share_file(path, env)
    raw_text = open(path, encoding="utf-8").read()
    assert shares[0]["value_hex"] not in raw_text

    loaded = share_custody.load_share_file(path)
    dec = share_custody.decrypt_share(loaded, "correct-custody-pass")
    assert dec["value_hex"] == shares[0]["value_hex"]

    # Wrong passphrase rejected
    with pytest.raises(share_custody.ShareCustodyError):
        share_custody.decrypt_share(loaded, "wrong-custody-pass")

    # Single-byte ciphertext tamper rejected
    tamper = share_custody.verify_share_tamper_detection(loaded, "correct-custody-pass", byte_offset=3)
    assert tamper["original_verified"] is True
    assert tamper["tamper_detected"] is True
    assert tamper["original_byte_hex"] != tamper["modified_byte_hex"]

    # AAD metadata tamper (changing share_index) rejected
    bad_meta = json.loads(raw_text)
    bad_meta["share_index"] = 99
    with pytest.raises(share_custody.ShareCustodyError):
        share_custody.decrypt_share(bad_meta, "correct-custody-pass")


# ---------------------------------------------------------------------------
# 3. SQLite Key Lifecycle Vault (Zero Plaintext, TTL, Revocation, Rotation)
# ---------------------------------------------------------------------------

def test_lifecycle_vault_stores_zero_plaintext_and_enforces_lifecycle(tmp_path):
    db_path = str(tmp_path / "custody.sqlite3")
    vault_db = lifecycle_vault.KeyLifecycleVault(db_path=db_path)
    try:
        derived = keyderive.derive_keys_and_streams({"Webcam Video": os.urandom(4096)})
        aes_key = derived["aes_key"]

        # Register key (3-of-5)
        meta = vault_db.register_key(
            secret=aes_key,
            passphrase="vault-custody-pass",
            threshold_k=3,
            total_shares_n=5,
            ttl_seconds=600,
            key_type="aes-256",
            source_names=["Webcam Video"],
        )
        key_id = meta["key_id"]
        assert meta["status"] == lifecycle_vault.STATUS_ACTIVE
        assert meta["plaintext_stored"] is False

        # Scan raw SQLite file bytes AND JSON export to prove ZERO plaintext key stored
        raw_db_bytes = open(db_path, "rb").read()
        assert aes_key not in raw_db_bytes
        assert aes_key.hex().encode("ascii") not in raw_db_bytes
        exported_json = vault_db.export_metadata_json()
        assert aes_key.hex() not in exported_json

        # Demo 1: Threshold recovery with 3 valid shares (#1, #3, #5)
        rec = vault_db.reconstruct_key(key_id, [1, 3, 5], "vault-custody-pass")
        assert rec["recovered_key_bytes"] == aes_key
        assert rec["fingerprint_verified"] is True

        # Demo 2: Theft resistance with 2 shares (k - 1)
        theft = vault_db.run_theft_resistance_demo(key_id, "vault-custody-pass")
        assert theft["zero_information_leaked"] is True
        assert theft["gcm_decrypt_rejected"] is True

        # Demo 3: Single-byte tamper detection on Share #2
        tamper = vault_db.run_tamper_detection_demo(key_id, 2, "vault-custody-pass")
        assert tamper["tamper_detected"] is True

        # Demo 4a: Expiration blocks reconstruction
        vault_db.expire_key_now(key_id)
        with pytest.raises(lifecycle_vault.LifecyclePolicyError):
            vault_db.reconstruct_key(key_id, [1, 2, 3], "vault-custody-pass")

        # Demo 4b: Revocation blocks reconstruction
        vault_db.revoke_key(key_id, reason="Compromised endpoint")
        assert vault_db.get_key(key_id)["status"] == lifecycle_vault.STATUS_REVOKED
        with pytest.raises(lifecycle_vault.LifecyclePolicyError):
            vault_db.reconstruct_key(key_id, [1, 2, 3], "vault-custody-pass")

        # Demo 4c: Rotation produces fresh active v2 with distinct key & shares
        new_aes = os.urandom(32)
        rot = vault_db.rotate_key(key_id, new_aes, "vault-custody-pass")
        v2 = rot["new_key"]
        assert v2["version"] == 2
        assert v2["status"] == lifecycle_vault.STATUS_ACTIVE
        assert v2["rotated_from_id"] == key_id
        rec_v2 = vault_db.reconstruct_key(v2["key_id"], [2, 4, 5], "vault-custody-pass")
        assert rec_v2["recovered_key_bytes"] == new_aes

        # Audit log recorded all operations
        events = vault_db.get_audit_log()
        event_types = {e["event_type"] for e in events}
        assert {"KEY_PROTECTED", "RECONSTRUCT_SUCCESS", "DEMO_THEFT_RESISTANCE", "DEMO_TAMPER_DETECTION", "KEY_REVOKED", "KEY_ROTATED"} <= event_types
    finally:
        vault_db.close()


# ---------------------------------------------------------------------------
# 4. FastAPI Module 5 API Integration
# ---------------------------------------------------------------------------

def test_module5_web_api_flow(monkeypatch):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    pytest.importorskip("cv2")
    from fastapi.testclient import TestClient
    from web import server

    monkeypatch.setattr(server, "state", server.BackendState())
    client = TestClient(server.app)

    # Requires Module 3 derived key first
    assert client.post("/api/custody/protect", json={"passphrase": "strong-passphrase"}).status_code == 400

    # Run Module 1-3 setup
    server.state.harvested = {"Webcam Video": os.urandom(4096)}
    server._run_analysis_internal()
    assert client.post("/api/derive").status_code == 200

    # Protect key (3-of-5)
    p = client.post(
        "/api/custody/protect",
        json={"key_type": "aes-256", "threshold_k": 3, "total_shares_n": 5, "ttl_seconds": 300, "passphrase": "strong-passphrase"},
    )
    assert p.status_code == 200
    key_id = p.json()["key"]["key_id"]

    # Reconstruct with 3 shares
    r = client.post(
        "/api/custody/reconstruct",
        json={"key_id": key_id, "share_indices": [1, 3, 5], "passphrase": "strong-passphrase"},
    )
    assert r.status_code == 200 and r.json()["matches_module3_key"] is True

    # Theft demo & Tamper demo
    assert client.post("/api/custody/demo/theft", json={"key_id": key_id, "passphrase": "strong-passphrase"}).json()["demo"]["zero_information_leaked"] is True
    assert client.post("/api/custody/demo/tamper", json={"key_id": key_id, "share_index": 2, "passphrase": "strong-passphrase"}).json()["demo"]["tamper_detected"] is True

    # Revoke -> blocked (403) -> Rotate to v2
    assert client.post("/api/custody/revoke", json={"key_id": key_id, "reason": "Compromised"}).status_code == 200
    assert client.post(
        "/api/custody/reconstruct",
        json={"key_id": key_id, "share_indices": [1, 2, 3], "passphrase": "strong-passphrase"},
    ).status_code == 403

    rot = client.post("/api/custody/rotate", json={"key_id": key_id, "passphrase": "strong-passphrase"})
    assert rot.status_code == 200 and rot.json()["new_key"]["version"] == 2

    # Download individual .eshare and metadata export
    assert client.get(f"/api/custody/share/{key_id}/1").status_code == 200
    meta_resp = client.get("/api/custody/metadata-export")
    assert meta_resp.status_code == 200 and '"plaintext_keys_stored": false' in meta_resp.text

    # UI HTML contains Tab 5 without violating existing checks
    html = open(os.path.join(os.path.dirname(server.__file__), "static", "index.html"), encoding="utf-8").read().lower()
    assert 'id="tab-custody"' in html and "key vault &amp; custody" in html
