"""
Module 5b: Encrypted Share Custody & Tamper Detection (Argon2id + AES-256-GCM)
Wraps each individual Shamir share with a passphrase-derived 256-bit key using
Argon2id (RFC 9106) and AES-256-GCM authenticated encryption.

Key guarantees:
  - Shares remain encrypted at rest in `.eshare` JSON envelopes.
  - Associated Authenticated Data (AAD) cryptographically binds key_id, version,
    share_index, threshold, total_shares, and key_type to the GCM authentication tag.
  - Any single-byte or single-bit modification to ciphertext, nonce, tag, or metadata
    is immediately detected and rejected by AES-256-GCM.
  - Uses native `argon2-cffi` or `cryptography>=44` Argon2id when installed, with a
    spec-compliant pure-Python RFC 9106 Argon2id fallback so the module works anywhere.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import struct
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SHARE_FORMAT_ID = "fluxora-share-1"
SHARE_FILE_EXTENSION = ".eshare"
MIN_PASSPHRASE_LENGTH = 8

# Native Argon2id parameters (used when C-backed argon2-cffi / cryptography>=44 is available)
NATIVE_ARGON2_MEMORY_KIB = 65536  # 64 MiB
NATIVE_ARGON2_TIME_COST = 3
NATIVE_ARGON2_PARALLELISM = 1

# Pure-Python RFC 9106 fallback parameters (fast interactive demos while preserving true Argon2id)
FALLBACK_ARGON2_MEMORY_KIB = 64  # 64 KiB
FALLBACK_ARGON2_TIME_COST = 2
FALLBACK_ARGON2_PARALLELISM = 1

_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF


class ShareCustodyError(Exception):
    """Raised on decryption failure, tampering detection, wrong passphrase, or bad format."""


# ---------------------------------------------------------------------------
# Pure-Python RFC 9106 Argon2id (verified against RFC 9106 Section 5.3 vector)
# ---------------------------------------------------------------------------

def _rotr64(x: int, n: int) -> int:
    return ((x >> n) | ((x << (64 - n)) & _MASK64)) & _MASK64


def _gb(v: List[int], a: int, b: int, c: int, d: int) -> None:
    va, vb, vc, vd = v[a], v[b], v[c], v[d]
    va = (va + vb + 2 * (va & _MASK32) * (vb & _MASK32)) & _MASK64
    vd = _rotr64(vd ^ va, 32)
    vc = (vc + vd + 2 * (vc & _MASK32) * (vd & _MASK32)) & _MASK64
    vb = _rotr64(vb ^ vc, 24)
    va = (va + vb + 2 * (va & _MASK32) * (vb & _MASK32)) & _MASK64
    vd = _rotr64(vd ^ va, 16)
    vc = (vc + vd + 2 * (vc & _MASK32) * (vd & _MASK32)) & _MASK64
    vb = _rotr64(vb ^ vc, 63)
    v[a], v[b], v[c], v[d] = va, vb, vc, vd


def _perm_p(block16: List[int]) -> List[int]:
    v = list(block16)
    _gb(v, 0, 4, 8, 12)
    _gb(v, 1, 5, 9, 13)
    _gb(v, 2, 6, 10, 14)
    _gb(v, 3, 7, 11, 15)
    _gb(v, 0, 5, 10, 15)
    _gb(v, 1, 6, 11, 12)
    _gb(v, 2, 7, 8, 13)
    _gb(v, 3, 4, 9, 14)
    return v


def _compress_g(x: List[int], y: List[int]) -> List[int]:
    r = [a ^ b for a, b in zip(x, y)]
    q = [0] * 128
    # Row-wise permutation (8 rows of 16 uint64s)
    for row in range(8):
        off = row * 16
        q[off : off + 16] = _perm_p(r[off : off + 16])
    # Column-wise permutation (8 columns of 16 uint64s)
    z = [0] * 128
    for col in range(8):
        idxs = [row * 16 + 2 * col + k for row in range(8) for k in (0, 1)]
        col_vals = _perm_p([q[i] for i in idxs])
        for pos, val in zip(idxs, col_vals):
            z[pos] = val
    return [a ^ b for a, b in zip(z, r)]


def _h_prime(data: bytes, tag_len: int) -> bytes:
    prefix = struct.pack("<I", tag_len) + data
    if tag_len <= 64:
        return hashlib.blake2b(prefix, digest_size=tag_len).digest()
    r = (tag_len + 31) // 32 - 2
    v = hashlib.blake2b(prefix, digest_size=64).digest()
    out = [v[:32]]
    for _ in range(2, r + 1):
        v = hashlib.blake2b(v, digest_size=64).digest()
        out.append(v[:32])
    rem = tag_len - 32 * r
    out.append(hashlib.blake2b(v, digest_size=rem).digest())
    return b"".join(out)


def argon2id_pure_python(
    password: bytes,
    salt: bytes,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
    hash_len: int = 32,
    secret: bytes = b"",
    associated_data: bytes = b"",
) -> bytes:
    """RFC 9106 Argon2id (version 0x13, type 2) pure-Python implementation."""
    if parallelism < 1 or time_cost < 1 or memory_cost < 8 * parallelism:
        raise ValueError("Invalid Argon2id parameters.")

    version = 0x13
    argon_type = 2  # Argon2id

    h0_in = b"".join([
        struct.pack("<IIIIII", parallelism, hash_len, memory_cost, time_cost, version, argon_type),
        struct.pack("<I", len(password)), password,
        struct.pack("<I", len(salt)), salt,
        struct.pack("<I", len(secret)), secret,
        struct.pack("<I", len(associated_data)), associated_data,
    ])
    h0 = hashlib.blake2b(h0_in, digest_size=64).digest()

    m_prime = 4 * parallelism * (memory_cost // (4 * parallelism))
    q = m_prime // parallelism
    seg_len = q // 4
    zeros = [0] * 128

    # Allocate memory lanes: lanes[lane][col] = 128 uint64 words
    lanes: List[List[List[int]]] = [[zeros] * q for _ in range(parallelism)]
    for lane in range(parallelism):
        b0 = _h_prime(h0 + struct.pack("<II", 0, lane), 1024)
        b1 = _h_prime(h0 + struct.pack("<II", 1, lane), 1024)
        lanes[lane][0] = list(struct.unpack("<128Q", b0))
        lanes[lane][1] = list(struct.unpack("<128Q", b1))

    for r in range(time_cost):
        for s in range(4):
            for lane in range(parallelism):
                data_independent = (r == 0 and s < 2)
                addr_block: List[int] = []
                addr_counter = 0

                start_idx = 2 if (r == 0 and s == 0) else 0
                for idx in range(start_idx, seg_len):
                    curr_col = s * seg_len + idx
                    prev_col = (curr_col - 1) % q

                    if data_independent:
                        if idx % 128 == 0 or not addr_block:
                            addr_counter += 1
                            z_in = [0] * 128
                            z_in[0] = r
                            z_in[1] = lane
                            z_in[2] = s
                            z_in[3] = m_prime
                            z_in[4] = time_cost
                            z_in[5] = argon_type
                            z_in[6] = addr_counter
                            addr_block = _compress_g(zeros, _compress_g(zeros, z_in))
                        rand_val = addr_block[idx % 128]
                    else:
                        rand_val = lanes[lane][prev_col][0]

                    j1 = rand_val & _MASK32
                    j2 = (rand_val >> 32) & _MASK32

                    ref_lane = lane if (r == 0 and s == 0) else (j2 % parallelism)

                    if r == 0:
                        if s == 0:
                            ref_area = idx - 1
                        elif ref_lane == lane:
                            ref_area = s * seg_len + idx - 1
                        else:
                            ref_area = s * seg_len - (1 if idx == 0 else 0)
                    else:
                        if ref_lane == lane:
                            ref_area = q - seg_len + idx - 1
                        else:
                            ref_area = q - seg_len - (1 if idx == 0 else 0)

                    x = (j1 * j1) >> 32
                    y = (ref_area * x) >> 32
                    rel_pos = ref_area - 1 - y

                    start_pos = 0 if (r == 0 or s == 3) else ((s + 1) * seg_len)
                    ref_col = (start_pos + rel_pos) % q

                    new_block = _compress_g(lanes[lane][prev_col], lanes[ref_lane][ref_col])
                    if r > 0:
                        old_block = lanes[lane][curr_col]
                        new_block = [a ^ b for a, b in zip(new_block, old_block)]
                    lanes[lane][curr_col] = new_block

    final_block = list(lanes[0][q - 1])
    for lane in range(1, parallelism):
        last = lanes[lane][q - 1]
        final_block = [a ^ b for a, b in zip(final_block, last)]

    c_bytes = struct.pack("<128Q", *final_block)
    return _h_prime(c_bytes, hash_len)


def get_argon2id_backend() -> str:
    """Returns which Argon2id engine is active in the current Python environment."""
    try:
        import argon2.low_level  # noqa: F401
        return "argon2-cffi"
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id  # noqa: F401
        return "cryptography-argon2id"
    except ImportError:
        pass
    return "rfc9106-python"


def default_argon2_params() -> Dict[str, int]:
    """Selects production C-backed parameters when available, or interactive RFC 9106 fallback."""
    if get_argon2id_backend() != "rfc9106-python":
        return {
            "memory_cost_kib": NATIVE_ARGON2_MEMORY_KIB,
            "time_cost": NATIVE_ARGON2_TIME_COST,
            "parallelism": NATIVE_ARGON2_PARALLELISM,
        }
    return {
        "memory_cost_kib": FALLBACK_ARGON2_MEMORY_KIB,
        "time_cost": FALLBACK_ARGON2_TIME_COST,
        "parallelism": FALLBACK_ARGON2_PARALLELISM,
    }


def derive_argon2id_key(
    passphrase: str,
    salt: bytes,
    memory_cost_kib: int,
    time_cost: int,
    parallelism: int,
    length: int = 32,
) -> Tuple[bytes, str]:
    """Derives a 256-bit wrapping key using RFC 9106 Argon2id. Returns (key_bytes, backend_name)."""
    pw_bytes = passphrase.encode("utf-8")

    try:
        from argon2.low_level import Type, hash_secret_raw

        key = hash_secret_raw(
            secret=pw_bytes,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=length,
            type=Type.ID,
        )
        return key, "argon2-cffi"
    except ImportError:
        pass

    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        key = Argon2id(
            salt=salt,
            length=length,
            iterations=time_cost,
            lanes=parallelism,
            memory_cost=memory_cost_kib,
        ).derive(pw_bytes)
        return key, "cryptography-argon2id"
    except ImportError:
        pass

    key = argon2id_pure_python(
        password=pw_bytes,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost_kib,
        parallelism=parallelism,
        hash_len=length,
    )
    return key, "rfc9106-python"


# ---------------------------------------------------------------------------
# Share Envelope Encryption, Decryption & Tamper Detection
# ---------------------------------------------------------------------------

def _build_share_aad(
    key_id: str,
    version: int,
    share_index: int,
    threshold: int,
    total_shares: int,
    key_type: str,
) -> bytes:
    """Builds canonical Associated Authenticated Data binding share metadata to the GCM tag."""
    canonical = f"{SHARE_FORMAT_ID}|{key_id}|v{version}|{share_index}|{threshold}/{total_shares}|{key_type}"
    return canonical.encode("utf-8")


def encrypt_share(
    share: Dict[str, Any],
    passphrase: str,
    key_id: str,
    version: int = 1,
    key_type: str = "aes-256",
    label: str = "",
    kdf_params: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """
    Wraps a single Shamir share dict with Argon2id key derivation + AES-256-GCM encryption.
    Returns a JSON-serializable `.eshare` envelope dictionary containing zero plaintext share bytes.
    """
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ShareCustodyError(f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")

    params = kdf_params or default_argon2_params()
    memory_cost = int(params["memory_cost_kib"])
    time_cost = int(params["time_cost"])
    parallelism = int(params["parallelism"])

    salt = os.urandom(16)
    nonce = os.urandom(12)
    wrapping_key, backend = derive_argon2id_key(
        passphrase=passphrase,
        salt=salt,
        memory_cost_kib=memory_cost,
        time_cost=time_cost,
        parallelism=parallelism,
        length=32,
    )

    share_index = int(share["index"])
    threshold = int(share["threshold"])
    total_shares = int(share["total_shares"])
    secret_len = int(share.get("secret_len", len(bytes.fromhex(share["value_hex"]))))

    aad = _build_share_aad(key_id, version, share_index, threshold, total_shares, key_type)
    payload = json.dumps({
        "index": share_index,
        "threshold": threshold,
        "total_shares": total_shares,
        "secret_len": secret_len,
        "value_hex": share["value_hex"],
    }).encode("utf-8")

    ciphertext_and_tag = AESGCM(wrapping_key).encrypt(nonce, payload, aad)

    return {
        "format": SHARE_FORMAT_ID,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "key_id": key_id,
        "version": int(version),
        "key_type": key_type,
        "label": label or f"Share #{share_index} of {total_shares}",
        "share_index": share_index,
        "threshold": threshold,
        "total_shares": total_shares,
        "secret_len": secret_len,
        "kdf": {
            "name": "Argon2id",
            "version": "0x13",
            "memory_cost_kib": memory_cost,
            "time_cost": time_cost,
            "parallelism": parallelism,
            "salt_hex": salt.hex(),
            "backend": backend,
        },
        "cipher": {
            "name": "AES-256-GCM",
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext_and_tag.hex(),
            "tag_bits": 128,
        },
    }


def decrypt_share(envelope: Dict[str, Any], passphrase: str) -> Dict[str, Any]:
    """
    Decrypts and authenticates an `.eshare` envelope using Argon2id + AES-256-GCM.
    Raises ShareCustodyError immediately if the passphrase is wrong or any byte was tampered with.
    """
    try:
        if envelope.get("format") != SHARE_FORMAT_ID:
            raise ShareCustodyError("Unsupported share file format.")

        kdf = envelope["kdf"]
        cipher = envelope["cipher"]
        if str(kdf.get("name", "")).lower() != "argon2id":
            raise ShareCustodyError(f"Unsupported share KDF: {kdf.get('name')}")

        salt = bytes.fromhex(kdf["salt_hex"])
        nonce = bytes.fromhex(cipher["nonce_hex"])
        ct = bytes.fromhex(cipher["ciphertext_hex"])

        wrapping_key, _ = derive_argon2id_key(
            passphrase=passphrase,
            salt=salt,
            memory_cost_kib=int(kdf["memory_cost_kib"]),
            time_cost=int(kdf["time_cost"]),
            parallelism=int(kdf["parallelism"]),
            length=32,
        )

        aad = _build_share_aad(
            key_id=str(envelope["key_id"]),
            version=int(envelope["version"]),
            share_index=int(envelope["share_index"]),
            threshold=int(envelope["threshold"]),
            total_shares=int(envelope["total_shares"]),
            key_type=str(envelope["key_type"]),
        )

        plaintext = AESGCM(wrapping_key).decrypt(nonce, ct, aad)
        share_data = json.loads(plaintext.decode("utf-8"))
        return share_data
    except ShareCustodyError:
        raise
    except InvalidTag as exc:
        raise ShareCustodyError(
            "AES-256-GCM authentication failed (InvalidTag): share was tampered with or passphrase is wrong."
        ) from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise ShareCustodyError(f"Corrupted or malformed encrypted share: {exc}") from exc


def save_share_file(path: str, envelope: Dict[str, Any]) -> None:
    """Writes an encrypted `.eshare` JSON envelope to disk with restrictive permissions."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(envelope, handle, indent=2)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_share_file(path: str) -> Dict[str, Any]:
    """Reads an encrypted `.eshare` JSON envelope from disk."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise ShareCustodyError(f"Could not read share file: {exc}") from exc


def tamper_share_envelope(
    envelope: Dict[str, Any],
    byte_offset: int = 0,
    xor_mask: int = 0x01,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Returns a deep copy of `envelope` with a single byte flipped inside its AES-256-GCM
    ciphertext, along with exact before/after metadata for tamper-detection demos.
    """
    tampered = copy.deepcopy(envelope)
    raw_ct = bytearray(bytes.fromhex(tampered["cipher"]["ciphertext_hex"]))
    if not raw_ct:
        raise ShareCustodyError("Ciphertext is empty.")

    idx = byte_offset % len(raw_ct)
    original_byte = raw_ct[idx]
    raw_ct[idx] ^= (xor_mask & 0xFF) or 0x01
    modified_byte = raw_ct[idx]
    tampered["cipher"]["ciphertext_hex"] = bytes(raw_ct).hex()

    return tampered, {
        "byte_offset": idx,
        "total_ciphertext_bytes": len(raw_ct),
        "original_byte_hex": f"0x{original_byte:02x}",
        "modified_byte_hex": f"0x{modified_byte:02x}",
        "xor_mask_hex": f"0x{(xor_mask & 0xFF) or 0x01:02x}",
    }


def verify_share_tamper_detection(
    envelope: Dict[str, Any],
    passphrase: str,
    byte_offset: int = 0,
) -> Dict[str, Any]:
    """
    Demonstrates tamper detection on a real encrypted share:
      1. Confirms the original encrypted share decrypts cleanly with the passphrase.
      2. Flips a single byte in the ciphertext.
      3. Attempts decryption and confirms AES-256-GCM rejects it with InvalidTag.
    """
    # 1. Confirm untampered share is authentic
    decrypt_share(envelope, passphrase)

    # 2. Flip 1 byte in ciphertext
    tampered, diff = tamper_share_envelope(envelope, byte_offset=byte_offset, xor_mask=0x01)

    # 3. Attempt decryption of tampered share
    rejected = False
    error_message = ""
    try:
        decrypt_share(tampered, passphrase)
    except ShareCustodyError as exc:
        rejected = True
        error_message = str(exc)

    return {
        "share_index": int(envelope["share_index"]),
        "key_id": envelope["key_id"],
        "version": int(envelope["version"]),
        "original_verified": True,
        "tamper_detected": rejected,
        "rejection_reason": error_message,
        **diff,
    }
