"""
Module 3: Cryptographic Extraction & Key Derivation
Concatenates passing entropy sources as IKM, runs RFC 5869 HKDF-SHA256 with a random salt,
derives an AES-256 key, an ECDSA P-256 key pair, a 128-bit signature nonce, and a 4,096-byte
NIST test stream (single HKDF call), and verifies the AES-256 key with AES-GCM encrypt/decrypt.
"""

import os
from typing import Any, Dict
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SECP256R1_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
NIST_STREAM_BYTES = 4096


def derive_keys_and_streams(
    passing_sources: Dict[str, bytes],
    sample_plaintext: bytes = b"CS3002 Information Security - HKDF Verified Key Test",
) -> Dict[str, Any]:
    """
    Concatenates data from passing sources as input keying material (IKM) and runs
    HKDF-SHA256 with a random salt to derive:
      - AES-256 key (32 bytes)
      - ECDSA P-256 key pair via ec.derive_private_key(int.from_bytes(...), ec.SECP256R1())
      - 128-bit signature nonce (16 bytes)
      - 4,096-byte HKDF stream for NIST SP 800-22 comparison (single HKDF(length=4096) call)
    Also performs an AES-GCM encrypt/decrypt check using a separate 12-byte (96-bit) nonce.
    """
    if not passing_sources:
        raise ValueError("No passing entropy sources available. Key generation is blocked.")

    ikm = b"".join(passing_sources.values())
    salt = os.urandom(32)

    # 1. Derive AES-256 key (32 bytes)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"aes-256-key",
    ).derive(ikm)

    # 2. Derive ECDSA P-256 key pair from HKDF output
    ecdsa_seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"ecdsa-p256-key",
    ).derive(ikm)
    private_value = int.from_bytes(ecdsa_seed, "big")
    if not (1 <= private_value < SECP256R1_ORDER):
        private_value = (private_value % (SECP256R1_ORDER - 1)) + 1

    ecdsa_private_key = ec.derive_private_key(private_value, ec.SECP256R1())
    ecdsa_public_key = ecdsa_private_key.public_key()

    ecdsa_priv_hex = f"{ecdsa_private_key.private_numbers().private_value:064x}"
    ecdsa_pub_hex = ecdsa_public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    ).hex()

    # 3. Derive 128-bit signature nonce (16 bytes)
    signature_nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=salt,
        info=b"signature-nonce-128",
    ).derive(ikm)

    # 4. Derive 4,096-byte stream for NIST tests with a single HKDF(length=4096) call
    hkdf_nist_stream = HKDF(
        algorithm=hashes.SHA256(),
        length=NIST_STREAM_BYTES,
        salt=salt,
        info=b"nist-stream",
    ).derive(ikm)

    # 5. Quick AES-GCM encrypt/decrypt check using a separate 12-byte (96-bit) nonce
    gcm_nonce_12b = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(gcm_nonce_12b, sample_plaintext, None)
    decrypted = aesgcm.decrypt(gcm_nonce_12b, ciphertext, None)

    return {
        "passing_source_names": list(passing_sources.keys()),
        "ikm": ikm,
        "raw_nist_stream": ikm[:NIST_STREAM_BYTES],
        "hkdf_nist_stream": hkdf_nist_stream,
        "salt_hex": salt.hex(),
        "aes_key": aes_key,
        "aes_key_hex": aes_key.hex(),
        "ecdsa_private_key_hex": ecdsa_priv_hex,
        "ecdsa_public_key_hex": ecdsa_pub_hex,
        "signature_nonce_128_hex": signature_nonce.hex(),
        "gcm_nonce_96_hex": gcm_nonce_12b.hex(),
        "gcm_ciphertext_hex": ciphertext.hex(),
        "gcm_decrypted_text": decrypted.decode("utf-8", errors="replace"),
        "gcm_verified": decrypted == sample_plaintext,
    }
