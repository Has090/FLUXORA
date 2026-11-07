"""
Key Vault storage (new in the desktop version).

Saves the derived secrets to a local file so the software is a real "vault" and not just
a screen that prints hex. The file is protected with a user passphrase:

    passphrase --scrypt--> 256-bit key --AES-256-GCM--> encrypted secrets

The public key is stored in clear text (it is public) and is also bound into the AES-GCM
authentication data, so changing it inside the file makes decryption fail.
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

FORMAT_ID = "entropyvault-1"
FILE_EXTENSION = ".evault"
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
MIN_PASSPHRASE_LENGTH = 8


class VaultFileError(Exception):
    """Raised for wrong passphrase, corrupted file or unsupported format."""


def _scrypt_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def public_key_pem(ecdsa_public_key_hex: str) -> bytes:
    """Converts the uncompressed-point public key (hex) from keyderive into a PEM file body."""
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(ecdsa_public_key_hex)
    )
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def save_vault(path: str, passphrase: str, vault: Dict[str, Any]) -> None:
    """Encrypts the secrets from keyderive.derive_keys_and_streams() and writes them to path."""
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise VaultFileError(f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.")

    secrets_blob = json.dumps(
        {
            "aes_key_hex": vault["aes_key_hex"],
            "ecdsa_private_key_hex": vault["ecdsa_private_key_hex"],
            "signature_nonce_128_hex": vault["signature_nonce_128_hex"],
            "hkdf_salt_hex": vault["salt_hex"],
        }
    ).encode("utf-8")

    scrypt_salt = os.urandom(16)
    gcm_nonce = os.urandom(12)
    key = _scrypt_key(passphrase, scrypt_salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    aad = (FORMAT_ID + vault["ecdsa_public_key_hex"]).encode("ascii")
    ciphertext = AESGCM(key).encrypt(gcm_nonce, secrets_blob, aad)

    document = {
        "format": FORMAT_ID,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entropy_sources": list(vault.get("passing_source_names", [])),
        "ecdsa_public_key_hex": vault["ecdsa_public_key_hex"],
        "kdf": {
            "name": "scrypt",
            "n": SCRYPT_N,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "salt_hex": scrypt_salt.hex(),
        },
        "cipher": {
            "name": "AES-256-GCM",
            "nonce_hex": gcm_nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
        },
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
    try:
        os.chmod(path, 0o600)  # owner-only on Linux/macOS; harmless no-op on Windows
    except OSError:
        pass


def load_vault(path: str, passphrase: str) -> Dict[str, Any]:
    """Reads and decrypts a .evault file. Raises VaultFileError on any problem."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
        if document.get("format") != FORMAT_ID:
            raise VaultFileError("This is not an Entropy Vault file (unknown format).")
        kdf = document["kdf"]
        cipher = document["cipher"]
        key = _scrypt_key(
            passphrase,
            bytes.fromhex(kdf["salt_hex"]),
            int(kdf["n"]),
            int(kdf["r"]),
            int(kdf["p"]),
        )
        aad = (FORMAT_ID + document["ecdsa_public_key_hex"]).encode("ascii")
        plaintext = AESGCM(key).decrypt(
            bytes.fromhex(cipher["nonce_hex"]),
            bytes.fromhex(cipher["ciphertext_hex"]),
            aad,
        )
        secrets_data = json.loads(plaintext.decode("utf-8"))
    except VaultFileError:
        raise
    except InvalidTag:
        raise VaultFileError("Wrong passphrase, or the vault file was modified.")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise VaultFileError(f"Could not read the vault file: {exc}")

    secrets_data["ecdsa_public_key_hex"] = document["ecdsa_public_key_hex"]
    secrets_data["created_utc"] = document.get("created_utc", "")
    secrets_data["entropy_sources"] = document.get("entropy_sources", [])
    return secrets_data
