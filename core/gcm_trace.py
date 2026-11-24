"""
Module 3b: AES-256-GCM step-by-step trace (for the live encrypt / decrypt visualiser).

AES-GCM normally runs as one opaque call. This module re-computes every internal step
so the interface can show what really happens, and then checks the result against the
real `cryptography` AESGCM implementation (`matches_library`), so nothing shown is a mock-up.

Steps of GCM (NIST SP 800-38D), for a 96-bit nonce and no additional data:

  Encrypt
    1. Split the message into 16-byte blocks.
    2. Build one counter block per message block:  nonce (12 bytes) || counter (4 bytes, starts at 2).
    3. Encrypt every counter block with AES-256 -> "keystream" block.
    4. XOR each message block with its keystream block -> ciphertext block.
    5. Authenticate: H = AES(0^128); GHASH walks over the ciphertext blocks and a final length block,
       then the result is XORed with AES(nonce || 1) -> 128-bit authentication tag.
  Decrypt
    6. Recompute the tag from the received ciphertext and compare it with the received tag.
    7. Only if the tags match: XOR ciphertext with the same keystream -> plaintext released.
       If a single bit was changed the tags differ and nothing is decrypted.

The AES block function is used only to display the intermediate values; the final
encryption / decryption in the application still uses AESGCM from `cryptography`.
"""

import hmac
import os
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOCK_SIZE = 16
MAX_TRACE_BYTES = 64  # keeps the animation readable (4 blocks)

_GCM_R = 0xE1 << 120  # reduction constant of GF(2^128) in GCM bit order


def _aes_block(key: bytes, block: bytes) -> bytes:
    """Raw AES-256 on one 16-byte block (used only to show intermediate values)."""
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _gf_mult(x: int, y: int) -> int:
    """Multiplication in GF(2^128) exactly as defined for GHASH in NIST SP 800-38D."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = ((v >> 1) ^ _GCM_R) if (v & 1) else (v >> 1)
    return z


def _chunks(data: bytes) -> List[bytes]:
    return [data[i:i + BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]


def _pad16(block: bytes) -> bytes:
    return block + bytes(BLOCK_SIZE - len(block))


def _ghash_steps(h: bytes, ciphertext: bytes) -> List[Dict[str, str]]:
    """GHASH over (no AAD, ciphertext, length block); returns every chaining step."""
    h_int = int.from_bytes(h, "big")
    y = 0
    steps: List[Dict[str, str]] = []
    for idx, block in enumerate(_chunks(ciphertext), start=1):
        padded = _pad16(block)
        y = _gf_mult(y ^ int.from_bytes(padded, "big"), h_int)
        steps.append({
            "label": f"Ciphertext block {idx}",
            "block_hex": padded.hex(),
            "y_hex": y.to_bytes(BLOCK_SIZE, "big").hex(),
        })
    length_block = (0).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    y = _gf_mult(y ^ int.from_bytes(length_block, "big"), h_int)
    steps.append({
        "label": "Length block (0 bits of extra data | message bits)",
        "block_hex": length_block.hex(),
        "y_hex": y.to_bytes(BLOCK_SIZE, "big").hex(),
    })
    return steps


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def build_gcm_trace(
    key: bytes,
    plaintext: bytes,
    tamper: bool = False,
    nonce: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Runs AES-256-GCM encryption and decryption of `plaintext` and returns every
    intermediate value. With tamper=True one bit of the ciphertext is flipped before the
    receiver decrypts, which demonstrates that GCM refuses to release the plaintext.
    """
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte key.")
    if not plaintext:
        raise ValueError("Message is empty.")
    if len(plaintext) > MAX_TRACE_BYTES:
        raise ValueError(f"Message too long for the live visualiser (max {MAX_TRACE_BYTES} bytes).")

    nonce = nonce if nonce is not None else os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("GCM nonce must be 12 bytes (96 bits).")

    # ---- Encrypt side -------------------------------------------------------------
    p_blocks = _chunks(plaintext)
    enc_blocks: List[Dict[str, Any]] = []
    cipher_parts: List[bytes] = []
    keystreams: List[bytes] = []
    for idx, p_block in enumerate(p_blocks, start=1):
        counter_value = idx + 1  # counter 1 is reserved for the tag
        counter_block = nonce + counter_value.to_bytes(4, "big")
        keystream = _aes_block(key, counter_block)
        c_block = _xor(p_block, keystream[: len(p_block)])
        keystreams.append(keystream)
        cipher_parts.append(c_block)
        enc_blocks.append({
            "index": idx,
            "plain_hex": p_block.hex(),
            "plain_text": _text(p_block),
            "counter_value": counter_value,
            "counter_block_hex": counter_block.hex(),
            "keystream_hex": keystream[: len(p_block)].hex(),
            "cipher_hex": c_block.hex(),
        })
    ciphertext = b"".join(cipher_parts)

    h = _aes_block(key, bytes(BLOCK_SIZE))
    j0 = nonce + (1).to_bytes(4, "big")
    ej0 = _aes_block(key, j0)
    enc_steps = _ghash_steps(h, ciphertext)
    ghash_final = bytes.fromhex(enc_steps[-1]["y_hex"])
    tag = _xor(ghash_final, ej0)

    library_output = AESGCM(key).encrypt(nonce, plaintext, None)
    matches_library = bool(library_output == ciphertext + tag)

    # ---- Decrypt side (receiver) --------------------------------------------------
    received_cipher = bytearray(ciphertext)
    if tamper:
        received_cipher[0] ^= 0x01  # flip a single bit
    received_cipher = bytes(received_cipher)
    received_tag = tag

    dec_steps = _ghash_steps(h, received_cipher)
    recomputed_tag = _xor(bytes.fromhex(dec_steps[-1]["y_hex"]), ej0)
    tag_valid = bool(hmac.compare_digest(recomputed_tag, received_tag))

    try:
        AESGCM(key).decrypt(nonce, received_cipher + received_tag, None)
        library_accepts = True
    except InvalidTag:
        library_accepts = False

    dec_blocks: List[Dict[str, Any]] = []
    plain_parts: List[bytes] = []
    for idx, c_block in enumerate(_chunks(received_cipher), start=1):
        keystream = keystreams[idx - 1][: len(c_block)]
        p_block = _xor(c_block, keystream)
        plain_parts.append(p_block)
        dec_blocks.append({
            "index": idx,
            "cipher_hex": c_block.hex(),
            "keystream_hex": keystream.hex(),
            "plain_hex": p_block.hex(),
            "plain_text": _text(p_block),
        })
    recovered = b"".join(plain_parts)

    return {
        "success": True,
        "algorithm": "AES-256-GCM",
        "message_bytes": len(plaintext),
        "num_blocks": len(p_blocks),
        "nonce_hex": nonce.hex(),
        "plaintext_text": _text(plaintext),
        "plaintext_hex": plaintext.hex(),
        "encrypt": {
            "blocks": enc_blocks,
            "h_hex": h.hex(),
            "j0_hex": j0.hex(),
            "ej0_hex": ej0.hex(),
            "ghash_steps": enc_steps,
            "ghash_final_hex": ghash_final.hex(),
            "tag_hex": tag.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "wire_hex": (ciphertext + tag).hex(),
        },
        "decrypt": {
            "tampered": bool(tamper),
            "received_cipher_hex": received_cipher.hex(),
            "received_tag_hex": received_tag.hex(),
            "ghash_steps": dec_steps,
            "recomputed_tag_hex": recomputed_tag.hex(),
            "tag_valid": tag_valid,
            "library_accepts": library_accepts,
            "blocks": dec_blocks,
            # Plaintext is only released when the tag is valid, exactly like real GCM.
            "plaintext_text": _text(recovered) if tag_valid else None,
            "plaintext_hex": recovered.hex() if tag_valid else None,
            "withheld_hex": None if tag_valid else recovered.hex(),
        },
        "matches_library": matches_library,
        "gcm_verified": bool(tag_valid and library_accepts and recovered == plaintext),
    }
