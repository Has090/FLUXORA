"""Tests for the live AES-256-GCM walkthrough (core/gcm_trace.py)."""

import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.key_vault import gcm_trace


@pytest.mark.parametrize("size", [1, 5, 15, 16, 17, 31, 32, 33, 48, 63, 64])
def test_trace_matches_the_real_aes_gcm_library(size):
    key, message = os.urandom(32), os.urandom(size)
    trace = gcm_trace.build_gcm_trace(key, message)
    nonce = bytes.fromhex(trace["nonce_hex"])
    # Same bytes as AESGCM: ciphertext followed by the 16-byte tag.
    assert AESGCM(key).encrypt(nonce, message, None).hex() == trace["encrypt"]["wire_hex"]
    assert trace["matches_library"] is True
    assert trace["gcm_verified"] is True
    assert trace["decrypt"]["tag_valid"] is True and trace["decrypt"]["library_accepts"] is True
    assert trace["decrypt"]["plaintext_hex"] == message.hex()
    assert trace["num_blocks"] == -(-size // 16)


def test_matches_published_nist_gcm_test_vector():
    # NIST GCM test case 14: all-zero 256-bit key, all-zero 96-bit IV, 16 zero bytes of plaintext.
    trace = gcm_trace.build_gcm_trace(bytes(32), bytes(16), nonce=bytes(12))
    assert trace["encrypt"]["ciphertext_hex"] == "cea7403d4d606b6e074ec5d3baf39d18"
    assert trace["encrypt"]["tag_hex"] == "d0d1c8a799996bf0265b98b5d48ab919"


def test_counter_blocks_start_at_two_and_use_the_nonce():
    trace = gcm_trace.build_gcm_trace(os.urandom(32), b"x" * 40)
    nonce_hex = trace["nonce_hex"]
    counters = [(b["counter_value"], b["counter_block_hex"]) for b in trace["encrypt"]["blocks"]]
    assert [c for c, _ in counters] == [2, 3, 4]
    assert all(block.startswith(nonce_hex) for _, block in counters)
    assert counters[0][1].endswith("00000002")


def test_tampering_one_bit_is_rejected_and_no_plaintext_is_released():
    key = os.urandom(32)
    trace = gcm_trace.build_gcm_trace(key, b"FLUXORA Pipeline - HKDF Verified Key Test", tamper=True)
    dec = trace["decrypt"]
    assert dec["tampered"] is True
    assert dec["tag_valid"] is False and dec["library_accepts"] is False
    assert dec["plaintext_text"] is None and dec["plaintext_hex"] is None
    assert dec["recomputed_tag_hex"] != dec["received_tag_hex"]
    assert dec["withheld_hex"]  # what a careless decryptor would have released
    assert trace["gcm_verified"] is False
    # The message itself was encrypted correctly; only the receiver side was attacked.
    assert trace["matches_library"] is True


def test_input_validation():
    key = os.urandom(32)
    with pytest.raises(ValueError):
        gcm_trace.build_gcm_trace(key, b"")
    with pytest.raises(ValueError):
        gcm_trace.build_gcm_trace(key, os.urandom(gcm_trace.MAX_TRACE_BYTES + 1))
    with pytest.raises(ValueError):
        gcm_trace.build_gcm_trace(os.urandom(16), b"hello")
    with pytest.raises(ValueError):
        gcm_trace.build_gcm_trace(key, b"hello", nonce=os.urandom(8))
