"""Tests for the backend modules (no GUI, no real hardware needed).

Run from the project folder:   python -m pytest -q
"""

import hashlib
import json
import os

import numpy as np
import pytest

from core import report
from core.analyze import analyzer
from core.attack_nist import attack, nist_tests
from core.harvest import ingestion
from core.key_vault import keyderive, vault_store


# ----------------------------------------------------------------------------- helpers
def good_block(seed: int = 1, n: int = 4096) -> bytes:
    """Deterministic high-quality bytes (so the tests never fail by chance)."""
    return bytes(np.random.default_rng(seed).integers(0, 256, n, dtype=np.uint8))


class FakeCap:
    """Stands in for cv2.VideoCapture."""

    static = False

    def __init__(self, index=0):
        self.index = index
        self._rng = np.random.default_rng(7)

    def isOpened(self):
        return True

    def read(self):
        if FakeCap.static:
            return True, np.full((48, 64, 3), 100, np.uint8)
        return True, self._rng.integers(0, 256, (48, 64, 3), dtype=np.uint8)

    def release(self):
        pass


class FakeCV:
    VideoCapture = FakeCap


class FakeSD:
    last_device = "unset"
    _rng = np.random.default_rng(3)

    @staticmethod
    def rec(frames, samplerate, channels, dtype, device=None):
        FakeSD.last_device = device
        return FakeSD._rng.integers(-2000, 2000, (frames, 1), dtype=np.int16)

    @staticmethod
    def wait():
        pass

    @staticmethod
    def query_devices():
        return [
            {"name": "Mic A", "max_input_channels": 1},
            {"name": "Speakers", "max_input_channels": 0},
        ]


# ----------------------------------------------------------------------------- ingestion
def test_pack_lsb_bits_gives_exact_length():
    assert len(ingestion.pack_lsb_bits(np.ones(100, dtype=np.uint8), 4096)) == 4096
    assert len(ingestion.pack_lsb_bits(np.ones(10**6, dtype=np.uint8), 4096)) == 4096


def test_list_input_devices_filters_disabled_and_virtual_devices(monkeypatch):
    class WindowsHostSD:
        default = type("D", (), {"hostapi": 0})()

        @staticmethod
        def query_hostapis():
            return [
                {"name": "MME", "devices": [0, 1]},
                {"name": "Windows DirectSound", "devices": [2, 3, 4]},
                {"name": "Windows WASAPI", "devices": [5]},
                {"name": "Windows WDM-KS", "devices": [6, 7]},
            ]

        @staticmethod
        def query_devices():
            return [
                {"name": "Microsoft Sound Mapper - Input", "max_input_channels": 2},
                {"name": "Realtek Mic (truncated", "max_input_channels": 2},
                {"name": "Primary Sound Capture Driver", "max_input_channels": 2},
                {"name": "Realtek Mic (High Definition Audio)", "max_input_channels": 2},
                {"name": "Disabled USB Headset Mic", "max_input_channels": 2},
                {"name": "Realtek Mic (High Definition Audio)", "max_input_channels": 2},
                {"name": "PC Speaker (Realtek Loopback)", "max_input_channels": 2},
                {"name": "Stereo Mix (Realtek)", "max_input_channels": 2},
            ]

    monkeypatch.setattr(ingestion, "sd", WindowsHostSD)
    assert ingestion.list_input_devices() == [(3, "Realtek Mic (High Definition Audio)")]


def test_live_harvester_streams_camera_and_mic(monkeypatch):
    import time
    from core.harvest.harvester import LiveEntropyHarvester

    monkeypatch.setattr(ingestion, "cv2", FakeCV)
    monkeypatch.setattr(ingestion, "sd", FakeSD)
    FakeCap.static = False
    FakeSD._rng = np.random.default_rng(3)

    harvester = LiveEntropyHarvester()
    assert harvester.start(use_camera=True, camera_index=0, sim_camera=False, use_mic=True, sim_mic=False)
    time.sleep(0.35)
    tel = harvester.get_telemetry()
    assert tel["is_running"] is True
    assert tel["total_bytes"] > 0
    assert len(tel["pool_hash"]) == 64
    if tel["camera_preview"] is not None:
        assert not tel["camera_preview"].startswith("data:")

    session = harvester.stop()
    assert set(session.keys()) == {"Webcam Video", "Microphone Audio"}
    results, passing = analyzer.analyze_all_sources(session)
    assert len(results) == 2 and len(passing) == 2


def test_camera_capture_with_fake_webcam(monkeypatch):
    monkeypatch.setattr(ingestion, "cv2", FakeCV)
    FakeCap.static = False
    frames = []
    block = ingestion.capture_camera(4096, device_index=2, preview_cb=frames.append)
    assert len(block) == 4096 and len(frames) == 1 and frames[0].shape == (48, 64, 3)
    assert analyzer.evaluate_source("Camera", block)["passed"]


def test_static_camera_is_all_zero_and_gets_blocked(monkeypatch):
    """A covered / frozen camera gives identical frames -> LSB of difference is always 0."""
    monkeypatch.setattr(ingestion, "cv2", FakeCV)
    FakeCap.static = True
    try:
        block = ingestion.capture_camera(4096)
    finally:
        FakeCap.static = False
    assert block == bytes(4096)
    assert analyzer.evaluate_source("Camera", block)["verdict"] == "BLOCKED"


def test_microphone_capture_uses_selected_device(monkeypatch):
    monkeypatch.setattr(ingestion, "sd", FakeSD)
    block = ingestion.capture_microphone(4096, device=5)
    assert len(block) == 4096 and FakeSD.last_device == 5
    assert ingestion.list_input_devices() == [(0, "Mic A")]
    assert ingestion.microphone_available()


def test_missing_drivers_do_not_crash(monkeypatch):
    monkeypatch.setattr(ingestion, "sd", None)
    monkeypatch.setattr(ingestion, "cv2", None)
    assert not ingestion.microphone_available() and not ingestion.camera_available()
    assert ingestion.list_input_devices() == []
    with pytest.raises(RuntimeError):
        ingestion.capture_microphone()
    with pytest.raises(RuntimeError):
        ingestion.capture_camera()


def test_simulated_weak_source_is_blocked():
    result = analyzer.evaluate_source("Camera", ingestion.simulate_weak_source())
    assert result["verdict"] == "BLOCKED" and result["min_entropy"] == 0.0


# ----------------------------------------------------------------------------- analyzer
def test_gate_passes_random_and_blocks_constant():
    results, passing = analyzer.analyze_all_sources(
        {"good": good_block(), "dead": bytes(4096), "stuck": b"\xAA" * 4096}
    )
    verdicts = {r["source"]: r["verdict"] for r in results}
    assert verdicts == {"good": "PASS", "dead": "BLOCKED", "stuck": "BLOCKED"}
    assert list(passing) == ["good"]


def test_thresholds_are_respected():
    block = good_block()
    assert analyzer.evaluate_source("x", block, min_entropy_threshold=7.9)["verdict"] == "BLOCKED"
    assert analyzer.evaluate_source("x", block, min_entropy_threshold=1)["passed"]


def test_kmeans_is_completely_removed():
    for name in ("KMeans", "compute_kmeans_dispersion", "cluster_windows", "METHOD_KMEANS", "DISPERSION_THRESHOLD"):
        assert not hasattr(analyzer, name), name
    result = analyzer.evaluate_source("x", good_block())
    assert not any("dispersion" in key or "kmeans" in key.lower() for key in result)


def test_window_points_default_and_isolation_forest():
    block = good_block(5)
    features, flagged = analyzer.window_points(block, method=analyzer.METHOD_NIST_800_90B)
    assert features.shape == (64, 3) and flagged.shape == (64,)
    assert not flagged.any()  # NIST-only mode does not flag single windows
    features2, flagged2 = analyzer.window_points(block)
    assert features2.shape == (64, 3) and set(np.unique(flagged2)) <= {0, 1} and flagged2.any()


def test_nist_sp_800_90b_health_tests():
    good = good_block()
    dead = bytes(4096)
    
    # Repetition Count Test
    rct_good = analyzer.repetition_count_test(good)
    rct_dead = analyzer.repetition_count_test(dead)
    assert rct_good["passed"] is True
    assert rct_dead["passed"] is False
    assert rct_dead["max_run"] == 4096

    # Adaptive Proportion Test
    apt_good = analyzer.adaptive_proportion_test(good)
    apt_dead = analyzer.adaptive_proportion_test(dead)
    assert apt_good["passed"] is True
    assert apt_dead["passed"] is False

    # Combined Suite
    suite_good = analyzer.compute_nist_health_tests(good)
    suite_dead = analyzer.compute_nist_health_tests(dead)
    assert suite_good["passed"] is True
    assert suite_good["health_score"] > 50.0
    assert suite_dead["passed"] is False
    assert suite_dead["health_score"] == 0.0


def test_isolation_forest_anomaly_detection():
    good = good_block()
    dead = bytes(4096)

    iso_good = analyzer.compute_isolation_forest_analysis(good)
    iso_dead = analyzer.compute_isolation_forest_analysis(dead)

    assert iso_good["passed"] is True
    assert iso_good["inlier_ratio"] >= 0.85
    assert iso_dead["passed"] is False
    assert iso_dead["inlier_ratio"] == 0.0


def test_analysis_method_selection_and_gating():
    good = good_block()
    dead = bytes(4096)

    # Default gatekeeper (NIST SP 800-90B): the second option is not computed
    eval_nist_good = analyzer.evaluate_source("Good", good, method=analyzer.METHOD_NIST_800_90B)
    eval_nist_dead = analyzer.evaluate_source("Dead", dead, method=analyzer.METHOD_NIST_800_90B)
    assert eval_nist_good["passed"] is True
    assert eval_nist_dead["passed"] is False
    assert eval_nist_good["method"] == analyzer.METHOD_NIST_800_90B
    assert eval_nist_good["isolation_forest"] is None and eval_nist_good["passes_isolation_forest"] is None

    # Second option (Isolation Forest) is added on top of the default gate
    eval_iso_good = analyzer.evaluate_source("Good", good, method=analyzer.METHOD_ISOLATION_FOREST)
    eval_iso_dead = analyzer.evaluate_source("Dead", dead, method=analyzer.METHOD_ISOLATION_FOREST)
    assert eval_iso_good["passed"] is True
    assert eval_iso_dead["passed"] is False
    assert eval_iso_good["method"] == analyzer.METHOD_ISOLATION_FOREST
    assert eval_iso_good["isolation_forest"]["inlier_score"] >= 85.0
    assert eval_iso_good["passes_nist"] is True and eval_iso_good["passes_isolation_forest"] is True

    # Verification on all sources with method switching
    results, passing = analyzer.analyze_all_sources(
        {"s1": good, "s2": dead},
        method=analyzer.METHOD_ISOLATION_FOREST,
    )
    assert list(passing.keys()) == ["s1"]


def test_second_option_is_added_on_top_of_the_default_gate(monkeypatch):
    good = good_block()
    # The default gate (NIST) can never be bypassed: a dead source stays blocked in both modes.
    for method in (analyzer.METHOD_NIST_800_90B, analyzer.METHOD_ISOLATION_FOREST):
        assert analyzer.evaluate_source("dead", bytes(4096), method=method)["passed"] is False
    # A healthy source that Isolation Forest rejects is blocked only when the second option is on.
    monkeypatch.setattr(
        analyzer, "compute_isolation_forest_analysis",
        lambda data, **kw: {"passed": False, "inlier_ratio": 0.5, "inlier_score": 50.0,
                            "num_inliers": 32, "num_outliers": 32, "labels": np.ones(64, dtype=int),
                            "features": np.zeros((64, 3))},
    )
    assert analyzer.evaluate_source("good", good, method=analyzer.METHOD_NIST_800_90B)["passed"] is True
    blocked = analyzer.evaluate_source("good", good, method=analyzer.METHOD_ISOLATION_FOREST)
    assert blocked["passed"] is False and blocked["passes_nist"] is True


# ----------------------------------------------------------------------------- key derivation
def test_key_derivation_is_blocked_without_passing_sources():
    with pytest.raises(ValueError):
        keyderive.derive_keys_and_streams({})


def test_key_derivation_outputs():
    vault = keyderive.derive_keys_and_streams({"a": good_block(1), "b": good_block(2)})
    assert len(vault["aes_key"]) == 32
    assert len(vault["ecdsa_private_key_hex"]) == 64
    assert len(vault["ecdsa_public_key_hex"]) == 130 and vault["ecdsa_public_key_hex"].startswith("04")
    assert len(vault["signature_nonce_128_hex"]) == 32
    assert len(vault["hkdf_nist_stream"]) == 4096 and len(vault["ikm"]) == 8192
    assert vault["gcm_verified"] is True


def test_two_derivations_differ_because_of_random_salt():
    sources = {"a": good_block(1)}
    assert (keyderive.derive_keys_and_streams(sources)["aes_key_hex"]
            != keyderive.derive_keys_and_streams(sources)["aes_key_hex"])


# ----------------------------------------------------------------------------- NIST
def test_nist_fails_constant_and_passes_hkdf_output():
    assert all(not r["passed"] for r in nist_tests.run_nist_suite(bytes(4096)))
    vault = keyderive.derive_keys_and_streams({"a": good_block(1)})
    assert all(r["passed"] for r in nist_tests.run_nist_suite(vault["hkdf_nist_stream"]))


def test_nist_comparison_shows_hkdf_cannot_fix_nothing_but_looks_random():
    """Raw all-zero data fails, but hashing makes it *look* random - the exact danger the project shows."""
    raw = bytes(4096)
    hkdf_like = hashlib.sha256(raw).digest() * 128
    rows = nist_tests.compare_raw_vs_hkdf(raw, hkdf_like)
    assert [r["raw_status"] for r in rows] == ["FAIL", "FAIL", "FAIL"]


# ----------------------------------------------------------------------------- attack
def test_exploit_cracks_weak_key_but_not_gated_key():
    progress = []
    gated_key = os.urandom(32)
    result = attack.run_low_entropy_exploit(
        conditioned_aes_key=gated_key, weak_seed=123_456,
        progress_cb=lambda phase, done, total: progress.append((phase, done, total)),
    )
    assert result["weak_compromised"] and result["weak_recovered_seed"] == 123_456
    assert result["weak_recovered_plaintext"] == result["sample_message"]
    assert result["strong_compromised"] is False and result["strong_attempts"] == attack.SEARCH_SPACE
    phases = {p for p, _, _ in progress}
    assert phases == {"weak", "strong"}
    assert progress[-1] == ("strong", attack.SEARCH_SPACE, attack.SEARCH_SPACE)


# ----------------------------------------------------------------------------- vault file
@pytest.fixture()
def vault():
    return keyderive.derive_keys_and_streams({"a": good_block(1)})


def test_vault_roundtrip_and_wrong_passphrase(tmp_path, vault):
    path = str(tmp_path / "k.evault")
    vault_store.save_vault(path, "correct horse battery", vault)
    back = vault_store.load_vault(path, "correct horse battery")
    assert back["aes_key_hex"] == vault["aes_key_hex"]
    assert back["ecdsa_private_key_hex"] == vault["ecdsa_private_key_hex"]
    assert back["signature_nonce_128_hex"] == vault["signature_nonce_128_hex"]
    with pytest.raises(vault_store.VaultFileError):
        vault_store.load_vault(path, "wrong passphrase!")


def test_vault_file_never_contains_plain_secrets(tmp_path, vault):
    path = str(tmp_path / "k.evault")
    vault_store.save_vault(path, "correct horse battery", vault)
    text = open(path, encoding="utf-8").read()
    assert vault["aes_key_hex"] not in text and vault["ecdsa_private_key_hex"] not in text
    assert vault["ecdsa_public_key_hex"] in text  # public key is meant to be readable


def test_vault_detects_tampering_and_bad_input(tmp_path, vault):
    path = str(tmp_path / "k.evault")
    vault_store.save_vault(path, "correct horse battery", vault)
    document = json.load(open(path, encoding="utf-8"))
    document["ecdsa_public_key_hex"] = "04" + "11" * 64
    json.dump(document, open(path, "w", encoding="utf-8"))
    with pytest.raises(vault_store.VaultFileError):
        vault_store.load_vault(path, "correct horse battery")

    junk = tmp_path / "junk.evault"
    junk.write_text("not json")
    with pytest.raises(vault_store.VaultFileError):
        vault_store.load_vault(str(junk), "anything long")
    with pytest.raises(vault_store.VaultFileError):
        vault_store.save_vault(str(tmp_path / "x.evault"), "short", vault)


def test_public_key_pem_is_valid(vault):
    pem = vault_store.public_key_pem(vault["ecdsa_public_key_hex"])
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")


# ----------------------------------------------------------------------------- report
def test_report_has_results_but_no_secret_keys(vault):
    results, _ = analyzer.analyze_all_sources({"a": good_block(1), "Camera": bytes(4096)})
    nist_rows = nist_tests.compare_raw_vs_hkdf(vault["raw_nist_stream"], vault["hkdf_nist_stream"])
    text = report.build_report(results, 4.5, 64, ["Camera"], vault, nist_rows, None)
    assert "Camera (SIMULATED)" in text and "BLOCKED" in text and "PASS" in text
    assert vault["ecdsa_public_key_hex"] in text
    assert vault["aes_key_hex"] not in text and vault["ecdsa_private_key_hex"] not in text
    assert "-0.0000" not in text
    assert "kmeans" not in text.lower() and "dispersion" not in text.lower()


def test_microphone_falls_back_to_device_default_rate(monkeypatch):
    rates = []

    class PickySD(FakeSD):
        @staticmethod
        def rec(frames, samplerate, channels, dtype, device=None):
            rates.append(samplerate)
            if samplerate == 44100:
                raise RuntimeError("Invalid sample rate")
            return np.random.default_rng(1).integers(-2000, 2000, (frames, 1), dtype=np.int16)

        @staticmethod
        def query_devices(device=None, kind=None):
            return {"name": "Picky", "max_input_channels": 1, "default_samplerate": 48000.0}

    monkeypatch.setattr(ingestion, "sd", PickySD)
    assert len(ingestion.capture_microphone(4096)) == 4096
    assert rates == [44100, 48000]


def test_microphone_error_is_reported_if_both_rates_fail(monkeypatch):
    class DeadSD(FakeSD):
        @staticmethod
        def rec(frames, samplerate, channels, dtype, device=None):
            raise RuntimeError("no input device")

        @staticmethod
        def query_devices(device=None, kind=None):
            return {"default_samplerate": 48000.0}

    monkeypatch.setattr(ingestion, "sd", DeadSD)
    with pytest.raises(RuntimeError, match="no input device"):
        ingestion.capture_microphone(4096)
