"""Tests for the FastAPI backend that feeds the web interface (gate selection + live AES-GCM walkthrough)."""

import os

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pytest.importorskip("cv2")

from fastapi.testclient import TestClient  # noqa: E402

from core.analyze import analyzer  # noqa: E402
from web import server  # noqa: E402

STATIC_INDEX = os.path.join(os.path.dirname(server.__file__), "static", "index.html")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server, "state", server.BackendState())
    return TestClient(server.app)


def load_sources():
    server.state.harvested = {"Webcam Video": os.urandom(4096), "Microphone Audio": bytes(4096)}
    server._run_analysis_internal()


def test_default_gate_enables_isolation_forest_and_has_no_kmeans_fields(client):
    load_sources()
    assert server.state.analysis_method == analyzer.METHOD_ISOLATION_FOREST
    data = client.get("/api/analysis-data").json()
    assert data["analysis_method"] == "isolation_forest"
    assert data["passing"] == ["Webcam Video"]
    assert "dispersion_threshold" not in data
    for item in data["analyses"]:
        assert "dispersion_score" not in item and "passes_dispersion" not in item
        assert item["isolation_forest"] is not None  # enabled by default
    chart = data["charts"]["Webcam Video"]
    assert "clusters" not in chart
    assert len(chart["windows"]["points"]) == 64 and chart["windows"]["ideal"]["x"] == 127.5
    assert any(p["flagged"] == 1 for p in chart["windows"]["points"])
    assert "NIST SP 800-90B" in data["analyses"][0]["reason"]
    assert "Isolation Forest" in data["analyses"][0]["reason"]


def test_second_option_can_be_toggled_off_and_back_on(client):
    load_sources()
    off = client.post("/api/analyze", json={"min_entropy": 4.5, "method": "nist_800_90b"}).json()
    assert off["analysis_method"] == "nist_800_90b"
    assert off["passing"] == ["Webcam Video"]
    assert all(p["flagged"] == 0 for p in off["charts"]["Webcam Video"]["windows"]["points"])
    # switching back enables the second option again
    data = client.post("/api/analyze", json={"min_entropy": 4.5, "method": "isolation_forest"}).json()
    assert data["analysis_method"] == "isolation_forest"
    assert data["passing"] == ["Webcam Video"]
    good = next(a for a in data["analyses"] if a["source"] == "Webcam Video")
    assert good["isolation_forest"]["inlier_score"] >= 85.0 and "Isolation Forest" in good["reason"]
    assert any(p["flagged"] == 1 for p in data["charts"]["Webcam Video"]["windows"]["points"])


def test_old_kmeans_method_is_ignored(client):
    load_sources()
    client.post("/api/analyze", json={"min_entropy": 4.5, "method": "kmeans", "dispersion": 50})
    assert server.state.analysis_method == analyzer.METHOD_ISOLATION_FOREST


def test_gcm_trace_requires_keys_and_validates_input(client):
    assert client.post("/api/gcm-trace", json={"plaintext": "hi"}).status_code == 400  # no keys yet
    load_sources()
    assert client.post("/api/derive").status_code == 200
    assert client.post("/api/gcm-trace", json={"plaintext": ""}).status_code == 400
    assert client.post("/api/gcm-trace", json={"plaintext": "x" * 65}).status_code == 400


def test_gcm_trace_encrypts_with_the_derived_key_and_detects_tampering(client):
    load_sources()
    client.post("/api/derive")
    ok = client.post("/api/gcm-trace", json={"plaintext": "FLUXORA Pipeline - HKDF Verified Key Test"}).json()
    assert ok["success"] and ok["matches_library"] and ok["gcm_verified"]
    assert ok["decrypt"]["plaintext_text"] == "FLUXORA Pipeline - HKDF Verified Key Test"
    assert "key" not in ok and "aes_key_hex" not in ok  # the secret key is not echoed back
    bad = client.post("/api/gcm-trace", json={"plaintext": "FLUXORA Pipeline - HKDF Verified Key Test", "tamper": True}).json()
    assert bad["decrypt"]["tag_valid"] is False and bad["decrypt"]["plaintext_text"] is None
    assert bad["gcm_verified"] is False


def test_session_report_names_the_default_gate_and_never_mentions_kmeans(client):
    load_sources()
    client.post("/api/derive")
    text = client.get("/api/export-report").text
    assert "Default gatekeeper" in text and "NIST SP 800-90B" in text
    assert "kmeans" not in text.lower() and "dispersion" not in text.lower()
    client.post("/api/analyze", json={"min_entropy": 4.5, "method": "isolation_forest"})
    text2 = client.get("/api/export-report").text
    assert "Second option enabled: **Isolation Forest" in text2


def test_web_page_has_no_kmeans_and_labels_the_gate_options():
    html = open(STATIC_INDEX, encoding="utf-8").read().lower()
    for word in ("kmeans", "dispersion", "centroid", "option 5", "option 1"):
        assert word not in html, word
    assert "second option: isolation forest" in html and "default &middot; always on" in html
    assert 'id="gcm-stage"' in html and "tamper test" in html
