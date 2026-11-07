"""FastAPI Backend Server for FLUXORA.
Bridges the physical hardware sensors, ML quality gate, HKDF pipeline,
NIST benchmarks, and exploit demo to a modern, responsive Web/Desktop UI.
"""

import base64
import os
import tempfile
from typing import Any, Dict, List, Optional, Set

import cv2
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from core import analyzer, attack, ingestion, keyderive, nist_tests, report, vault_store
from core.harvester import LiveEntropyHarvester

app = FastAPI(title="FLUXORA API", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Global Application State
class BackendState:
    def __init__(self):
        self.harvested: Dict[str, bytes] = {}
        self.simulated: Set[str] = set()
        self.camera_preview_b64: Optional[str] = None
        self.min_entropy_threshold: float = analyzer.MIN_ENTROPY_THRESHOLD
        self.dispersion_threshold: float = analyzer.DISPERSION_THRESHOLD
        self.analyses: List[Dict[str, Any]] = []
        self.passing: Set[str] = set()
        self.vault: Optional[Dict[str, Any]] = None
        self.nist_rows: List[Dict[str, Any]] = []
        self.exploit: Optional[Dict[str, Any]] = None


state = BackendState()
live_harvester = LiveEntropyHarvester()


# Request Models
class CaptureRequest(BaseModel):
    use_camera: bool = True
    camera_index: int = 0
    sim_camera: bool = False
    use_mic: bool = True
    mic_device: Optional[int] = None
    sim_mic: bool = False
    use_timing: bool = True


class ThresholdRequest(BaseModel):
    min_entropy: float
    dispersion: float


class SaveVaultRequest(BaseModel):
    passphrase: str
    filename: Optional[str] = "keys.evault"


class OpenVaultRequest(BaseModel):
    passphrase: str
    vault_b64: str


# Helper to convert OpenCV BGR frame to base64 JPEG
def frame_to_b64(frame: np.ndarray, max_width: int = 320) -> str:
    h, w = frame.shape[:2]
    if w > max_width:
        scale = max_width / float(w)
        frame = cv2.resize(frame, (max_width, int(h * scale)), interpolation=cv2.INTER_AREA)
    _, buffer = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
    return base64.b64encode(buffer).decode("utf-8")


@app.get("/api/status")
def get_status():
    cam_ok = ingestion.camera_available()
    mic_ok = ingestion.microphone_available()
    devices = ingestion.list_input_devices()
    return {
        "camera_available": cam_ok,
        "mic_available": mic_ok,
        "devices": [{"id": idx, "name": name} for idx, name in devices],
        "harvested_count": len(state.harvested),
        "passing_count": len(state.passing),
        "has_vault": state.vault is not None,
        "has_exploit": state.exploit is not None,
    }


@app.post("/api/test-camera")
def test_camera(req: Dict[str, int]):
    index = req.get("index", 0)
    try:
        frame, (w, h) = ingestion.probe_camera(index)
        return {
            "success": True,
            "width": w,
            "height": h,
            "preview_b64": frame_to_b64(frame, 320),
        }
    except Exception as exc:
        return {"success": False, "error": str(exc)}


@app.post("/api/harvest/start")
def harvest_start(req: CaptureRequest):
    ok = live_harvester.start(
        use_camera=req.use_camera,
        camera_index=req.camera_index,
        sim_camera=req.sim_camera,
        use_mic=req.use_mic,
        mic_device=req.mic_device,
        sim_mic=req.sim_mic,
        use_timing=req.use_timing,
    )
    return {"success": ok, "is_running": live_harvester.is_running}


@app.get("/api/harvest/live")
def harvest_live():
    return live_harvester.get_telemetry()


@app.post("/api/harvest/stop")
def harvest_stop():
    finalized = live_harvester.stop()
    if not finalized:
        raise HTTPException(status_code=400, detail="No entropy was captured during this session.")

    state.harvested = finalized
    simulated: Set[str] = set()
    if live_harvester.sim_camera:
        simulated.add("Covered camera (demo)")
    if live_harvester.sim_mic:
        simulated.add("Silent microphone (demo)")
    state.simulated = simulated
    state.camera_preview_b64 = live_harvester.camera_preview_b64

    # Run ML & statistical quality analysis automatically on the harvested session
    _run_analysis_internal()
    return _build_harvest_payload(live_harvester.errors)


@app.post("/api/harvest/reset")
def harvest_reset():
    if live_harvester.is_running:
        live_harvester.stop()
    state.harvested = {}
    state.simulated = set()
    state.analyses = []
    state.passing = set()
    state.vault = None
    state.nist_rows = []
    state.exploit = None
    return {"success": True}


@app.post("/api/capture")
def capture_entropy(req: CaptureRequest):
    data: Dict[str, bytes] = {}
    simulated: Set[str] = set()
    errors: List[str] = []
    preview_frame = None
    num_bytes = ingestion.DEFAULT_NUM_BYTES

    if req.use_camera:
        if req.sim_camera:
            data["Webcam Video"] = ingestion.simulate_weak_source(num_bytes)
            simulated.add("Webcam Video")
        else:
            try:
                def cb(f):
                    nonlocal preview_frame
                    if preview_frame is None:
                        preview_frame = f.copy()

                data["Webcam Video"] = ingestion.capture_camera(
                    num_bytes=num_bytes, device_index=req.camera_index, preview_cb=cb
                )
            except Exception as exc:
                errors.append(f"Camera: {exc}")

    if req.use_mic:
        if req.sim_mic:
            data["Microphone Audio"] = ingestion.simulate_weak_source(num_bytes)
            simulated.add("Microphone Audio")
        else:
            try:
                data["Microphone Audio"] = ingestion.capture_microphone(
                    num_bytes=num_bytes, device=req.mic_device
                )
            except Exception as exc:
                errors.append(f"Microphone: {exc}")

    if req.use_timing:
        try:
            data["CPU Timing Jitter"] = ingestion.capture_timing_jitter(num_bytes=num_bytes)
        except Exception as exc:
            errors.append(f"Timing Jitter: {exc}")

    if not data:
        raise HTTPException(status_code=400, detail="No entropy could be gathered: " + " | ".join(errors))

    state.harvested = data
    state.simulated = simulated
    state.camera_preview_b64 = frame_to_b64(preview_frame) if preview_frame is not None else None

    # Automatically run initial analysis
    _run_analysis_internal()

    return _build_harvest_payload(errors)


def _build_harvest_payload(errors: Optional[List[str]] = None) -> Dict[str, Any]:
    sources = []
    for name, raw_bytes in state.harvested.items():
        bits = "".join(str(b) for b in np.unpackbits(np.frombuffer(raw_bytes[:8], dtype=np.uint8)))
        verdict = next((a["verdict"] for a in state.analyses if a["source"] == name), None)
        passed = next((a["passed"] for a in state.analyses if a["source"] == name), False)
        sources.append({
            "name": name,
            "byte_count": len(raw_bytes),
            "bit_count": len(raw_bytes) * 8,
            "hex_preview": raw_bytes[:24].hex(),
            "bit_preview": bits,
            "is_simulated": name in state.simulated,
            "verdict": verdict,
            "passed": passed,
            "preview_b64": state.camera_preview_b64 if "Camera" in name or "Webcam" in name else None,
        })
    return {
        "success": True,
        "sources": sources,
        "errors": errors or [],
        "passing_count": len(state.passing),
        "total_count": len(state.harvested),
    }


def _run_analysis_internal():
    if not state.harvested:
        state.analyses = []
        state.passing = set()
        return

    analyses, passing = analyzer.analyze_all_sources(
        state.harvested,
        min_entropy_threshold=state.min_entropy_threshold,
        dispersion_threshold=state.dispersion_threshold,
    )
    state.analyses = analyses
    state.passing = passing
    state.vault = None
    state.nist_rows = []
    state.exploit = None


@app.post("/api/analyze")
def analyze(req: ThresholdRequest):
    state.min_entropy_threshold = req.min_entropy
    state.dispersion_threshold = req.dispersion
    _run_analysis_internal()
    return get_analysis_data()


@app.get("/api/analysis-data")
def get_analysis_data():
    if not state.analyses:
        return {"has_data": False}

    charts: Dict[str, Any] = {}
    for r in state.analyses:
        name = r["source"]
        data = state.harvested.get(name)
        if data:
            byte_vals = np.frombuffer(data, dtype=np.uint8)
            hist_counts, bin_edges = np.histogram(byte_vals, bins=32, range=(0, 256))
            bin_labels = [f"{int(bin_edges[i])}–{int(bin_edges[i+1]-1)}" for i in range(len(hist_counts))]

            features, labels, centres = analyzer.cluster_windows(data)
            charts[name] = {
                "hist_counts": hist_counts.tolist(),
                "hist_labels": bin_labels,
                "expected_uniform": float(len(byte_vals) / 32.0),
                "clusters": {
                    "points": [
                        {"x": round(float(features[i, 0]), 2), "y": round(float(features[i, 1]), 2), "cluster": int(labels[i])}
                        for i in range(len(labels))
                    ],
                    "centres": [
                        {"x": round(float(c[0]), 2), "y": round(float(c[1]), 2)} for c in centres
                    ],
                },
            }

    return {
        "has_data": True,
        "analyses": state.analyses,
        "passing": list(state.passing),
        "min_entropy_threshold": state.min_entropy_threshold,
        "dispersion_threshold": state.dispersion_threshold,
        "charts": charts,
    }


@app.post("/api/derive")
def derive_keys():
    if not state.passing:
        raise HTTPException(status_code=400, detail="Cannot derive keys: No source passed the quality gate.")

    passing_dict = {name: state.harvested[name] for name in state.passing}
    vault = keyderive.derive_keys_and_streams(passing_dict)
    state.vault = vault

    # Run NIST tests
    nist = nist_tests.compare_raw_vs_hkdf(vault["raw_nist_stream"], vault["hkdf_nist_stream"])
    state.nist_rows = nist

    return {
        "success": True,
        "passing_sources": vault["passing_source_names"],
        "ikm_size_bytes": len(vault["ikm"]),
        "ikm_size_bits": len(vault["ikm"]) * 8,
        "salt_hex": vault["salt_hex"],
        "aes_key_hex": vault["aes_key_hex"],
        "ecdsa_private_key_hex": vault["ecdsa_private_key_hex"],
        "ecdsa_public_key_hex": vault["ecdsa_public_key_hex"],
        "signature_nonce_128_hex": vault["signature_nonce_128_hex"],
        "gcm_nonce_96_hex": vault["gcm_nonce_96_hex"],
        "gcm_ciphertext_hex": vault["gcm_ciphertext_hex"],
        "gcm_decrypted_text": vault["gcm_decrypted_text"],
        "gcm_verified": vault["gcm_verified"],
        "nist_rows": nist,
    }


@app.get("/api/vault-data")
def get_vault_data():
    if state.vault is None:
        return {"has_vault": False}
    return {
        "has_vault": True,
        "passing_sources": state.vault["passing_source_names"],
        "ikm_size_bytes": len(state.vault["ikm"]),
        "ikm_size_bits": len(state.vault["ikm"]) * 8,
        "salt_hex": state.vault["salt_hex"],
        "aes_key_hex": state.vault["aes_key_hex"],
        "ecdsa_private_key_hex": state.vault["ecdsa_private_key_hex"],
        "ecdsa_public_key_hex": state.vault["ecdsa_public_key_hex"],
        "signature_nonce_128_hex": state.vault["signature_nonce_128_hex"],
        "gcm_nonce_96_hex": state.vault["gcm_nonce_96_hex"],
        "gcm_ciphertext_hex": state.vault["gcm_ciphertext_hex"],
        "gcm_decrypted_text": state.vault["gcm_decrypted_text"],
        "gcm_verified": state.vault["gcm_verified"],
        "nist_rows": state.nist_rows,
    }


@app.post("/api/exploit")
def run_exploit():
    conditioned_key = state.vault["aes_key"] if state.vault else None
    result = attack.run_low_entropy_exploit(conditioned_aes_key=conditioned_key)
    state.exploit = result
    return {"success": True, "result": result}


@app.post("/api/save-vault")
def save_vault(req: SaveVaultRequest):
    if state.vault is None:
        raise HTTPException(status_code=400, detail="No keys to save. Derive keys first.")

    temp_path = os.path.join(tempfile.gettempdir(), req.filename)
    vault_store.save_vault(temp_path, req.passphrase, state.vault)
    with open(temp_path, "rb") as f:
        file_bytes = f.read()

    b64_content = base64.b64encode(file_bytes).decode("utf-8")
    return {"success": True, "filename": req.filename, "file_b64": b64_content}


@app.post("/api/open-vault")
def open_vault(req: OpenVaultRequest):
    try:
        raw_bytes = base64.b64decode(req.vault_b64)
        temp_path = os.path.join(tempfile.gettempdir(), "uploaded_vault.evault")
        with open(temp_path, "wb") as f:
            f.write(raw_bytes)

        data = vault_store.load_vault(temp_path, req.passphrase)
        return {"success": True, "data": data}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


@app.get("/api/export-pem")
def export_pem():
    if state.vault is None:
        raise HTTPException(status_code=400, detail="No vault available.")
    pem_bytes = vault_store.public_key_pem(state.vault["ecdsa_public_key_hex"])
    return Response(content=pem_bytes, media_type="application/x-pem-file", headers={"Content-Disposition": "attachment; filename=public_key.pem"})


@app.get("/api/export-report")
def export_session_report():
    if not state.analyses:
        raise HTTPException(status_code=400, detail="No analysis data available.")
    text = report.build_report(
        analyses=state.analyses,
        min_entropy_threshold=state.min_entropy_threshold,
        dispersion_threshold=state.dispersion_threshold,
        window_size=analyzer.WINDOW_SIZE,
        simulated=sorted(state.simulated),
        vault=state.vault,
        nist_rows=state.nist_rows,
        exploit=state.exploit,
    )
    return Response(content=text, media_type="text/markdown", headers={"Content-Disposition": "attachment; filename=entropy_session_report.md"})


# Mount static assets directory and serve index.html
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def get_root():
    index_file = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)
    return HTMLResponse("<h2>FLUXORA Web Server Running</h2><p>Static index.html not found.</p>")

