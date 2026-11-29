"""FastAPI Backend Server for FLUXORA.
Bridges the physical hardware sensors (webcam & microphone), ML quality gate,
RFC 5869 HKDF pipeline, live AES-256-GCM walkthrough, NIST SP 800-22 benchmarks,
and 2^20 exploit demo to the modern Web/Desktop UI.
"""

import base64
import hashlib
import os
import tempfile
import threading
from typing import Any, Dict, List, Optional, Set

import cv2
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from core import report
from core.analyze import analyzer
from core.attack_nist import attack, nist_tests
from core.harvest import ingestion
from core.harvest.harvester import LiveEntropyHarvester, diff_to_lsb_map_b64, encode_bgr_b64
from core.key_vault import gcm_trace, keyderive, vault_store

app = FastAPI(title="FLUXORA API", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class BackendState:
    def __init__(self) -> None:
        self.harvested: Dict[str, bytes] = {}
        self.simulated: Set[str] = set()
        self.camera_preview_b64: Optional[str] = None
        self.camera_lsb_preview_b64: Optional[str] = None
        self.min_entropy_threshold: float = analyzer.MIN_ENTROPY_THRESHOLD
        self.analysis_method: str = analyzer.DEFAULT_METHOD
        self.analyses: List[Dict[str, Any]] = []
        self.passing: Dict[str, bytes] = {}
        self.vault: Optional[Dict[str, Any]] = None
        self.nist_rows: List[Dict[str, Any]] = []
        self.exploit: Optional[Dict[str, Any]] = None
        self.exploit_running: bool = False
        self.exploit_phase: str = "idle"
        self.exploit_done: int = 0
        self.exploit_total: int = attack.SEARCH_SPACE
        self.exploit_used_vault_key: bool = False
        self.exploit_error: Optional[str] = None
        self.exploit_preview: Optional[Dict[str, str]] = None


state = BackendState()
live_harvester = LiveEntropyHarvester()
_exploit_lock = threading.Lock()


class CaptureRequest(BaseModel):
    use_camera: bool = True
    camera_index: int = 0
    sim_camera: bool = False
    use_mic: bool = True
    mic_device: Optional[int] = None
    sim_mic: bool = False


class ThresholdRequest(BaseModel):
    min_entropy: float
    method: Optional[str] = None


def set_default_method(method: str) -> None:
    """The default gatekeeper (NIST SP 800-90B) is always on. `method` only decides whether the
    optional second gate (Isolation Forest) is added on top of it."""
    if method in (analyzer.METHOD_NIST_800_90B, analyzer.METHOD_ISOLATION_FOREST):
        state.analysis_method = method


class VerifyGcmRequest(BaseModel):
    plaintext: str


class GcmTraceRequest(BaseModel):
    plaintext: str
    tamper: bool = False


class ExploitRequest(BaseModel):
    plaintext: str = "CONFIDENTIAL: Transfer $50,000 to Account #98412"


class SaveVaultRequest(BaseModel):
    passphrase: str
    filename: Optional[str] = "keys.evault"


class OpenVaultRequest(BaseModel):
    passphrase: str
    vault_b64: str


def frame_to_b64(frame: np.ndarray, max_width: int = 320) -> str:
    """Encodes a BGR frame into a raw base64 JPEG string (without data URI prefix)."""
    encoded = encode_bgr_b64(frame, max_width=max_width)
    return encoded or ""


def _bits_bytes_to_lsb_map(raw_bytes: bytes) -> Optional[str]:
    """Renders captured packed LSB bytes as a 128x128 binary noise matrix JPEG (raw base64)."""
    if len(raw_bytes) < 2048:
        repeats = (2048 // max(len(raw_bytes), 1)) + 1
        raw_bytes = (raw_bytes * repeats)[:2048]
    grid = np.unpackbits(np.frombuffer(raw_bytes[:2048], dtype=np.uint8)).reshape(128, 128)
    b64, _ = diff_to_lsb_map_b64(grid, max_width=256)
    return b64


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
    if not (req.use_camera or req.use_mic):
        raise HTTPException(status_code=400, detail="Select at least one entropy source (Webcam or Microphone).")

    ok = live_harvester.start(
        use_camera=req.use_camera,
        camera_index=req.camera_index,
        sim_camera=req.sim_camera,
        use_mic=req.use_mic,
        mic_device=req.mic_device,
        sim_mic=req.sim_mic,
    )
    return {"success": ok, "is_running": live_harvester.is_running}


@app.get("/api/harvest/live")
def harvest_live():
    return live_harvester.get_telemetry()


@app.post("/api/harvest/stop")
def harvest_stop():
    finalized = live_harvester.stop()
    if not finalized:
        err_msg = " | ".join(live_harvester.errors) if live_harvester.errors else "No entropy was captured during this session."
        raise HTTPException(status_code=400, detail=err_msg)

    state.harvested = finalized
    simulated: Set[str] = set()
    if live_harvester.sim_camera and "Webcam Video" in finalized:
        simulated.add("Webcam Video")
    if live_harvester.sim_mic and "Microphone Audio" in finalized:
        simulated.add("Microphone Audio")
    state.simulated = simulated
    state.camera_preview_b64 = live_harvester.camera_preview_b64
    state.camera_lsb_preview_b64 = live_harvester.camera_lsb_preview_b64
    if state.camera_lsb_preview_b64 is None and "Webcam Video" in finalized:
        state.camera_lsb_preview_b64 = _bits_bytes_to_lsb_map(finalized["Webcam Video"])

    _run_analysis_internal()
    return _build_harvest_payload(live_harvester.errors)


@app.post("/api/harvest/reset")
def harvest_reset():
    if live_harvester.is_running:
        live_harvester.stop()
    state.harvested = {}
    state.simulated = set()
    state.camera_preview_b64 = None
    state.camera_lsb_preview_b64 = None
    state.analyses = []
    state.passing = {}
    state.vault = None
    state.nist_rows = []
    state.exploit = None
    return {"success": True}


@app.post("/api/capture")
def capture_entropy(req: CaptureRequest):
    if not (req.use_camera or req.use_mic):
        raise HTTPException(status_code=400, detail="Select at least one entropy source (Webcam or Microphone).")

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

    if not data:
        raise HTTPException(status_code=400, detail="No entropy could be gathered: " + " | ".join(errors))

    state.harvested = data
    state.simulated = simulated
    state.camera_preview_b64 = frame_to_b64(preview_frame) if preview_frame is not None else None
    if "Webcam Video" in data:
        state.camera_lsb_preview_b64 = _bits_bytes_to_lsb_map(data["Webcam Video"])
    else:
        state.camera_lsb_preview_b64 = None

    _run_analysis_internal()
    return _build_harvest_payload(errors)


def _build_harvest_payload(errors: Optional[List[str]] = None) -> Dict[str, Any]:
    sources = []
    for name, raw_bytes in state.harvested.items():
        bits = "".join(str(b) for b in np.unpackbits(np.frombuffer(raw_bytes[:8], dtype=np.uint8)))
        verdict = next((a["verdict"] for a in state.analyses if a["source"] == name), None)
        passed = next((a["passed"] for a in state.analyses if a["source"] == name), False)
        is_cam = "Camera" in name or "Webcam" in name
        sources.append({
            "name": name,
            "byte_count": len(raw_bytes),
            "bit_count": len(raw_bytes) * 8,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "hex_preview": raw_bytes[:24].hex(),
            "bit_preview": bits,
            "is_simulated": name in state.simulated,
            "verdict": verdict,
            "passed": passed,
            "preview_b64": state.camera_preview_b64 if is_cam else None,
            "lsb_preview_b64": state.camera_lsb_preview_b64 if is_cam else None,
        })
    return {
        "success": True,
        "sources": sources,
        "errors": errors or [],
        "passing_count": len(state.passing),
        "total_count": len(state.harvested),
    }


def _run_analysis_internal() -> None:
    if not state.harvested:
        state.analyses = []
        state.passing = {}
        return

    analyses, passing = analyzer.analyze_all_sources(
        state.harvested,
        min_entropy_threshold=state.min_entropy_threshold,
        method=state.analysis_method,
    )
    old_passing = set(state.vault["passing_source_names"]) if state.vault else None
    state.analyses = analyses
    state.passing = passing
    if old_passing is None or old_passing != set(passing.keys()):
        state.vault = None
        state.nist_rows = []
        state.exploit = None


def _build_verdict_reason(record: Dict[str, Any]) -> str:
    """Plain-language explanation of the verdict for one source."""
    min_ent = record["min_entropy"]
    ent_th = state.min_entropy_threshold
    nh = record.get("nist_health", {})
    iso = record.get("isolation_forest")
    use_iso = state.analysis_method == analyzer.METHOD_ISOLATION_FOREST and iso is not None

    if record["passed"]:
        if use_iso:
            return (
                f"Approved: min-entropy ({min_ent:.2f} >= {ent_th:.2f} bits/B), "
                f"NIST SP 800-90B, and Isolation Forest ({iso.get('inlier_score', 0):.1f}% inliers) passed."
            )
        return (
            f"Approved: min-entropy ({min_ent:.2f} >= {ent_th:.2f} bits/B) "
            f"and NIST SP 800-90B passed."
        )

    failures = []
    if not record["passes_entropy"]:
        failures.append(f"min-entropy is too low ({min_ent:.2f} < {ent_th:.2f} bits/B)")
    if not nh.get("rct_passed", True):
        failures.append(f"NIST SP 800-90B RCT repetition run ({nh.get('rct_max_run')}) reached the cutoff ({nh.get('rct_cutoff')})")
    if not nh.get("apt_passed", True):
        failures.append(f"NIST SP 800-90B APT proportion count ({nh.get('apt_max_count')}) reached the cutoff ({nh.get('apt_cutoff')})")
    if use_iso and not iso.get("passed", True):
        failures.append(f"Isolation Forest flagged too many abnormal windows (inliers {iso.get('inlier_score', 0):.1f}% < 85%)")
    return "Blocked: " + " and ".join(failures) + "."


@app.post("/api/analyze")
def analyze(req: ThresholdRequest):
    if req.method:
        set_default_method(req.method)
    state.min_entropy_threshold = req.min_entropy
    _run_analysis_internal()
    return get_analysis_data()


@app.get("/api/analysis-data")
def get_analysis_data():
    if not state.analyses:
        return {"has_data": False}

    charts: Dict[str, Any] = {}
    enriched: List[Dict[str, Any]] = []

    for r in state.analyses:
        name = r["source"]
        raw_bytes = state.harvested.get(name, b"")

        item = dict(r)
        item["is_simulated"] = name in state.simulated
        item["sha256"] = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else ""
        item["num_windows"] = max(1, len(raw_bytes) // analyzer.WINDOW_SIZE) if raw_bytes else 0
        item["reason"] = _build_verdict_reason(r)
        enriched.append(item)

        if raw_bytes:
            byte_vals = np.frombuffer(raw_bytes, dtype=np.uint8)
            hist_counts, bin_edges = np.histogram(byte_vals, bins=32, range=(0, 256))
            bin_labels = [f"{int(bin_edges[i])}–{int(bin_edges[i+1]-1)}" for i in range(len(hist_counts))]

            features, flagged = analyzer.window_points(raw_bytes, method=state.analysis_method)
            charts[name] = {
                "hist_counts": hist_counts.tolist(),
                "hist_labels": bin_labels,
                "expected_uniform": float(len(byte_vals) / 32.0),
                "windows": {
                    "points": [
                        {"x": round(float(features[i, 0]), 2), "y": round(float(features[i, 1]), 2), "flagged": int(flagged[i])}
                        for i in range(len(flagged))
                    ],
                    "ideal": {"x": analyzer.IDEAL_WINDOW_MEAN, "y": analyzer.IDEAL_WINDOW_VARIANCE},
                },
            }

    return {
        "has_data": True,
        "analyses": enriched,
        "passing": list(state.passing.keys()),
        "min_entropy_threshold": state.min_entropy_threshold,
        "analysis_method": state.analysis_method,
        "charts": charts,
    }


@app.post("/api/derive")
def derive_keys():
    if not state.passing:
        raise HTTPException(
            status_code=400,
            detail="Key derivation is locked: no entropy source passed the Security Gate.",
        )

    vault = keyderive.derive_keys_and_streams(state.passing)
    state.vault = vault

    nist = nist_tests.compare_raw_vs_hkdf(vault["raw_nist_stream"], vault["hkdf_nist_stream"])
    state.nist_rows = nist

    return get_vault_data()


@app.get("/api/vault-data")
def get_vault_data():
    available_passing = list(state.passing.keys())
    blocked_sources = [r["source"] for r in state.analyses if not r["passed"]]
    available_ikm_bytes = sum(len(b) for b in state.passing.values())

    base_gate = {
        "has_analyses": bool(state.analyses),
        "available_passing_sources": available_passing,
        "blocked_sources": blocked_sources,
        "available_ikm_bytes": available_ikm_bytes,
    }

    if state.vault is None:
        return {"has_vault": False, **base_gate}

    return {
        "success": True,
        "has_vault": True,
        **base_gate,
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


@app.post("/api/verify-gcm")
def verify_custom_gcm(req: VerifyGcmRequest):
    if state.vault is None:
        raise HTTPException(status_code=400, detail="Derive keys first before testing AES-GCM encryption.")
    if not req.plaintext:
        raise HTTPException(status_code=400, detail="Enter a non-empty test message.")

    plaintext_bytes = req.plaintext.encode("utf-8")
    nonce = os.urandom(12)
    aesgcm = AESGCM(state.vault["aes_key"])
    ciphertext = aesgcm.encrypt(nonce, plaintext_bytes, None)
    decrypted = aesgcm.decrypt(nonce, ciphertext, None)

    return {
        "success": True,
        "gcm_nonce_96_hex": nonce.hex(),
        "gcm_ciphertext_hex": ciphertext.hex(),
        "gcm_decrypted_text": decrypted.decode("utf-8", errors="replace"),
        "gcm_verified": bool(decrypted == plaintext_bytes),
    }


@app.post("/api/gcm-trace")
def gcm_live_trace(req: GcmTraceRequest):
    """Step-by-step AES-256-GCM encrypt + decrypt of a message, for the live visualiser.
    With tamper=true one ciphertext bit is flipped before the receiver decrypts."""
    if state.vault is None:
        raise HTTPException(status_code=400, detail="Derive keys first before watching AES-GCM encrypt and decrypt.")
    plaintext_bytes = req.plaintext.encode("utf-8")
    if not plaintext_bytes:
        raise HTTPException(status_code=400, detail="Enter a non-empty test message.")
    if len(plaintext_bytes) > gcm_trace.MAX_TRACE_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"Message is {len(plaintext_bytes)} bytes; the live visualiser shows up to {gcm_trace.MAX_TRACE_BYTES} bytes.",
        )
    return gcm_trace.build_gcm_trace(state.vault["aes_key"], plaintext_bytes, tamper=req.tamper)


@app.post("/api/exploit")
def run_exploit(req: Optional[ExploitRequest] = None):
    msg = (req.plaintext.strip() if req and req.plaintext else "") or "CONFIDENTIAL: Transfer $50,000 to Account #98412"
    conditioned_key = state.vault["aes_key"] if state.vault else None
    result = attack.run_low_entropy_exploit(
        conditioned_aes_key=conditioned_key,
        sample_message=msg.encode("utf-8"),
    )
    state.exploit = result
    state.exploit_phase = "done"
    state.exploit_done = attack.SEARCH_SPACE
    state.exploit_used_vault_key = state.vault is not None
    return {"success": True, "result": result}


@app.post("/api/exploit/start")
def start_exploit(req: Optional[ExploitRequest] = None):
    msg = (req.plaintext.strip() if req and req.plaintext else "")
    if req is not None and not msg:
        raise HTTPException(status_code=400, detail="Enter a secret message to encrypt and attack.")
    sample_bytes = (msg or "CONFIDENTIAL: Transfer $50,000 to Account #98412").encode("utf-8")

    with _exploit_lock:
        if state.exploit_running:
            return {"success": True, "running": True}
        state.exploit_running = True
        state.exploit_phase = "weak"
        state.exploit_done = 0
        state.exploit_total = attack.SEARCH_SPACE
        state.exploit_used_vault_key = state.vault is not None
        state.exploit_error = None
        state.exploit_preview = None
        conditioned_key = state.vault["aes_key"] if state.vault else None

    def _worker() -> None:
        try:
            def _cb(phase: str, done: int, total: int) -> None:
                state.exploit_phase = phase
                state.exploit_done = done
                state.exploit_total = total

            def _setup(preview: Dict[str, str]) -> None:
                state.exploit_preview = preview

            res = attack.run_low_entropy_exploit(
                conditioned_aes_key=conditioned_key,
                sample_message=sample_bytes,
                progress_cb=_cb,
                setup_cb=_setup,
            )
            state.exploit = res
            state.exploit_phase = "done"
            state.exploit_done = attack.SEARCH_SPACE
        except Exception as exc:
            state.exploit_error = str(exc)
            state.exploit_phase = "error"
        finally:
            state.exploit_running = False

    threading.Thread(target=_worker, daemon=True).start()
    return {"success": True, "running": True}


@app.get("/api/exploit/status")
def exploit_status():
    return {
        "running": state.exploit_running,
        "phase": state.exploit_phase,
        "done": state.exploit_done,
        "total": state.exploit_total,
        "used_vault_key": state.exploit_used_vault_key,
        "has_vault": state.vault is not None,
        "error": state.exploit_error,
        "preview": state.exploit_preview,
        "result": state.exploit,
    }


@app.post("/api/save-vault")
def save_vault(req: SaveVaultRequest):
    if state.vault is None:
        raise HTTPException(status_code=400, detail="No keys to save. Derive keys first.")

    temp_path = os.path.join(tempfile.gettempdir(), req.filename or "keys.evault")
    vault_store.save_vault(temp_path, req.passphrase, state.vault)
    with open(temp_path, "rb") as f:
        file_bytes = f.read()

    b64_content = base64.b64encode(file_bytes).decode("utf-8")
    return {"success": True, "filename": req.filename or "keys.evault", "file_b64": b64_content}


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
        raise HTTPException(status_code=400, detail="Derive cryptographic keys first before exporting the public key.")
    pem_bytes = vault_store.public_key_pem(state.vault["ecdsa_public_key_hex"])
    return Response(
        content=pem_bytes,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": "attachment; filename=public_key.pem"},
    )


@app.get("/api/export-report")
def export_session_report():
    if not state.analyses:
        raise HTTPException(
            status_code=400,
            detail="Capture and analyze entropy first before exporting a session report.",
        )
    text = report.build_report(
        analyses=state.analyses,
        min_entropy_threshold=state.min_entropy_threshold,
        window_size=analyzer.WINDOW_SIZE,
        simulated=sorted(state.simulated),
        vault=state.vault,
        nist_rows=state.nist_rows,
        exploit=state.exploit,
        method=state.analysis_method,
    )
    return Response(
        content=text,
        media_type="text/markdown",
        headers={"Content-Disposition": "attachment; filename=entropy_session_report.md"},
    )


STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def get_root():
    index_file = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)
    return HTMLResponse("<h2>FLUXORA Web Server Running</h2><p>Static index.html not found.</p>")
