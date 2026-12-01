"""
Module: Live Entropy Harvester
Continuous dual-sensor entropy harvesting from physical hardware:
  - Webcam optical frame-difference noise with live video preview, live LSB noise map & rolling SHA-256 hash
  - Microphone 16-bit PCM acoustic noise with non-blocking InputStream, dBFS VU meter & rolling SHA-256 hash
  - Master entropy pool with real-time rolling SHA-256 digest & sliding hex stream

Allows harvesting continuously for arbitrary duration, then locks the session
for statistical quality analysis (min-entropy, NIST SP 800-90B health tests, Shannon entropy).
"""

import base64
import collections
import hashlib
import math
import threading
import time
from typing import Any, Dict, List, Optional
import numpy as np

try:
    import cv2
except ImportError:
    cv2 = None

from core.harvest import ingestion


def diff_to_lsb_map_b64(diff: np.ndarray, max_width: int = 320) -> tuple[Optional[str], float]:
    """
    Converts a frame-difference array into a dark-slate / emerald LSB noise map JPEG (raw base64)
    and returns (base64_str_or_none, ones_density).
    """
    if diff is None or diff.size == 0:
        return None, 0.0
    if diff.ndim == 3 and diff.shape[2] >= 3:
        bitplane = ((diff[:, :, 0] ^ diff[:, :, 1] ^ diff[:, :, 2]) & 1).astype(np.uint8)
    elif diff.ndim == 3:
        bitplane = (diff[:, :, 0] & 1).astype(np.uint8)
    else:
        bitplane = (diff & 1).astype(np.uint8)

    density = float(np.mean(bitplane))
    if cv2 is None:
        return None, density

    try:
        h, w = bitplane.shape[:2]
        if w > max_width:
            scale = max_width / float(w)
            resized = cv2.resize(
                bitplane,
                (max_width, max(1, int(h * scale))),
                interpolation=cv2.INTER_NEAREST,
            )
        else:
            resized = bitplane

        # Dark slate background (#0F141E -> BGR [30, 20, 15]) with emerald active noise (#10B981 -> BGR [129, 185, 16])
        vis = np.empty((resized.shape[0], resized.shape[1], 3), dtype=np.uint8)
        vis[:, :] = (30, 20, 15)
        vis[resized == 1] = (129, 185, 16)
        _, buffer = cv2.imencode(".jpg", vis, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
        return base64.b64encode(buffer).decode("utf-8"), density
    except Exception:
        return None, density


def encode_bgr_b64(frame: np.ndarray, max_width: int = 320) -> Optional[str]:
    """Encodes a BGR frame as raw base64 JPEG (without data URI prefix)."""
    if frame is None or cv2 is None:
        return None
    try:
        h, w = frame.shape[:2]
        if w > max_width:
            scale = max_width / float(w)
            frame = cv2.resize(
                frame,
                (max_width, max(1, int(h * scale))),
                interpolation=cv2.INTER_AREA,
            )
        _, buffer = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
        return base64.b64encode(buffer).decode("utf-8")
    except Exception:
        return None


class LiveEntropyHarvester:
    """Streams entropy continuously from webcam and microphone until stopped."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.is_running = False
        self._thread: Optional[threading.Thread] = None

        # Configuration for current run
        self.use_camera = True
        self.camera_index = 0
        self.sim_camera = False

        self.use_mic = True
        self.mic_device: Optional[int] = None
        self.sim_mic = False

        # Session data buffers and hashers
        self.buffers: Dict[str, bytearray] = {}
        self.hashers: Dict[str, Any] = {}
        self.pool_hasher = hashlib.sha256()

        # Telemetry (previews are raw base64 strings without data URI prefix)
        self.start_time: float = 0.0
        self.stop_time: float = 0.0
        self.camera_preview_b64: Optional[str] = None
        self.camera_lsb_preview_b64: Optional[str] = None
        self.camera_lsb_density: float = 0.0
        self.audio_level: float = 0.0
        self.recent_bytes_hex: collections.deque = collections.deque(maxlen=40)
        self.errors: List[str] = []
        self.finalized_session: Optional[Dict[str, bytes]] = None

    def start(
        self,
        use_camera: bool = True,
        camera_index: int = 0,
        sim_camera: bool = False,
        use_mic: bool = True,
        mic_device: Optional[int] = None,
        sim_mic: bool = False,
    ) -> bool:
        with self._lock:
            if self.is_running:
                return False
            if not (use_camera or use_mic):
                return False

            self.use_camera = use_camera
            self.camera_index = camera_index
            self.sim_camera = sim_camera

            self.use_mic = use_mic
            self.mic_device = mic_device
            self.sim_mic = sim_mic

            # Consistent source names across live stream, analysis gate, vault & reports
            self.buffers = {}
            self.hashers = {}
            if self.use_camera:
                self.buffers["Webcam Video"] = bytearray()
                self.hashers["Webcam Video"] = hashlib.sha256()
            if self.use_mic:
                self.buffers["Microphone Audio"] = bytearray()
                self.hashers["Microphone Audio"] = hashlib.sha256()

            self.pool_hasher = hashlib.sha256()
            self.recent_bytes_hex.clear()
            self.errors = []
            self.camera_preview_b64 = None
            self.camera_lsb_preview_b64 = None
            self.camera_lsb_density = 0.0
            self.audio_level = 0.0
            self.start_time = time.time()
            self.stop_time = 0.0
            self.finalized_session = None
            self.is_running = True

            self._thread = threading.Thread(target=self._harvest_worker, daemon=True)
            self._thread.start()
            return True

    def stop(self) -> Dict[str, bytes]:
        with self._lock:
            if not self.is_running:
                if self.finalized_session is not None:
                    return self.finalized_session
                return {k: bytes(v) for k, v in self.buffers.items()}
            self.is_running = False
            self.stop_time = time.time()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

        with self._lock:
            finalized: Dict[str, bytes] = {}
            for name, buf in self.buffers.items():
                data = bytes(buf)
                if len(data) < 64:
                    if len(data) == 0:
                        continue
                    repeats = (64 // len(data)) + 1
                    data = (data * repeats)[:64]
                finalized[name] = data

            self.finalized_session = finalized
            return finalized

    def get_telemetry(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            if not self.is_running and self.stop_time > 0:
                elapsed = self.stop_time - self.start_time
            elif self.start_time > 0:
                elapsed = now - self.start_time
            else:
                elapsed = 0.0
            elapsed = max(0.0, elapsed)

            total_bytes = sum(len(b) for b in self.buffers.values())
            rate_kbps = (total_bytes / 1024.0 / elapsed) if elapsed > 0.1 else 0.0

            sources_info: Dict[str, Any] = {}
            for name, buf in self.buffers.items():
                hasher = self.hashers.get(name)
                digest = hasher.hexdigest() if hasher else ""
                sources_info[name] = {
                    "bytes": len(buf),
                    "bits": len(buf) * 8,
                    "rolling_sha256": digest,
                    "last_hex": bytes(buf[-16:]).hex() if buf else "",
                }

            return {
                "is_running": self.is_running,
                "elapsed_sec": round(elapsed, 1),
                "total_bytes": total_bytes,
                "total_bits": total_bytes * 8,
                "rate_kbps": round(rate_kbps, 1),
                "pool_hash": self.pool_hasher.hexdigest(),
                "recent_hex": " ".join(self.recent_bytes_hex),
                "camera_preview": self.camera_preview_b64,
                "camera_lsb_preview": self.camera_lsb_preview_b64,
                "camera_lsb_density": round(self.camera_lsb_density * 100.0, 1),
                "audio_level": round(self.audio_level, 3),
                "sources": sources_info,
                "errors": list(self.errors),
                "has_finalized": self.finalized_session is not None,
            }

    def _feed_chunk(self, source_name: str, chunk: bytes) -> None:
        if not chunk:
            return
        with self._lock:
            if source_name in self.buffers:
                self.buffers[source_name].extend(chunk)
                self.hashers[source_name].update(chunk)
                self.pool_hasher.update(chunk)
                for b in chunk[:4]:
                    self.recent_bytes_hex.append(f"{b:02X}")

    def _open_audio_stream(self):
        """Opens a non-blocking sounddevice InputStream if supported by the current audio module."""
        sd_mod = ingestion.sd
        if sd_mod is None or not hasattr(sd_mod, "InputStream"):
            return None

        warmup_remaining = [0]

        def _audio_cb(indata, _frames, _time_info, _status) -> None:
            with self._lock:
                if not self.is_running:
                    return
            arr = indata.flatten()
            if arr.size == 0:
                return
            if warmup_remaining[0] > 0:
                if arr.size <= warmup_remaining[0]:
                    warmup_remaining[0] -= arr.size
                    return
                arr = arr[warmup_remaining[0]:]
                warmup_remaining[0] = 0
            rms = float(np.sqrt(np.mean(arr.astype(np.float64) ** 2)))
            if rms < 0.8:
                vu = 0.0
            else:
                db = 20.0 * math.log10(max(rms, 1e-6) / 32768.0)
                vu = max(0.03, min(1.0, (db + 75.0) / 65.0))
            bits = (arr & 1).astype(np.uint8)
            chunk = np.packbits(bits).tobytes()
            with self._lock:
                self.audio_level = vu
            self._feed_chunk("Microphone Audio", chunk)

        # Prefer raw Windows WDM-KS kernel streaming (bypasses Windows Audio Engine
        # noise gates and repeated startup dither), then fall back to selected device.
        attempts: List[tuple[Optional[int], int]] = []
        if hasattr(ingestion, "wdmks_candidates"):
            for wdm_idx, wdm_rate in ingestion.wdmks_candidates(self.mic_device):
                attempts.append((wdm_idx, wdm_rate))
        for rate in self._candidate_samplerates(sd_mod):
            attempts.append((self.mic_device, rate))

        for dev_idx, rate in attempts:
            try:
                warmup_remaining[0] = int(rate * 0.25)
                stream = sd_mod.InputStream(
                    samplerate=rate,
                    channels=1,
                    dtype="int16",
                    blocksize=0,
                    device=dev_idx,
                    callback=_audio_cb,
                )
                stream.start()
                return stream
            except Exception:
                continue
        return None

    def _candidate_samplerates(self, sd_mod) -> List[int]:
        rates = [44100]
        try:
            info = sd_mod.query_devices(self.mic_device, "input")
            default_rate = int(info["default_samplerate"])
            if default_rate not in rates:
                rates.append(default_rate)
        except Exception:
            pass
        return rates

    def _harvest_worker(self) -> None:
        cap = None
        prev_frame = None
        is_real_cv = False
        cv_mod = ingestion.cv2

        # 1. Setup Webcam
        if self.use_camera:
            if self.sim_camera:
                # Generate constant dark preview frames so the demo simulates a covered lens visually
                if cv2 is not None:
                    dark_cam = np.zeros((180, 320, 3), dtype=np.uint8)
                    with self._lock:
                        self.camera_preview_b64 = encode_bgr_b64(dark_cam, 320)
                        lsb_b64, density = diff_to_lsb_map_b64(dark_cam, 320)
                        self.camera_lsb_preview_b64 = lsb_b64
                        self.camera_lsb_density = density
            elif cv_mod is not None:
                try:
                    cap = cv_mod.VideoCapture(self.camera_index)
                    is_real_cv = type(cap).__name__ == "VideoCapture"
                    if cap.isOpened():
                        if is_real_cv:
                            for _ in range(3):
                                cap.read()
                        ret, first = cap.read()
                        if ret and first is not None:
                            prev_frame = first
                            with self._lock:
                                self.camera_preview_b64 = encode_bgr_b64(first, 320)
                    else:
                        self.errors.append(f"Could not open webcam #{self.camera_index}.")
                except Exception as exc:
                    self.errors.append(f"Camera error: {exc}")

        # 2. Setup Microphone stream (non-blocking when InputStream is available)
        audio_stream = None
        use_polling_mic = False
        if self.use_mic and not self.sim_mic:
            if ingestion.microphone_available():
                audio_stream = self._open_audio_stream()
                if audio_stream is None:
                    use_polling_mic = hasattr(ingestion.sd, "rec")
            else:
                self.errors.append("Microphone driver (PortAudio) is not available.")

        frame_counter = 0
        last_cam_time = 0.0

        try:
            while True:
                with self._lock:
                    if not self.is_running:
                        break

                loop_start = time.time()
                frame_counter += 1

                # A. Harvest Webcam Frame Difference
                if self.use_camera:
                    if self.sim_camera:
                        self._feed_chunk("Webcam Video", bytes(512))
                    elif cap is not None and cap.isOpened():
                        try:
                            ret, frame = cap.read()
                            if ret and frame is not None and prev_frame is not None:
                                duplicate = is_real_cv and np.array_equal(frame, prev_frame)
                                if not duplicate or (time.time() - last_cam_time >= 0.20):
                                    curr_gray = frame.astype(np.int16)
                                    prev_gray = prev_frame.astype(np.int16)
                                    diff = np.abs(curr_gray - prev_gray).astype(np.uint8)
                                    flat = diff.reshape(-1)
                                    if len(flat) > 8192:
                                        step = max(1, len(flat) // 4096)
                                        bits = (flat[::step][:4096] & 1).astype(np.uint8)
                                    else:
                                        bits = (flat[:4096] & 1).astype(np.uint8)
                                    chunk = np.packbits(bits).tobytes()
                                    self._feed_chunk("Webcam Video", chunk)
                                    prev_frame = frame
                                    last_cam_time = time.time()

                                    if frame_counter % 2 == 0 or self.camera_lsb_preview_b64 is None:
                                        cam_b64 = encode_bgr_b64(frame, 320)
                                        lsb_b64, density = diff_to_lsb_map_b64(diff, 320)
                                        with self._lock:
                                            if cam_b64 is not None:
                                                self.camera_preview_b64 = cam_b64
                                            if lsb_b64 is not None:
                                                self.camera_lsb_preview_b64 = lsb_b64
                                            self.camera_lsb_density = density
                        except Exception as exc:
                            self.errors.append(f"Webcam stream error: {exc}")

                # B. Simulated or Fallback-Polling Microphone
                if self.use_mic:
                    if self.sim_mic:
                        self._feed_chunk("Microphone Audio", bytes(256))
                        with self._lock:
                            self.audio_level = 0.0
                    elif use_polling_mic and ingestion.sd is not None:
                        try:
                            data = ingestion.sd.rec(
                                1024,
                                samplerate=44100,
                                channels=1,
                                dtype="int16",
                                device=self.mic_device,
                            )
                            ingestion.sd.wait()
                            arr = data.flatten()
                            rms = float(np.sqrt(np.mean(arr.astype(np.float64) ** 2)))
                            vu = 0.0 if rms < 0.8 else max(0.03, min(1.0, (20.0 * math.log10(rms / 32768.0) + 75.0) / 65.0))
                            bits = (arr & 1).astype(np.uint8)
                            chunk = np.packbits(bits).tobytes()
                            with self._lock:
                                self.audio_level = vu
                            self._feed_chunk("Microphone Audio", chunk)
                        except Exception as exc:
                            self.errors.append(f"Microphone stream error: {exc}")

                elapsed = time.time() - loop_start
                if elapsed < 0.04:
                    time.sleep(0.04 - elapsed)
        finally:
            if audio_stream is not None:
                try:
                    audio_stream.stop()
                    audio_stream.close()
                except Exception:
                    pass
            if cap is not None:
                try:
                    cap.release()
                except Exception:
                    pass
