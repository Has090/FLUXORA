"""
Module: Live Entropy Harvester
Continuous multi-source entropy harvesting from hardware sensors:
  - Webcam difference noise with live frame preview & rolling SHA-256 hash
  - Microphone PCM noise with live audio level meter & rolling SHA-256 hash
  - CPU timing jitter with live event rate & rolling SHA-256 hash
  - Master entropy pool with real-time rolling SHA-256 digest & cascading byte stream

Allows harvesting continuously for arbitrary duration, then locks the session
for ML & statistical quality analysis (KMeans clustering, min-entropy, Shannon entropy).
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

try:
    import sounddevice as sd
except (ImportError, OSError):
    sd = None

from core import ingestion


class LiveEntropyHarvester:
    def __init__(self):
        self._lock = threading.Lock()
        self.is_running = False
        self._thread: Optional[threading.Thread] = None

        # Configuration for current run
        self.use_camera = True
        self.camera_index = 0
        self.sim_camera = False

        self.use_mic = True
        self.mic_device: Optional[int] = None
        self.sim_mic = False

        self.use_timing = True

        # Session data buffers and hashers
        self.buffers: Dict[str, bytearray] = {}
        self.hashers: Dict[str, Any] = {}
        self.pool_hasher = hashlib.sha256()

        # Telemetry
        self.start_time: float = 0.0
        self.stop_time: float = 0.0
        self.camera_preview_b64: Optional[str] = None
        self.audio_level: float = 0.0
        self.recent_bytes_hex: collections.deque = collections.deque(maxlen=32)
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
        use_timing: bool = True,
    ) -> bool:
        with self._lock:
            if self.is_running:
                return False

            self.use_camera = use_camera
            self.camera_index = camera_index
            self.sim_camera = sim_camera

            self.use_mic = use_mic
            self.mic_device = mic_device
            self.sim_mic = sim_mic

            self.use_timing = use_timing

            # Initialize buffers and incremental SHA-256 hashers
            self.buffers = {}
            self.hashers = {}
            if self.use_camera:
                name = "Covered camera (demo)" if self.sim_camera else "Webcam Video"
                self.buffers[name] = bytearray()
                self.hashers[name] = hashlib.sha256()

            if self.use_mic:
                name = "Silent microphone (demo)" if self.sim_mic else "Microphone Audio"
                self.buffers[name] = bytearray()
                self.hashers[name] = hashlib.sha256()

            if self.use_timing:
                name = "CPU Timing Jitter"
                self.buffers[name] = bytearray()
                self.hashers[name] = hashlib.sha256()

            self.pool_hasher = hashlib.sha256()
            self.recent_bytes_hex.clear()
            self.errors = []
            self.camera_preview_b64 = None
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
            self._thread.join(timeout=2.0)

        with self._lock:
            # Ensure minimum size per source (pad with cyclic repetition if less than 64 bytes)
            finalized: Dict[str, bytes] = {}
            for name, buf in self.buffers.items():
                data = bytes(buf)
                if len(data) < 64:
                    if len(data) == 0:
                        data = bytes(64)
                    else:
                        repeats = (64 // len(data)) + 1
                        data = (data * repeats)[:64]
                finalized[name] = data

            self.finalized_session = finalized
            return finalized

    def get_telemetry(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            elapsed = (self.stop_time if not self.is_running and self.stop_time > 0 else now) - self.start_time
            if elapsed < 0:
                elapsed = 0.0

            total_bytes = sum(len(b) for b in self.buffers.values())
            rate_kbps = (total_bytes / 1024.0 / elapsed) if elapsed > 0.1 else 0.0

            sources_info: Dict[str, Any] = {}
            for name, buf in self.buffers.items():
                hasher = self.hashers.get(name)
                # Clone hasher to safely read digest without modifying state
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
                "audio_level": round(self.audio_level, 3),
                "sources": sources_info,
                "errors": list(self.errors),
                "has_finalized": self.finalized_session is not None,
            }

    def _feed_chunk(self, source_name: str, chunk: bytes):
        if not chunk:
            return
        if source_name in self.buffers:
            self.buffers[source_name].extend(chunk)
            self.hashers[source_name].update(chunk)
            self.pool_hasher.update(chunk)
            for b in chunk[:4]:
                self.recent_bytes_hex.append(f"{b:02X}")

    def _harvest_worker(self):
        # 1. Setup Camera
        cap = None
        prev_frame = None
        cam_name = "Covered camera (demo)" if self.sim_camera else "Webcam Video"
        if self.use_camera and not self.sim_camera and cv2 is not None:
            try:
                cap = cv2.VideoCapture(self.camera_index)
                if cap.isOpened():
                    ret, f = cap.read()
                    if ret and f is not None:
                        prev_frame = f
                        self._update_preview(f)
            except Exception as exc:
                self.errors.append(f"Camera error: {exc}")

        # 2. Setup Timing Jitter Quantum
        jitter_step = 100
        if self.use_timing:
            calibration = []
            prev_t = time.perf_counter_ns()
            for _ in range(50):
                curr_t = time.perf_counter_ns()
                d = curr_t - prev_t
                if d > 0:
                    calibration.append(d)
                prev_t = curr_t
            step = math.gcd(*calibration) if calibration else 100
            jitter_step = step if step > 0 else 100

        mic_name = "Silent microphone (demo)" if self.sim_mic else "Microphone Audio"
        frame_counter = 0

        try:
            while True:
                with self._lock:
                    if not self.is_running:
                        break

                loop_start = time.time()
                frame_counter += 1

                # A. Harvest Camera Frame Difference
                if self.use_camera:
                    if self.sim_camera:
                        # Simulated covered camera: constant zero bytes
                        self._feed_chunk(cam_name, bytes(256))
                    elif cap and cap.isOpened():
                        try:
                            ret, frame = cap.read()
                            if ret and frame is not None and prev_frame is not None:
                                curr_gray = frame.astype(np.int16)
                                prev_gray = prev_frame.astype(np.int16)
                                diff = np.abs(curr_gray - prev_gray).astype(np.uint8)
                                bits = (diff.flatten()[:2048] & 1).astype(np.uint8)
                                chunk = np.packbits(bits).tobytes()
                                self._feed_chunk(cam_name, chunk)
                                prev_frame = frame
                                if frame_counter % 3 == 0:
                                    self._update_preview(frame)
                        except Exception as exc:
                            self.errors.append(f"Webcam stream error: {exc}")

                # B. Harvest Microphone PCM Noise
                if self.use_mic:
                    if self.sim_mic:
                        # Simulated silent microphone: constant zero bytes
                        self._feed_chunk(mic_name, bytes(128))
                        self.audio_level = 0.0
                    elif sd is not None:
                        try:
                            # Short synchronous slice: 512 samples (~11.6ms at 44.1kHz)
                            data = sd.rec(512, samplerate=44100, channels=1, dtype="int16", device=self.mic_device)
                            sd.wait()
                            level = float(np.max(np.abs(data)) / 32768.0)
                            self.audio_level = min(level * 2.5, 1.0)
                            bits = (data.flatten() & 1).astype(np.uint8)
                            chunk = np.packbits(bits).tobytes()
                            self._feed_chunk(mic_name, chunk)
                        except Exception:
                            # Retry with fallback if device rejected 44.1 kHz
                            try:
                                info = sd.query_devices(self.mic_device, "input")
                                rate = int(info["default_samplerate"])
                                data = sd.rec(512, samplerate=rate, channels=1, dtype="int16", device=self.mic_device)
                                sd.wait()
                                level = float(np.max(np.abs(data)) / 32768.0)
                                self.audio_level = min(level * 2.5, 1.0)
                                bits = (data.flatten() & 1).astype(np.uint8)
                                chunk = np.packbits(bits).tobytes()
                                self._feed_chunk(mic_name, chunk)
                            except Exception as exc:
                                self.errors.append(f"Microphone error: {exc}")

                # C. Harvest CPU Timing Jitter
                if self.use_timing:
                    bits = np.empty(512, dtype=np.uint8)
                    prev_t = time.perf_counter_ns()
                    for i in range(512):
                        acc = 0
                        for k in range(8):
                            for j in range((k & 7) + 1):
                                acc ^= j
                            curr_t = time.perf_counter_ns()
                            acc ^= ((curr_t - prev_t) // jitter_step) & 1
                            prev_t = curr_t
                        bits[i] = acc & 1
                    chunk = np.packbits(bits).tobytes()
                    self._feed_chunk("CPU Timing Jitter", chunk)

                # Regulate pacing (~15-20 iterations/second)
                elapsed = time.time() - loop_start
                if elapsed < 0.05:
                    time.sleep(0.05 - elapsed)

        finally:
            if cap and cap.isOpened():
                cap.release()

    def _update_preview(self, frame: np.ndarray, max_width: int = 320):
        if frame is None or cv2 is None:
            return
        try:
            h, w = frame.shape[:2]
            if w > max_width:
                scale = max_width / float(w)
                frame = cv2.resize(frame, (max_width, int(h * scale)), interpolation=cv2.INTER_AREA)
            _, buffer = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
            b64 = base64.b64encode(buffer).decode("utf-8")
            self.camera_preview_b64 = f"data:image/jpeg;base64,{b64}"
        except Exception:
            pass
