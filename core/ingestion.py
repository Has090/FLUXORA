"""
Module 1: Sensor Ingestion & Pre-Processing
Collects raw physical entropy from webcam frames, microphone PCM audio, and timing jitter.
Extracts least significant bits (LSBs) and packs them into uniform byte blocks (default 4,096 bytes).

Desktop version changes (the extraction logic itself is unchanged):
  * sounddevice import also tolerates a missing PortAudio library (OSError), so the
    app starts even when the microphone driver is not installed.
  * capture_camera() accepts an optional preview callback and a device index/path.
  * capture_microphone() accepts an input-device index chosen in the GUI.
  * list_input_devices(), probe_camera() and simulate_weak_source() helper functions.
"""

import time
from typing import Callable, Dict, List, Optional, Tuple
import numpy as np

try:
    import cv2
except ImportError:
    cv2 = None

try:
    import sounddevice as sd
except (ImportError, OSError):
    # ImportError: package missing.  OSError: PortAudio shared library missing.
    sd = None

DEFAULT_NUM_BYTES = 4096  # 4,096 bytes = 32,768 bits


def camera_available() -> bool:
    """True if OpenCV is installed (a webcam may still be missing)."""
    return cv2 is not None


def microphone_available() -> bool:
    """True if sounddevice and its PortAudio driver loaded correctly."""
    return sd is not None


def list_input_devices() -> List[Tuple[int, str]]:
    """Returns [(device_index, device_name), ...] for every audio INPUT device."""
    if sd is None:
        return []
    devices: List[Tuple[int, str]] = []
    try:
        for index, info in enumerate(sd.query_devices()):
            if info.get("max_input_channels", 0) > 0:
                devices.append((index, str(info.get("name", f"Device {index}"))))
    except Exception:
        return []
    return devices


def probe_camera(device_index: int = 0) -> Tuple[np.ndarray, Tuple[int, int]]:
    """
    Opens the webcam, reads one frame and returns (frame, (width, height)).
    Raises RuntimeError if the camera cannot be opened or read.
    """
    if cv2 is None:
        raise RuntimeError("opencv-python (cv2) is not installed.")
    cap = cv2.VideoCapture(device_index)
    try:
        if not cap.isOpened():
            raise RuntimeError(f"Could not open webcam #{device_index}.")
        ok, frame = cap.read()
        if not ok or frame is None:
            raise RuntimeError(f"Webcam #{device_index} opened but returned no frame.")
        height, width = frame.shape[:2]
        return frame, (int(width), int(height))
    finally:
        cap.release()


def simulate_weak_source(num_bytes: int = DEFAULT_NUM_BYTES) -> bytes:
    """
    DEMO ONLY: returns a constant all-zero block, which is what the LSB extraction
    produces from a covered camera or a perfectly silent microphone. Used to show
    the security gate blocking a weak source without physically covering the device.
    """
    return bytes(num_bytes)


def pack_lsb_bits(bits: np.ndarray, num_bytes: int = DEFAULT_NUM_BYTES) -> bytes:
    """Packs a 1D array of 0/1 bits into exactly num_bytes bytes."""
    required_bits = num_bytes * 8
    bits_uint8 = (bits.flatten()[:required_bits] & 1).astype(np.uint8)
    if len(bits_uint8) < required_bits:
        # Pad if fewer bits were collected than requested
        repeats = (required_bits // max(len(bits_uint8), 1)) + 1
        bits_uint8 = np.tile(bits_uint8, repeats)[:required_bits]
    packed = np.packbits(bits_uint8)
    return packed.tobytes()


def capture_camera(
    num_bytes: int = DEFAULT_NUM_BYTES,
    device_index: int = 0,
    preview_cb: Optional[Callable[[np.ndarray], None]] = None,
) -> bytes:
    """
    Captures consecutive frames from the webcam and takes the least significant bit
    of the difference between consecutive frames to extract sensor noise, packed into bytes.
    preview_cb (optional) is called once with the first BGR frame so the GUI can show it.
    """
    if cv2 is None:
        raise RuntimeError("opencv-python (cv2) is not installed.")

    required_bits = num_bytes * 8
    collected_bits = []

    cap = cv2.VideoCapture(device_index)
    if not cap.isOpened():
        cap.release()
        raise RuntimeError("Could not open webcam (cv2.VideoCapture).")

    try:
        ret, prev_frame = cap.read()
        if not ret or prev_frame is None:
            raise RuntimeError("Failed to read initial frame from webcam.")

        if preview_cb is not None:
            preview_cb(prev_frame.copy())

        prev_gray = prev_frame.astype(np.int16)

        while sum(len(chunk) for chunk in collected_bits) < required_bits:
            ret, frame = cap.read()
            if not ret or frame is None:
                break
            curr_gray = frame.astype(np.int16)
            diff = np.abs(curr_gray - prev_gray).astype(np.uint8)
            lsb = (diff.flatten() & 1).astype(np.uint8)
            collected_bits.append(lsb)
            prev_gray = curr_gray
    finally:
        cap.release()

    if not collected_bits:
        raise RuntimeError("No frame differences captured from webcam.")

    all_bits = np.concatenate(collected_bits)
    return pack_lsb_bits(all_bits, num_bytes)


def capture_microphone(
    num_bytes: int = DEFAULT_NUM_BYTES,
    samplerate: int = 44100,
    device: Optional[int] = None,
) -> bytes:
    """
    Records a short 16-bit PCM audio buffer from the microphone, extracts the least
    significant bit of each sample, and packs the bits into bytes.
    device (optional) is the audio input device index chosen in the GUI.
    """
    if sd is None:
        raise RuntimeError("sounddevice / PortAudio is not available.")

    required_bits = num_bytes * 8

    def record(rate: int) -> np.ndarray:
        data = sd.rec(
            frames=required_bits,
            samplerate=rate,
            channels=1,
            dtype="int16",
            device=device,
        )
        sd.wait()
        return data

    try:
        recording = record(samplerate)
    except Exception as first_error:  # noqa: BLE001
        # Some devices (often on Windows) refuse 44.1 kHz. The LSB extraction does not depend
        # on the sample rate, so retry once with the device's own default rate.
        try:
            info = sd.query_devices(device, "input")
            fallback_rate = int(info["default_samplerate"])
        except Exception:  # noqa: BLE001
            raise first_error
        if fallback_rate == samplerate:
            raise first_error
        try:
            recording = record(fallback_rate)
        except Exception:  # noqa: BLE001
            raise first_error

    lsb = (recording.flatten() & 1).astype(np.uint8)
    return pack_lsb_bits(lsb, num_bytes)


def capture_timing_jitter(num_bytes: int = DEFAULT_NUM_BYTES) -> bytes:
    """
    Records consecutive time.perf_counter_ns() readings, takes the least significant bit
    of each consecutive time difference, and packs the bits into bytes.
    Calibrates timer quantum (e.g., 100 ns on Windows QPC) so LSB extraction works across OS platforms.
    """
    import math

    required_bits = num_bytes * 8
    bits = np.empty(required_bits, dtype=np.uint8)

    # Calibrate timer resolution quantum on this platform (e.g. 100 ns step on Windows QPC)
    calibration = []
    prev = time.perf_counter_ns()
    for _ in range(50):
        curr = time.perf_counter_ns()
        d = curr - prev
        if d > 0:
            calibration.append(d)
        prev = curr
    step = math.gcd(*calibration) if calibration else 1
    if step <= 0:
        step = 1

    prev = time.perf_counter_ns()
    for i in range(required_bits):
        bit_val = 0
        for k in range(16):
            acc = 0
            for j in range((k & 7) + 1):
                acc ^= j
            curr = time.perf_counter_ns()
            bit_val ^= ((curr - prev) // step) & 1
            prev = curr
        bits[i] = bit_val

    return pack_lsb_bits(bits, num_bytes)


def harvest_sources(
    use_camera: bool = True,
    use_microphone: bool = True,
    use_timing: bool = True,
    num_bytes: int = DEFAULT_NUM_BYTES,
) -> Dict[str, bytes]:
    """
    Captures raw packed byte blocks from the selected sources.
    Returns a dictionary mapping source name to its raw bytes block.
    """
    harvested: Dict[str, bytes] = {}
    if use_camera:
        harvested["Camera"] = capture_camera(num_bytes=num_bytes)
    if use_microphone:
        harvested["Microphone"] = capture_microphone(num_bytes=num_bytes)
    if use_timing:
        harvested["Timing Jitter"] = capture_timing_jitter(num_bytes=num_bytes)
    return harvested
