"""
Module 1: Sensor Ingestion & Pre-Processing
Collects raw physical entropy from webcam frames and microphone PCM audio.
Extracts least significant bits (LSBs) and packs them into uniform byte blocks (default 4,096 bytes).

Desktop version enhancements:
  * sounddevice import tolerates a missing PortAudio library (OSError), so the
    app starts even when the microphone driver is not installed.
  * list_input_devices() filters Windows host APIs so only active, enabled physical
    microphones are shown (hiding Sound Mapper, Stereo Mix, disabled pins, and duplicates).
  * capture_camera() accepts an optional preview callback, waits out duplicate cached frames
    on Windows Media Foundation, and samples evenly across the sensor.
  * capture_microphone() accepts an input-device index and retries with the device's default rate.
  * probe_camera() and simulate_weak_source() helper functions.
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

EXCLUDED_MIC_SUBSTRINGS = (
    "sound mapper",
    "primary sound capture",
    "stereo mix",
    "what u hear",
    "pc speaker",
    "loopback",
)


def camera_available() -> bool:
    """True if OpenCV is installed (a webcam may still be missing)."""
    return cv2 is not None


def microphone_available() -> bool:
    """True if sounddevice and its PortAudio driver loaded correctly."""
    return sd is not None


def list_input_devices() -> List[Tuple[int, str]]:
    """
    Returns [(device_index, device_name), ...] for enabled physical microphones.
    On Windows, PortAudio lists every endpoint up to 4 times across MME, DirectSound,
    WASAPI, and WDM-KS (including mappers, loopback/PC-speaker pins, and disabled devices).
    Cross-filtering DirectSound inputs against WASAPI active endpoints yields clean,
    untruncated names for enabled microphones only while preserving 16-bit PCM LSB fidelity.
    """
    if sd is None:
        return []
    try:
        all_devs = list(sd.query_devices())
    except Exception:
        return []

    allowed_indices = None
    wasapi_names = set()
    if hasattr(sd, "query_hostapis"):
        try:
            apis = list(sd.query_hostapis())
            ds_api = next((a for a in apis if "directsound" in str(a.get("name", "")).lower()), None)
            wasapi_api = next((a for a in apis if "wasapi" in str(a.get("name", "")).lower()), None)

            if wasapi_api:
                for idx in wasapi_api.get("devices", []):
                    if 0 <= idx < len(all_devs) and all_devs[idx].get("max_input_channels", 0) > 0:
                        w_name = str(all_devs[idx].get("name", "")).strip().lower()
                        if w_name:
                            wasapi_names.add(w_name)

            if ds_api:
                allowed_indices = set(ds_api.get("devices", []))
            elif apis:
                def_api_idx = getattr(sd.default, "hostapi", 0)
                if isinstance(def_api_idx, int) and 0 <= def_api_idx < len(apis):
                    allowed_indices = set(apis[def_api_idx].get("devices", []))
        except Exception:
            allowed_indices = None
            wasapi_names = set()

    def _collect(require_wasapi_match: bool) -> List[Tuple[int, str]]:
        result: List[Tuple[int, str]] = []
        seen_names = set()
        for index, info in enumerate(all_devs):
            if info.get("max_input_channels", 0) <= 0:
                continue
            if allowed_indices is not None and index not in allowed_indices:
                continue
            name = str(info.get("name", f"Device {index}")).strip()
            low = name.lower()
            if any(ex in low for ex in EXCLUDED_MIC_SUBSTRINGS):
                continue
            if require_wasapi_match and wasapi_names:
                if not any(low == wn or low.startswith(wn) or wn.startswith(low) for wn in wasapi_names):
                    continue
            if low in seen_names:
                continue
            seen_names.add(low)
            result.append((index, name))
        return result

    devices = _collect(require_wasapi_match=True)
    if not devices and wasapi_names:
        devices = _collect(require_wasapi_match=False)
    return devices


def wdmks_candidates(device: Optional[int] = None) -> List[Tuple[int, int]]:
    """
    Finds matching Windows WDM-KS raw kernel-streaming input devices (and their
    default sample rates) for a selected friendly DirectSound/WASAPI device.
    WDM-KS bypasses Windows Audio Engine enhancements, noise gates, and canned
    startup dither patterns. Returns [] on non-Windows or mocked audio drivers.
    """
    if sd is None or not hasattr(sd, "query_hostapis"):
        return []
    try:
        all_devs = list(sd.query_devices())
        apis = list(sd.query_hostapis())
    except Exception:
        return []

    wdm_api = next((a for a in apis if "wdm-ks" in str(a.get("name", "")).lower()), None)
    if not wdm_api:
        return []

    target_base = ""
    if device is not None and 0 <= device < len(all_devs):
        raw_name = str(all_devs[device].get("name", "")).strip().lower()
        target_base = raw_name.split("(", 1)[0].strip()

    candidates: List[Tuple[int, int]] = []
    for idx in wdm_api.get("devices", []):
        if not (0 <= idx < len(all_devs)):
            continue
        info = all_devs[idx]
        if info.get("max_input_channels", 0) <= 0:
            continue
        name = str(info.get("name", "")).strip().lower()
        if any(ex in name for ex in EXCLUDED_MIC_SUBSTRINGS):
            continue
        if target_base and not (target_base in name or name.split("(", 1)[0].strip().startswith(target_base)):
            continue
        sr = int(info.get("default_samplerate", 48000) or 48000)
        candidates.append((idx, sr))

    # Prefer full-band rates (44.1k/48k+) before narrowband 16kHz voice endpoints
    candidates.sort(key=lambda item: (0 if item[1] >= 44100 else 1, item[0]))
    return candidates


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
    preview_cb (optional) is called once with a BGR frame so the GUI can display it.
    """
    if cv2 is None:
        raise RuntimeError("opencv-python (cv2) is not installed.")

    required_bits = num_bytes * 8
    collected_bits: List[np.ndarray] = []

    cap = cv2.VideoCapture(device_index)
    if not cap.isOpened():
        cap.release()
        raise RuntimeError("Could not open webcam (cv2.VideoCapture).")

    is_real_cv = type(cap).__name__ == "VideoCapture"

    try:
        if is_real_cv:
            # Discard initial warm-up frames while camera auto-exposure settles.
            for _ in range(4):
                cap.read()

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

            # Windows MSMF often yields cached duplicate frames between sensor ticks; wait briefly for a fresh frame.
            if is_real_cv and np.array_equal(frame, prev_frame):
                for _ in range(5):
                    time.sleep(0.02)
                    ret2, fresh = cap.read()
                    if not ret2 or fresh is None:
                        break
                    frame = fresh
                    if not np.array_equal(frame, prev_frame):
                        break

            curr_gray = frame.astype(np.int16)
            diff = np.abs(curr_gray - prev_gray).astype(np.uint8)
            flat = diff.reshape(-1)
            if len(flat) > 16384:
                # Sample evenly across the entire CMOS frame so uniform sensor noise isn't skipped by top borders.
                step = max(1, len(flat) // 8192)
                lsb = (flat[::step][:8192] & 1).astype(np.uint8)
            else:
                lsb = (flat & 1).astype(np.uint8)
            collected_bits.append(lsb)
            prev_frame = frame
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


def harvest_sources(
    use_camera: bool = True,
    use_microphone: bool = True,
    num_bytes: int = DEFAULT_NUM_BYTES,
) -> Dict[str, bytes]:
    """
    Captures raw packed byte blocks from the selected physical sources.
    Returns a dictionary mapping source name to its raw bytes block.
    """
    harvested: Dict[str, bytes] = {}
    if use_camera:
        harvested["Camera"] = capture_camera(num_bytes=num_bytes)
    if use_microphone:
        harvested["Microphone"] = capture_microphone(num_bytes=num_bytes)
    return harvested
