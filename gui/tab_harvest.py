"""Tab 1 - Sensor Ingestion & Pre-Processing (real webcam, microphone and timing jitter)."""

from typing import Any, Dict, List, Optional, Set

import numpy as np
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core import ingestion

from . import theme
from .state import AppState
from .widgets import Badge, Banner, Card, EmptyState, KeyField, Tile, bgr_to_pixmap, wrap_scroll
from .workers import Worker


class SourceResultCard(Card):
    """One captured block: size, hex preview, bit preview, gate verdict, optional camera frame."""

    def __init__(self, name: str, data: bytes, simulated: bool, verdict: Optional[str],
                 preview_pixmap=None):
        super().__init__()
        header = QHBoxLayout()
        header.setSpacing(10)

        # Icon based on source
        icon = "📷" if "Camera" in name else ("🎙️" if "Microphone" in name else "⏱️")
        icon_lbl = QLabel(icon)
        icon_lbl.setObjectName("h2")
        header.addWidget(icon_lbl)

        title = QLabel(name)
        title.setObjectName("h2")
        header.addWidget(title)

        if simulated:
            header.addWidget(Badge("SIMULATED DEMO", "warn"))

        header.addStretch(1)

        size = QLabel(f"{len(data):,} bytes ({len(data) * 8:,} bits)")
        size.setObjectName("caption")
        header.addWidget(size)

        if verdict:
            header.addWidget(Badge(verdict, "pass" if verdict == "PASS" else "fail"))

        self.body.addLayout(header)

        row = QHBoxLayout()
        row.setSpacing(14)
        if preview_pixmap is not None:
            frame_box = QFrame()
            frame_box.setObjectName("code_box")
            fb_layout = QVBoxLayout(frame_box)
            fb_layout.setContentsMargins(4, 4, 4, 4)
            frame_label = QLabel()
            frame_label.setPixmap(preview_pixmap)
            frame_label.setToolTip("Frame captured from the webcam")
            frame_label.setAlignment(Qt.AlignCenter)
            fb_layout.addWidget(frame_label)
            row.addWidget(frame_box, 0, Qt.AlignTop)

        fields = QVBoxLayout()
        fields.setSpacing(8)

        hex_field = KeyField("Sample Data Preview (First 24 packed bytes — Hex)")
        hex_field.set_value(data[:24].hex())
        fields.addWidget(hex_field)

        bits = "".join(str(b) for b in np.unpackbits(np.frombuffer(data[:8], dtype=np.uint8)))
        bit_field = KeyField("Raw Bit Stream (First 64 unpacked bits)")
        bit_field.set_value(bits)
        fields.addWidget(bit_field)

        row.addLayout(fields, 1)
        self.body.addLayout(row)


class HarvestTab(QWidget):
    go_next = pyqtSignal()

    def __init__(self, state: AppState):
        super().__init__()
        self.setObjectName("page")
        self.state = state
        self._workers: List[Worker] = []
        self._preview_frame: Optional[np.ndarray] = None

        root = QHBoxLayout(self)
        root.setContentsMargins(6, 12, 6, 6)
        root.setSpacing(16)

        # ---------------- Left Column: Ingestion Controls ----------------
        left_card = Card(
            "Hardware Ingestion Sources",
            "Collect true physical randomness from local hardware sensors. Extracted LSBs are "
            "packed into 4,096-byte (32,768-bit) cryptographic sample blocks.",
        )
        left_card.setMinimumWidth(440)
        left_card.setMaximumWidth(520)

        # --- Source 1: Camera ---
        tile_cam = Tile()
        self.cb_camera = QCheckBox("📷  Webcam Stream (Frame-Difference LSB)")
        self.cb_camera.setChecked(ingestion.camera_available())
        self.cb_camera.setEnabled(ingestion.camera_available())
        tile_cam.layout.addWidget(self.cb_camera)

        cam_row = QHBoxLayout()
        cam_row.setSpacing(8)
        cam_row.addWidget(QLabel("Camera Device:"))
        self.spin_camera = QSpinBox()
        self.spin_camera.setRange(0, 9)
        self.spin_camera.setToolTip("Index 0 = default webcam. Index 1 or 2 = external camera.")
        cam_row.addWidget(self.spin_camera)

        self.btn_test_camera = QPushButton("Test Camera")
        self.btn_test_camera.setObjectName("small")
        self.btn_test_camera.setEnabled(ingestion.camera_available())
        self.btn_test_camera.clicked.connect(self._test_camera)
        cam_row.addWidget(self.btn_test_camera)
        cam_row.addStretch(1)
        tile_cam.layout.addLayout(cam_row)

        self.camera_status = QLabel("")
        self.camera_status.setObjectName("caption")
        self.camera_status.setWordWrap(True)
        self.camera_status.hide()
        tile_cam.layout.addWidget(self.camera_status)

        self.camera_preview = QLabel()
        self.camera_preview.setAlignment(Qt.AlignCenter)
        self.camera_preview.hide()
        tile_cam.layout.addWidget(self.camera_preview)

        if not ingestion.camera_available():
            self.camera_status.setText("OpenCV is not available.")
            self.camera_status.show()

        left_card.body.addWidget(tile_cam)

        # --- Source 2: Microphone ---
        tile_mic = Tile()
        self.cb_mic = QCheckBox("🎙️  Microphone Audio (PCM Sample LSB)")
        self.cb_mic.setChecked(ingestion.microphone_available())
        self.cb_mic.setEnabled(ingestion.microphone_available())
        tile_mic.layout.addWidget(self.cb_mic)

        mic_row = QHBoxLayout()
        mic_row.setSpacing(8)
        mic_row.addWidget(QLabel("Input Device:"))
        self.combo_mic = QComboBox()
        self.combo_mic.setMinimumWidth(160)
        mic_row.addWidget(self.combo_mic, 1)

        self.btn_refresh_mic = QPushButton("Refresh")
        self.btn_refresh_mic.setObjectName("small")
        self.btn_refresh_mic.clicked.connect(self.refresh_microphones)
        mic_row.addWidget(self.btn_refresh_mic)
        tile_mic.layout.addLayout(mic_row)

        self.mic_status = QLabel("")
        self.mic_status.setObjectName("caption")
        self.mic_status.setWordWrap(True)
        tile_mic.layout.addWidget(self.mic_status)
        self.refresh_microphones()

        left_card.body.addWidget(tile_mic)

        # --- Source 3: Timing Jitter ---
        tile_timing = Tile()
        self.cb_timing = QCheckBox("⏱️  CPU Timing Jitter (Nanosecond Clock Drift)")
        self.cb_timing.setChecked(True)
        tile_timing.layout.addWidget(self.cb_timing)

        timing_desc = QLabel("Measures thread scheduling and instruction execution jitter via high-resolution counters.")
        timing_desc.setObjectName("caption")
        timing_desc.setWordWrap(True)
        tile_timing.layout.addWidget(timing_desc)

        left_card.body.addWidget(tile_timing)

        # --- Security Gate Demo Simulators ---
        tile_demo = Tile()
        demo_head = QHBoxLayout()
        demo_head.addWidget(QLabel("🧪  Security Gate Demo Simulators"))
        demo_head.addStretch(1)
        demo_badge = Badge("DEMO ONLY", "warn")
        demo_head.addWidget(demo_badge)
        tile_demo.layout.addLayout(demo_head)

        self.cb_sim_camera = QCheckBox("Simulate covered camera (constant zero bytes)")
        self.cb_sim_camera.setToolTip("Replaces camera stream with constant bytes to demonstrate gate rejection.")
        tile_demo.layout.addWidget(self.cb_sim_camera)

        self.cb_sim_mic = QCheckBox("Simulate silent microphone (constant zero bytes)")
        self.cb_sim_mic.setToolTip("Replaces audio stream with constant bytes to demonstrate gate rejection.")
        tile_demo.layout.addWidget(self.cb_sim_mic)

        left_card.body.addWidget(tile_demo)

        # --- Action Controls (Pinned outside scroll area) ---
        action_card = Card()
        action_card.body.setContentsMargins(14, 12, 14, 12)
        action_card.body.setSpacing(8)

        action_row = QHBoxLayout()
        action_row.setSpacing(10)

        self.btn_capture = QPushButton("⚡  Capture Physical Entropy")
        self.btn_capture.setObjectName("primary")
        self.btn_capture.setMinimumHeight(42)
        self.btn_capture.clicked.connect(self._capture)
        action_row.addWidget(self.btn_capture, 1)

        self.btn_next = QPushButton("Proceed to Analyze  →")
        self.btn_next.setMinimumHeight(42)
        self.btn_next.clicked.connect(self.go_next.emit)
        self.btn_next.setEnabled(False)
        action_row.addWidget(self.btn_next)

        action_card.body.addLayout(action_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        action_card.body.addWidget(self.progress)

        self.status = Banner("Select physical noise sources and click Capture.", "info")
        action_card.body.addWidget(self.status)

        left_column = QWidget()
        left_column.setMinimumWidth(440)
        left_column.setMaximumWidth(500)
        left_vbox = QVBoxLayout(left_column)
        left_vbox.setContentsMargins(0, 0, 0, 0)
        left_vbox.setSpacing(10)
        left_vbox.addWidget(wrap_scroll(left_card), 1)
        left_vbox.addWidget(action_card, 0)

        root.addWidget(left_column, 0)

        # ---------------- Right Column: Captured Streams ----------------
        self.results_layout = QVBoxLayout()
        self.results_layout.setSpacing(12)
        self.results_layout.setAlignment(Qt.AlignTop)

        self.empty_state = EmptyState(
            icon="⚡",
            title="Awaiting Hardware Capture",
            description="Select physical hardware sources on the left and click 'Capture Physical Entropy' "
                        "to harvest raw environmental noise (4,096 bytes per source).",
        )
        self.results_layout.addWidget(self.empty_state)

        right_host = QWidget()
        right_host.setObjectName("page")
        right_host.setLayout(self.results_layout)
        root.addWidget(wrap_scroll(right_host), 1)

        state.harvested_changed.connect(self.refresh_results)
        state.analysis_changed.connect(self.refresh_results)

    def _start(self, worker: Worker) -> None:
        """Keeps a reference to the thread until it ends."""
        self._workers = [w for w in self._workers if not w.isFinished()]
        self._workers.append(worker)
        worker.start()

    # ------------------------------------------------------------------ devices
    def refresh_microphones(self) -> None:
        self.combo_mic.clear()
        if not ingestion.microphone_available():
            self.combo_mic.addItem("(no audio driver)", None)
            self.combo_mic.setEnabled(False)
            self.btn_refresh_mic.setEnabled(False)
            self.mic_status.setText("sounddevice / PortAudio is not available.")
            return

        devices = ingestion.list_input_devices()
        self.combo_mic.addItem("Default System Input", None)
        for index, name in devices:
            self.combo_mic.addItem(f"{name}  [#{index}]", index)
        self.combo_mic.setEnabled(True)
        self.mic_status.setText(f"{len(devices)} audio device(s) detected." if devices else "No microphone detected.")

    def _test_camera(self) -> None:
        index = self.spin_camera.value()
        self.btn_test_camera.setEnabled(False)
        self.btn_capture.setEnabled(False)
        self.camera_status.setText("Probing webcam sensor…")
        self.camera_status.show()
        worker = Worker(lambda progress: ingestion.probe_camera(index))
        worker.succeeded.connect(self._camera_ok)
        worker.failed.connect(self._camera_failed)
        worker.finished.connect(self._camera_test_finished)
        self._start(worker)

    def _camera_test_finished(self) -> None:
        self.btn_test_camera.setEnabled(ingestion.camera_available())
        self.btn_capture.setEnabled(True)

    def _camera_ok(self, result: Any) -> None:
        frame, (width, height) = result
        self.camera_status.setText(f"Camera #{self.spin_camera.value()} connected ({width}×{height}).")
        self.camera_status.show()
        self.camera_preview.setPixmap(bgr_to_pixmap(frame, 190))
        self.camera_preview.show()

    def _camera_failed(self, message: str) -> None:
        self.camera_status.setText(message)
        self.camera_status.show()
        self.camera_preview.hide()

    # ------------------------------------------------------------------ capture
    def _capture(self) -> None:
        use_camera = self.cb_camera.isChecked()
        use_mic = self.cb_mic.isChecked()
        use_timing = self.cb_timing.isChecked()
        if not (use_camera or use_mic or use_timing):
            self.status.set("warn", "Select at least one entropy source to capture.")
            return

        sim_camera = self.cb_sim_camera.isChecked()
        sim_mic = self.cb_sim_mic.isChecked()
        camera_index = self.spin_camera.value()
        mic_device = self.combo_mic.currentData()
        num_bytes = ingestion.DEFAULT_NUM_BYTES

        def job(progress) -> Dict[str, Any]:
            data: Dict[str, bytes] = {}
            simulated: Set[str] = set()
            errors = []
            preview: Dict[str, Any] = {}

            if use_camera:
                progress("Reading webcam optical noise…", 0, 0)
                if sim_camera:
                    data["Camera"] = ingestion.simulate_weak_source(num_bytes)
                    simulated.add("Camera")
                else:
                    try:
                        data["Camera"] = ingestion.capture_camera(
                            num_bytes=num_bytes,
                            device_index=camera_index,
                            preview_cb=lambda frame: preview.update(frame=frame),
                        )
                    except Exception as exc:
                        errors.append(f"Camera: {exc}")

            if use_mic:
                progress("Sampling acoustic room noise…", 0, 0)
                if sim_mic:
                    data["Microphone"] = ingestion.simulate_weak_source(num_bytes)
                    simulated.add("Microphone")
                else:
                    try:
                        data["Microphone"] = ingestion.capture_microphone(
                            num_bytes=num_bytes, device=mic_device
                        )
                    except Exception as exc:
                        errors.append(f"Microphone: {exc}")

            if use_timing:
                progress("Measuring CPU clock jitter…", 0, 0)
                try:
                    data["Timing Jitter"] = ingestion.capture_timing_jitter(num_bytes=num_bytes)
                except Exception as exc:
                    errors.append(f"Timing jitter: {exc}")

            return {"data": data, "simulated": simulated, "errors": errors, "preview": preview.get("frame")}

        self.btn_capture.setEnabled(False)
        self.btn_test_camera.setEnabled(False)
        self.btn_next.setEnabled(False)
        self.progress.setRange(0, 0)
        self.status.set("info", "Ingesting physical entropy from hardware...")

        worker = Worker(job)
        worker.progress.connect(lambda text, _d, _t: self.status.set("info", text))
        worker.succeeded.connect(self._capture_done)
        worker.failed.connect(self._capture_crashed)
        self._start(worker)

    def _capture_done(self, result: Dict[str, Any]) -> None:
        self.progress.setRange(0, 1)
        self.progress.setValue(1)
        self.btn_capture.setEnabled(True)
        self.btn_test_camera.setEnabled(ingestion.camera_available())
        self._preview_frame = result["preview"]
        data, errors = result["data"], result["errors"]

        if data:
            self.state.set_harvest(data, result["simulated"])
            self.btn_next.setEnabled(True)
            msg = f"Successfully harvested {len(data)} source(s). Statistical & ML analysis complete."
            if errors:
                msg += "  Warnings: " + " | ".join(errors)
            self.status.set("warn" if errors else "ok", msg)
        else:
            self.state.set_harvest({}, set())
            self.status.set("bad", "Capture failed. " + " | ".join(errors))

    def _capture_crashed(self, message: str) -> None:
        self.progress.setRange(0, 1)
        self.btn_capture.setEnabled(True)
        self.btn_test_camera.setEnabled(ingestion.camera_available())
        self.status.set("bad", f"Capture error: {message}")

    # ------------------------------------------------------------------ results
    def refresh_results(self) -> None:
        while self.results_layout.count():
            item = self.results_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        if not self.state.harvested:
            self.empty_state = EmptyState(
                icon="⚡",
                title="Awaiting Hardware Capture",
                description="Select physical hardware sources on the left and click 'Capture Physical Entropy' "
                            "to harvest raw environmental noise (4,096 bytes per source).",
            )
            self.results_layout.addWidget(self.empty_state)
            return

        verdicts = {r["source"]: r["verdict"] for r in self.state.analyses}
        for name, data in self.state.harvested.items():
            pixmap = None
            if name == "Camera" and self._preview_frame is not None and name not in self.state.simulated:
                pixmap = bgr_to_pixmap(self._preview_frame, 180)
            self.results_layout.addWidget(
                SourceResultCard(name, data, name in self.state.simulated, verdicts.get(name), pixmap)
            )
