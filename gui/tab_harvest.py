"""Tab 1 - Sensor Ingestion & Pre-Processing (real webcam, microphone and timing jitter)."""

from typing import Any, Dict, List, Optional, Set

import numpy as np
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core import ingestion

from .state import AppState
from .widgets import Badge, Banner, Card, KeyField, bgr_to_pixmap, wrap_scroll
from .workers import Worker


class SourceResultCard(Card):
    """One captured block: size, hex preview, bit preview, gate verdict, optional camera frame."""

    def __init__(self, name: str, data: bytes, simulated: bool, verdict: Optional[str],
                 preview_pixmap=None):
        super().__init__()
        header = QHBoxLayout()
        title = QLabel(name)
        title.setObjectName("h2")
        header.addWidget(title)
        if simulated:
            header.addWidget(Badge("SIMULATED DEMO DATA", "warn"))
        header.addStretch(1)
        if verdict:
            header.addWidget(Badge(verdict, "pass" if verdict == "PASS" else "fail"))
        size = QLabel(f"{len(data):,} bytes ({len(data) * 8:,} bits)")
        size.setObjectName("caption")
        header.addWidget(size)
        self.body.addLayout(header)

        row = QHBoxLayout()
        row.setSpacing(14)
        if preview_pixmap is not None:
            frame_label = QLabel()
            frame_label.setPixmap(preview_pixmap)
            frame_label.setToolTip("First frame captured from the webcam")
            frame_label.setAlignment(Qt.AlignTop)
            row.addWidget(frame_label)

        fields = QVBoxLayout()
        hex_field = KeyField("First 24 packed bytes (hex)")
        hex_field.set_value(data[:24].hex())
        bits = "".join(str(b) for b in np.unpackbits(np.frombuffer(data[:8], dtype=np.uint8)))
        bit_field = KeyField("First 64 unpacked bits")
        bit_field.set_value(bits)
        fields.addWidget(hex_field)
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
        root.setContentsMargins(4, 14, 4, 4)
        root.setSpacing(16)

        # ---------------- left column: controls ----------------
        left = QVBoxLayout()
        left.setSpacing(12)

        sources = Card(
            "1. Entropy sources",
            "Choose which physical sources to read. LSBs are extracted and packed into "
            "4,096-byte (32,768-bit) blocks. The “Demo” boxes replace a source with weak constant "
            "data so you can show the security gate working.",
        )
        # Camera
        self.cb_camera = QCheckBox("Webcam (frame-difference LSB)")
        self.cb_camera.setChecked(ingestion.camera_available())
        self.cb_camera.setEnabled(ingestion.camera_available())
        sources.body.addWidget(self.cb_camera)
        cam_row = QHBoxLayout()
        cam_row.addSpacing(26)
        cam_row.addWidget(QLabel("Camera index:"))
        self.spin_camera = QSpinBox()
        self.spin_camera.setRange(0, 9)
        self.spin_camera.setToolTip("0 = default webcam. Try 1 or 2 for an external camera.")
        cam_row.addWidget(self.spin_camera)
        self.btn_test_camera = QPushButton("Test camera")
        self.btn_test_camera.setObjectName("small")
        self.btn_test_camera.setEnabled(ingestion.camera_available())
        self.btn_test_camera.clicked.connect(self._test_camera)
        cam_row.addWidget(self.btn_test_camera)
        cam_row.addStretch(1)
        sources.body.addLayout(cam_row)
        self.camera_status = QLabel("")
        self.camera_status.setObjectName("caption")
        self.camera_status.setWordWrap(True)
        self.camera_status.setContentsMargins(26, 0, 0, 0)
        self.camera_status.hide()
        sources.body.addWidget(self.camera_status)
        self.camera_preview = QLabel()
        self.camera_preview.setContentsMargins(26, 0, 0, 0)
        self.camera_preview.hide()
        sources.body.addWidget(self.camera_preview)
        if not ingestion.camera_available():
            self.camera_status.setText("opencv-python is not installed (pip install opencv-python).")
            self.camera_status.show()

        self.cb_sim_camera = QCheckBox("Demo: simulate a covered camera (constant data)")
        self.cb_sim_camera.setToolTip(
            "Presentation helper. Uses an all-zero block instead of the webcam so you can show the "
            "security gate blocking a weak source. The result is labelled SIMULATED."
        )
        self.cb_sim_camera.setContentsMargins(26, 0, 0, 0)
        sources.body.addWidget(self.cb_sim_camera)

        # Microphone
        self.cb_mic = QCheckBox("Microphone (PCM sample LSB)")
        self.cb_mic.setChecked(ingestion.microphone_available())
        self.cb_mic.setEnabled(ingestion.microphone_available())
        sources.body.addWidget(self.cb_mic)
        mic_row = QHBoxLayout()
        mic_row.addSpacing(26)
        mic_row.addWidget(QLabel("Input device:"))
        self.combo_mic = QComboBox()
        self.combo_mic.setMinimumWidth(150)
        mic_row.addWidget(self.combo_mic, 1)
        self.btn_refresh_mic = QPushButton("Refresh")
        self.btn_refresh_mic.setObjectName("small")
        self.btn_refresh_mic.clicked.connect(self.refresh_microphones)
        mic_row.addWidget(self.btn_refresh_mic)
        sources.body.addLayout(mic_row)
        self.mic_status = QLabel("")
        self.mic_status.setObjectName("caption")
        self.mic_status.setWordWrap(True)
        self.mic_status.setContentsMargins(26, 0, 0, 0)
        sources.body.addWidget(self.mic_status)
        self.refresh_microphones()

        self.cb_sim_mic = QCheckBox("Demo: simulate a silent microphone (constant data)")
        self.cb_sim_mic.setToolTip(
            "Presentation helper. Uses an all-zero block instead of the microphone. "
            "The result is labelled SIMULATED."
        )
        self.cb_sim_mic.setContentsMargins(26, 0, 0, 0)
        sources.body.addWidget(self.cb_sim_mic)

        # Timing
        self.cb_timing = QCheckBox("Timing jitter (nanosecond clock LSB)")
        self.cb_timing.setChecked(True)
        sources.body.addWidget(self.cb_timing)
        left.addWidget(sources)

        left.addStretch(1)

        options_host = QWidget()
        options_host.setObjectName("page")
        options_host.setLayout(left)

        # The action buttons stay pinned under the scrolling option cards, always visible.
        self.btn_capture = QPushButton("Capture physical entropy")
        self.btn_capture.setObjectName("primary")
        self.btn_capture.setMinimumHeight(40)
        self.btn_capture.clicked.connect(self._capture)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)

        self.status = Banner("Choose your sources and click Capture.", "info")

        self.btn_next = QPushButton("Analyze  →")
        self.btn_next.setMinimumHeight(40)
        self.btn_next.clicked.connect(self.go_next.emit)
        self.btn_next.setEnabled(False)

        left_column = QWidget()
        left_column.setObjectName("page")
        left_column.setFixedWidth(452)
        left_outer = QVBoxLayout(left_column)
        left_outer.setContentsMargins(0, 0, 0, 0)
        left_outer.setSpacing(10)
        left_outer.addWidget(wrap_scroll(options_host), 1)
        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        action_row.addWidget(self.btn_capture, 1)
        action_row.addWidget(self.btn_next)
        left_outer.addLayout(action_row)
        left_outer.addWidget(self.progress)
        left_outer.addWidget(self.status)
        root.addWidget(left_column, 0)

        # ---------------- right column: captured data ----------------
        self.results_layout = QVBoxLayout()
        self.results_layout.setSpacing(12)
        self.results_layout.setAlignment(Qt.AlignTop)
        self.empty_note = Card("Captured data")
        note = QLabel("Nothing captured yet. Raw bytes from each source will appear here.")
        note.setObjectName("muted")
        self.empty_note.body.addWidget(note)
        self.results_layout.addWidget(self.empty_note)
        right_host = QWidget()
        right_host.setObjectName("page")
        right_host.setLayout(self.results_layout)
        root.addWidget(wrap_scroll(right_host), 1)

        state.harvested_changed.connect(self.refresh_results)
        state.analysis_changed.connect(self.refresh_results)

    def _start(self, worker: Worker) -> None:
        """Keeps a reference to the thread until it ends (a running QThread must not be garbage collected)."""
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
            self.mic_status.setText(
                "sounddevice / PortAudio not available. On Linux run: sudo apt install libportaudio2"
            )
            return
        devices = ingestion.list_input_devices()
        self.combo_mic.addItem("System default", None)
        for index, name in devices:
            self.combo_mic.addItem(f"{name}  [#{index}]", index)
        self.combo_mic.setEnabled(True)
        self.mic_status.setText(
            f"{len(devices)} input device(s) found." if devices else "No microphone detected."
        )

    def _test_camera(self) -> None:
        index = self.spin_camera.value()
        self.btn_test_camera.setEnabled(False)
        self.btn_capture.setEnabled(False)
        self.camera_status.setText("Opening camera…")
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
        self.camera_status.setText(f"Camera #{self.spin_camera.value()} works ({width}×{height}).")
        self.camera_status.show()
        self.camera_preview.setPixmap(bgr_to_pixmap(frame, 200))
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
            self.status.set("warn", "Select at least one entropy source.")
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
                progress("Reading webcam frames…", 0, 0)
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
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"Camera: {exc}")
            if use_mic:
                progress("Recording microphone…", 0, 0)
                if sim_mic:
                    data["Microphone"] = ingestion.simulate_weak_source(num_bytes)
                    simulated.add("Microphone")
                else:
                    try:
                        data["Microphone"] = ingestion.capture_microphone(
                            num_bytes=num_bytes, device=mic_device
                        )
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"Microphone: {exc}")
            if use_timing:
                progress("Sampling timing jitter…", 0, 0)
                try:
                    data["Timing Jitter"] = ingestion.capture_timing_jitter(num_bytes=num_bytes)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"Timing jitter: {exc}")
            return {"data": data, "simulated": simulated, "errors": errors, "preview": preview.get("frame")}

        self.btn_capture.setEnabled(False)
        self.btn_test_camera.setEnabled(False)
        self.btn_next.setEnabled(False)
        self.progress.setRange(0, 0)  # busy animation
        self.status.set("info", "Capturing…")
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
            msg = f"Captured {len(data)} source(s). Analysis finished — open the Analyze tab."
            if errors:
                msg += "  Problems: " + " | ".join(errors)
            self.status.set("warn" if errors else "ok", msg)
        else:
            self.state.set_harvest({}, set())
            self.status.set("bad", "Nothing was captured. " + " | ".join(errors))

    def _capture_crashed(self, message: str) -> None:
        self.progress.setRange(0, 1)
        self.btn_capture.setEnabled(True)
        self.btn_test_camera.setEnabled(ingestion.camera_available())
        self.status.set("bad", f"Capture failed: {message}")

    # ------------------------------------------------------------------ results
    def refresh_results(self) -> None:
        while self.results_layout.count():
            item = self.results_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        if not self.state.harvested:
            self.empty_note = Card("Captured data")
            note = QLabel("Nothing captured yet. Raw bytes from each source will appear here.")
            note.setObjectName("muted")
            self.empty_note.body.addWidget(note)
            self.results_layout.addWidget(self.empty_note)
            return

        verdicts = {r["source"]: r["verdict"] for r in self.state.analyses}
        for name, data in self.state.harvested.items():
            pixmap = None
            if name == "Camera" and self._preview_frame is not None and name not in self.state.simulated:
                pixmap = bgr_to_pixmap(self._preview_frame, 170)
            self.results_layout.addWidget(
                SourceResultCard(name, data, name in self.state.simulated, verdicts.get(name), pixmap)
            )
