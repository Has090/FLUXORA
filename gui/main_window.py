"""Main application window: header, four module tabs, menu bar and status bar."""

from typing import List

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QKeySequence
from PyQt5.QtWidgets import (
    QAction,
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core import analyzer, ingestion, report

from .state import AppState
from .tab_analyze import AnalyzeTab
from .tab_attack import AttackTab
from .tab_harvest import HarvestTab
from .tab_vault import VaultTab
from .widgets import Card

APP_TITLE = "Entropy Quality & Key Vault"
MEMBERS = "Shawaiz Ali (L23-0510)  •  Aimen Abdul (L23-0670)  •  Hassan Raza (L23-3049)"


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.setMinimumSize(980, 600)
        screen = QApplication.primaryScreen()
        if screen is not None:  # never open bigger than a small laptop screen
            avail = screen.availableGeometry()
            self.resize(min(1240, int(avail.width() * 0.94)), min(840, int(avail.height() * 0.92)))
        else:
            self.resize(1240, 820)

        self.state = AppState()

        central = QWidget()
        central.setObjectName("page")
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(20, 16, 20, 10)
        layout.setSpacing(12)

        # ---- header ----
        header = Card()
        header.body.setContentsMargins(18, 10, 18, 10)
        header.body.setSpacing(0)
        header_row = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(2)
        title = QLabel("Entropy Quality Assessment & Key Generation Tool")
        title.setObjectName("h1")
        titles.addWidget(title)
        members = QLabel(MEMBERS)
        members.setObjectName("muted")
        titles.addWidget(members)
        header_row.addLayout(titles, 1)
        chip = QLabel("CS3002 INFORMATION SECURITY  •  FAST-NU LAHORE")
        chip.setObjectName("chip")
        header_row.addWidget(chip, 0, Qt.AlignTop)
        header.body.addLayout(header_row)
        layout.addWidget(header)

        # ---- tabs ----
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.harvest_tab = HarvestTab(self.state)
        self.analyze_tab = AnalyzeTab(self.state)
        self.vault_tab = VaultTab(self.state)
        self.attack_tab = AttackTab(self.state)
        for page in (self.harvest_tab, self.analyze_tab, self.vault_tab, self.attack_tab):
            self.tabs.addTab(page, "")
        layout.addWidget(self.tabs, 1)

        self.harvest_tab.go_next.connect(lambda: self.tabs.setCurrentIndex(1))
        self.analyze_tab.go_back.connect(lambda: self.tabs.setCurrentIndex(0))
        self.analyze_tab.go_next.connect(lambda: self.tabs.setCurrentIndex(2))
        self.vault_tab.go_back.connect(lambda: self.tabs.setCurrentIndex(1))
        self.vault_tab.go_next.connect(lambda: self.tabs.setCurrentIndex(3))
        self.attack_tab.go_back.connect(lambda: self.tabs.setCurrentIndex(2))

        self.state.harvested_changed.connect(self._update_tab_titles)
        self.state.analysis_changed.connect(self._update_tab_titles)
        self.state.vault_changed.connect(self._update_tab_titles)
        self.state.exploit_changed.connect(self._update_tab_titles)
        self._update_tab_titles()

        self._build_menus()
        self.statusBar().showMessage(self._device_summary())

    # ------------------------------------------------------------------ tabs
    def _update_tab_titles(self) -> None:
        s = self.state
        titles = [
            "1. Harvest" + (f"  ({len(s.harvested)})" if s.harvested else ""),
            "2. Analyze" + (f"  ({len(s.passing)}/{len(s.analyses)} pass)" if s.analyses else ""),
            "3. Key Vault" + ("  ✓" if s.vault is not None else ""),
            "4. Attack && Tests" + ("  ✓" if s.exploit is not None else ""),
        ]
        for index, text in enumerate(titles):
            self.tabs.setTabText(index, text)

    # ------------------------------------------------------------------ menus
    def _build_menus(self) -> None:
        file_menu = self.menuBar().addMenu("&File")
        act_report = QAction("&Export session report…", self)
        act_report.setShortcut(QKeySequence("Ctrl+E"))
        act_report.triggered.connect(self._export_report)
        file_menu.addAction(act_report)
        act_open = QAction("&Open vault file…", self)
        act_open.setShortcut(QKeySequence.Open)
        act_open.triggered.connect(self.vault_tab.open_vault_file)
        file_menu.addAction(act_open)
        file_menu.addSeparator()
        act_quit = QAction("E&xit", self)
        act_quit.setShortcut(QKeySequence.Quit)
        act_quit.triggered.connect(self.close)
        file_menu.addAction(act_quit)

        tools_menu = self.menuBar().addMenu("&Tools")
        act_devices = QAction("&Check devices", self)
        act_devices.triggered.connect(self._show_devices)
        tools_menu.addAction(act_devices)

        help_menu = self.menuBar().addMenu("&Help")
        act_about = QAction("&About", self)
        act_about.triggered.connect(self._about)
        help_menu.addAction(act_about)

    def _device_summary(self) -> str:
        cam = "OpenCV ready" if ingestion.camera_available() else "OpenCV missing"
        mic_count = len(ingestion.list_input_devices())
        mic = f"{mic_count} microphone(s)" if ingestion.microphone_available() else "audio driver missing"
        return f"Ready  |  Webcam: {cam}  |  Audio: {mic}"

    def _show_devices(self) -> None:
        lines = [
            f"OpenCV (webcam): {'installed' if ingestion.camera_available() else 'NOT installed'}",
            f"PortAudio / sounddevice (microphone): "
            f"{'available' if ingestion.microphone_available() else 'NOT available'}",
        ]
        devices = ingestion.list_input_devices()
        if devices:
            lines.append("")
            lines.append("Audio input devices:")
            lines += [f"  #{index}  {name}" for index, name in devices]
        QMessageBox.information(self, "Devices", "\n".join(lines))

    def _export_report(self) -> None:
        s = self.state
        if not s.analyses:
            QMessageBox.information(self, "Nothing to export", "Capture and analyze some entropy first.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export session report", "entropy_session_report.md", "Markdown (*.md);;Text (*.txt)"
        )
        if not path:
            return
        text = report.build_report(
            analyses=s.analyses,
            min_entropy_threshold=s.min_entropy_threshold,
            dispersion_threshold=s.dispersion_threshold,
            window_size=analyzer.WINDOW_SIZE,
            simulated=sorted(s.simulated),
            vault=s.vault,
            nist_rows=s.nist_rows,
            exploit=s.exploit,
        )
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            QMessageBox.critical(self, "Could not write report", str(exc))
            return
        self.statusBar().showMessage(f"Report saved to {path}", 6000)

    def _about(self) -> None:
        QMessageBox.about(
            self,
            f"About {APP_TITLE}",
            f"<h3>{APP_TITLE}</h3>"
            "<p>Desktop prototype for CS3002 Information Security (BCS-7K), FAST-NU Lahore.</p>"
            f"<p>{MEMBERS}</p>"
            "<p>Harvests physical entropy (webcam, microphone, timing jitter), checks its quality "
            "with statistics and KMeans clustering <i>before</i> hashing, derives keys with "
            "HKDF-SHA256, and demonstrates how weak randomness breaks keys.</p>",
        )

    # ------------------------------------------------------------------ closing
    def closeEvent(self, event) -> None:  # noqa: N802 (Qt naming)
        workers: List = list(self.harvest_tab._workers) + list(self.attack_tab._workers)
        for worker in workers:
            if worker.isRunning():
                worker.wait(5000)
        super().closeEvent(event)
