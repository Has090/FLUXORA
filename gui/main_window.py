"""Main application window: executive header, segmented module navigation, menu bar and status bar."""

from typing import List

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont, QKeySequence
from PyQt5.QtWidgets import (
    QAction,
    QApplication,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core import analyzer, ingestion, report

from . import theme
from .state import AppState
from .tab_analyze import AnalyzeTab
from .tab_attack import AttackTab
from .tab_harvest import HarvestTab
from .tab_vault import VaultTab
from .widgets import Card

APP_TITLE = "FLUXORA — Entropy Quality & Key Vault"
MEMBERS = "Shawaiz Ali (L23-0510)   •   Aimen Abdul (L23-0670)   •   Hassan Raza (L23-3049)"


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.setMinimumSize(1020, 680)

        screen = QApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            self.resize(min(1280, int(avail.width() * 0.92)), min(860, int(avail.height() * 0.90)))
        else:
            self.resize(1240, 840)

        self.state = AppState()
        self.setStyleSheet(theme.STYLESHEET)

        central = QWidget()
        central.setObjectName("page")
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(22, 16, 22, 12)
        layout.setSpacing(14)

        # ---- Header Bar ----
        header = Card()
        header.body.setContentsMargins(20, 14, 20, 14)
        header.body.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.setSpacing(12)

        # Brand & Title
        title_box = QVBoxLayout()
        title_box.setSpacing(2)

        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        logo = QLabel("🛡️")
        logo.setFont(QFont(theme.UI_FONT, 14))
        title_row.addWidget(logo)

        brand = QLabel("FLUXORA")
        brand.setObjectName("h1")
        brand.setStyleSheet(f"color: {theme.PRIMARY}; font-weight: 800; font-size: 15pt;")
        title_row.addWidget(brand)

        sep = QLabel("—")
        sep.setStyleSheet(f"color: {theme.SUBTLE}; font-size: 13pt;")
        title_row.addWidget(sep)

        title = QLabel("Entropy Quality Assessment & Key Generation Tool")
        title.setObjectName("h2")
        title_row.addWidget(title)
        title_row.addStretch(1)

        title_box.addLayout(title_row)

        members = QLabel(f"Project Team:  {MEMBERS}")
        members.setObjectName("caption")
        title_box.addWidget(members)
        top_row.addLayout(title_box, 1)

        # Metadata badges on the right
        badge_box = QHBoxLayout()
        badge_box.setSpacing(8)

        chip_course = QLabel("CS3002 INFOSEC")
        chip_course.setObjectName("chip")
        badge_box.addWidget(chip_course)

        chip_uni = QLabel("FAST-NU LAHORE")
        chip_uni.setObjectName("chip")
        badge_box.addWidget(chip_uni)

        top_row.addLayout(badge_box)
        header.body.addLayout(top_row)
        layout.addWidget(header)

        # ---- Segmented Tab Navigation ----
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(False)

        self.harvest_tab = HarvestTab(self.state)
        self.analyze_tab = AnalyzeTab(self.state)
        self.vault_tab = VaultTab(self.state)
        self.attack_tab = AttackTab(self.state)

        for page in (self.harvest_tab, self.analyze_tab, self.vault_tab, self.attack_tab):
            self.tabs.addTab(page, "")

        layout.addWidget(self.tabs, 1)

        # Step navigation signals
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
            "4. Attack && NIST" + ("  ✓" if s.exploit is not None else ""),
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
        act_devices = QAction("&Check hardware devices", self)
        act_devices.triggered.connect(self._show_devices)
        tools_menu.addAction(act_devices)

        help_menu = self.menuBar().addMenu("&Help")
        act_about = QAction("&About FLUXORA", self)
        act_about.triggered.connect(self._about)
        help_menu.addAction(act_about)

    def _device_summary(self) -> str:
        cam = "OpenCV Available" if ingestion.camera_available() else "OpenCV Missing"
        mic_count = len(ingestion.list_input_devices())
        mic = f"{mic_count} Audio Device(s)" if ingestion.microphone_available() else "Audio Driver Missing"
        return f"● System Ready   |   📷 Camera: {cam}   |   🎙️ Microphone: {mic}"

    def _show_devices(self) -> None:
        lines = [
            f"OpenCV (Webcam): {'Installed & Ready' if ingestion.camera_available() else 'NOT installed'}",
            f"PortAudio / sounddevice (Microphone): "
            f"{'Available & Ready' if ingestion.microphone_available() else 'NOT available'}",
        ]
        devices = ingestion.list_input_devices()
        if devices:
            lines.append("")
            lines.append("Audio input devices:")
            lines += [f"  #{index}  {name}" for index, name in devices]
        QMessageBox.information(self, "Hardware Devices", "\n".join(lines))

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
            f"<p><b>Authors:</b> {MEMBERS}</p>"
            "<p>Harvests physical hardware noise (webcam, microphone, timing jitter), verifies entropy "
            "quality using statistical formulas and KMeans clustering <i>before</i> hashing, derives "
            "cryptographic keys with RFC 5869 HKDF-SHA256, and demonstrates 2<sup>20</sup> brute-force "
            "vulnerability when unverified entropy is used.</p>",
        )

    # ------------------------------------------------------------------ closing
    def closeEvent(self, event) -> None:
        super().closeEvent(event)
