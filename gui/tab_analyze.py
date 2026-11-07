"""Tab 2 - ML & Statistical Quality Analyzer, security gate, and cluster plots."""

from typing import Any, Dict, Optional

import numpy as np
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QDoubleSpinBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import analyzer

from . import theme
from .state import AppState
from .widgets import Banner, Card, MplCanvas, Tile, badge_cell, wrap_scroll

COLUMNS = [
    "Source",
    "Shannon\n(bits/B)",
    "Min-Entropy\n(bits/B)",
    "Bit Balance\n(1s / 0s)",
    "Window\nMean",
    "Window\nVariance",
    "Lag-1\nAutocorr.",
    "KMeans\nDispersion",
    "Gate Verdict",
]


class AnalyzeTab(QWidget):
    go_next = pyqtSignal()
    go_back = pyqtSignal()

    def __init__(self, state: AppState):
        super().__init__()
        self.setObjectName("page")
        self.state = state

        content = QWidget()
        content.setObjectName("page")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(6, 12, 6, 12)
        layout.setSpacing(14)

        # ---- Card 1: Gatekeeper Thresholds ----
        gate = Card(
            "Security Gatekeeper Thresholds",
            "Physical entropy must pass rigorous statistical and ML checks BEFORE key derivation. "
            "A source is accepted only if BOTH min-entropy and KMeans cluster dispersion exceed their thresholds.",
        )

        controls_tile = Tile()
        row = QHBoxLayout()
        row.setSpacing(14)

        lbl_ent = QLabel("Min-Entropy Bound ≥")
        lbl_ent.setStyleSheet("font-weight: 600;")
        row.addWidget(lbl_ent)

        self.spin_entropy = QDoubleSpinBox()
        self.spin_entropy.setRange(0.0, 8.0)
        self.spin_entropy.setSingleStep(0.1)
        self.spin_entropy.setDecimals(2)
        self.spin_entropy.setSuffix(" bits/B")
        self.spin_entropy.setValue(state.min_entropy_threshold)
        row.addWidget(self.spin_entropy)

        row.addSpacing(10)

        lbl_disp = QLabel("KMeans (k=2) Dispersion ≥")
        lbl_disp.setStyleSheet("font-weight: 600;")
        row.addWidget(lbl_disp)

        self.spin_dispersion = QDoubleSpinBox()
        self.spin_dispersion.setRange(0.0, 5000.0)
        self.spin_dispersion.setSingleStep(5.0)
        self.spin_dispersion.setDecimals(1)
        self.spin_dispersion.setValue(state.dispersion_threshold)
        row.addWidget(self.spin_dispersion)

        row.addSpacing(10)
        window = QLabel(f"Window: {analyzer.WINDOW_SIZE} B")
        window.setObjectName("chip")
        row.addWidget(window)

        row.addStretch(1)

        self.btn_apply = QPushButton("Apply Thresholds")
        self.btn_apply.setObjectName("primary")
        self.btn_apply.clicked.connect(self._apply)
        row.addWidget(self.btn_apply)

        self.btn_reset = QPushButton("Reset Defaults")
        self.btn_reset.clicked.connect(self._reset)
        row.addWidget(self.btn_reset)

        controls_tile.layout.addLayout(row)
        gate.body.addWidget(controls_tile)
        layout.addWidget(gate)

        # ---- Card 2: Evaluation Table ----
        eval_card = Card(
            "Statistical & Machine Learning Verification",
            "Individual metrics for each captured hardware source. Click a row to inspect its byte distribution and cluster space below.",
        )

        self.banner = Banner("Capture entropy in tab 1 to evaluate it here.", "info")
        eval_card.body.addWidget(self.banner)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setMinimumHeight(150)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(len(COLUMNS) - 1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setMinimumHeight(48)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.table.itemSelectionChanged.connect(self._draw_plots)
        eval_card.body.addWidget(self.table)

        self.reason_box = QFrame()
        self.reason_box.setObjectName("code_box")
        reason_layout = QHBoxLayout(self.reason_box)
        reason_layout.setContentsMargins(12, 8, 12, 8)
        self.reason = QLabel("")
        self.reason.setObjectName("muted")
        self.reason.setWordWrap(True)
        reason_layout.addWidget(self.reason)
        eval_card.body.addWidget(self.reason_box)

        layout.addWidget(eval_card)

        # ---- Card 3: Visualizer Plots ----
        plots = Card(
            "Entropy Phase Space & Distribution Visualizer",
            "Left: Byte value histogram — uniform random data appears flat across 0–255. "
            "Right: 64-byte window feature space (Mean vs. Variance) classified by KMeans; "
            "cross markers indicate cluster centroids.",
        )
        self.canvas = MplCanvas()
        plots.body.addWidget(self.canvas)
        layout.addWidget(plots)

        # ---- Navigation Actions ----
        nav = QHBoxLayout()
        back = QPushButton("←  Back to Harvest")
        back.setMinimumHeight(38)
        back.clicked.connect(self.go_back.emit)
        nav.addWidget(back)

        nav.addStretch(1)

        self.btn_next = QPushButton("Proceed to Key Vault  →")
        self.btn_next.setObjectName("primary")
        self.btn_next.setMinimumHeight(38)
        self.btn_next.setEnabled(False)
        self.btn_next.clicked.connect(self.go_next.emit)
        nav.addWidget(self.btn_next)

        layout.addLayout(nav)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(wrap_scroll(content))

        state.analysis_changed.connect(self.refresh)
        self._draw_empty_plot()

    # ---------------------------------------------------------------- actions
    def _apply(self) -> None:
        self.state.set_thresholds(self.spin_entropy.value(), self.spin_dispersion.value())

    def _reset(self) -> None:
        self.spin_entropy.setValue(analyzer.MIN_ENTROPY_THRESHOLD)
        self.spin_dispersion.setValue(analyzer.DISPERSION_THRESHOLD)
        self._apply()

    # ---------------------------------------------------------------- display
    def refresh(self) -> None:
        results = self.state.analyses
        selected_name = self._selected_source()
        self.table.blockSignals(True)
        self.table.setRowCount(len(results))
        for row, r in enumerate(results):
            label = r["source"] + ("  (SIMULATED)" if r["source"] in self.state.simulated else "")
            bit_balance = r["bit_balance"]
            values = [
                label,
                f"{r['shannon_entropy'] + 0.0:.4f}",
                f"{r['min_entropy'] + 0.0:.4f}",
                "inf" if bit_balance == float("inf") else f"{bit_balance:.4f}",
                f"{r['mean_feature_avg']:.2f}",
                f"{r['var_feature_avg']:.2f}",
                f"{r['autocorr_feature_avg']:.4f}",
                f"{r['dispersion_score']:.2f}",
                r["verdict"],
            ]
            for col, text in enumerate(values):
                item = QTableWidgetItem("" if col == len(values) - 1 else text)
                item.setTextAlignment(Qt.AlignVCenter | (Qt.AlignLeft if col == 0 else Qt.AlignCenter))
                self.table.setItem(row, col, item)
            self.table.setCellWidget(row, len(values) - 1,
                                     badge_cell(r["verdict"], "pass" if r["passed"] else "fail"))
            self.table.setRowHeight(row, 36)
        self.table.blockSignals(False)

        if not results:
            self.banner.set("info", "Capture entropy in tab 1 to evaluate it here.")
            self.btn_next.setEnabled(False)
            self.reason.setText("No source data loaded yet.")
            self._draw_empty_plot()
            return

        passing = list(self.state.passing)
        if passing:
            self.banner.set(
                "ok",
                f"Security gate PASSED — {len(passing)} of {len(results)} source(s) approved for "
                f"HKDF key derivation ({', '.join(passing)}).",
            )
        else:
            self.banner.set(
                "bad",
                "Security gate BLOCKED — all sources failed minimum quality thresholds. "
                "Key derivation remains locked to prevent weak key generation.",
            )
        self.btn_next.setEnabled(True)

        target_row = 0
        for row, r in enumerate(results):
            if r["source"] == selected_name:
                target_row = row
                break
        self.table.selectRow(target_row)
        self._draw_plots()

    def _selected_source(self) -> Optional[str]:
        rows = self.table.selectionModel().selectedRows() if self.table.selectionModel() else []
        if rows and rows[0].row() < len(self.state.analyses):
            return self.state.analyses[rows[0].row()]["source"]
        return None

    def _reason_text(self, r: Dict[str, Any]) -> str:
        parts = []
        if r["min_entropy"] < self.state.min_entropy_threshold:
            parts.append(
                f"Min-Entropy ({r['min_entropy']:.2f}) < threshold ({self.state.min_entropy_threshold:g} bits/B)"
            )
        if r["dispersion_score"] < self.state.dispersion_threshold:
            parts.append(
                f"KMeans Dispersion ({r['dispersion_score']:.2f}) < threshold ({self.state.dispersion_threshold:g})"
            )
        if parts:
            return f"❌ {r['source']} BLOCKED: " + " and ".join(parts) + "."
        return (
            f"✓ {r['source']} APPROVED: Min-Entropy ({r['min_entropy']:.2f}) ≥ {self.state.min_entropy_threshold:g} bits/B "
            f"and KMeans Dispersion ({r['dispersion_score']:.2f}) ≥ {self.state.dispersion_threshold:g}."
        )

    def _draw_empty_plot(self) -> None:
        fig = self.canvas.figure
        fig.clear()
        ax = fig.add_subplot(111)
        ax.axis("off")
        ax.text(0.5, 0.5, "Select a source row above to display distribution & cluster plots",
                ha="center", va="center", color=theme.MUTED, fontsize=10, fontfamily=theme.UI_FONT)
        self.canvas.draw_idle()

    def _draw_plots(self) -> None:
        name = self._selected_source()
        if name is None:
            return
        result = next(r for r in self.state.analyses if r["source"] == name)
        data = self.state.harvested[name]
        self.reason.setText(self._reason_text(result))

        byte_values = np.frombuffer(data, dtype=np.uint8)
        features, labels, centres = analyzer.cluster_windows(data)

        fig = self.canvas.figure
        fig.clear()
        fig.patch.set_facecolor("#FFFFFF")

        ax_hist = fig.add_subplot(1, 2, 1)
        ax_clu = fig.add_subplot(1, 2, 2)

        # Plot 1: Histogram
        ax_hist.set_facecolor("#FAFAFA")
        ax_hist.hist(byte_values, bins=32, range=(0, 256), color=theme.PRIMARY, edgecolor="#FFFFFF", alpha=0.9)
        expected = len(byte_values) / 32.0
        ax_hist.axhline(expected, color=theme.AMBER_PLOT, linestyle="--", linewidth=1.5,
                        label="Ideal Uniform")
        ax_hist.set_title("Byte Value Distribution", fontsize=10, fontweight="bold", color=theme.TEXT)
        ax_hist.set_xlabel("Byte Value (0–255)", fontsize=8.5, color=theme.TEXT_2)
        ax_hist.set_ylabel("Count", fontsize=8.5, color=theme.TEXT_2)
        ax_hist.legend(fontsize=8, frameon=False)

        # Plot 2: Clusters
        ax_clu.set_facecolor("#FAFAFA")
        palette = [theme.PRIMARY, theme.AMBER_PLOT]
        for cluster_id in (0, 1):
            mask = labels == cluster_id
            if mask.any():
                ax_clu.scatter(features[mask, 0], features[mask, 1], s=28, alpha=0.8,
                               color=palette[cluster_id], label=f"Cluster {cluster_id + 1} ({int(mask.sum())})")
        ax_clu.scatter(centres[:, 0], centres[:, 1], marker="X", s=130, color=theme.TEXT,
                       edgecolor="#FFFFFF", linewidth=1.5, label="Centroids", zorder=5)
        ax_clu.set_title(f"Window Clustering — Dispersion: {result['dispersion_score']:.1f}",
                         fontsize=10, fontweight="bold", color=theme.TEXT)
        ax_clu.set_xlabel("Window Mean", fontsize=8.5, color=theme.TEXT_2)
        ax_clu.set_ylabel("Window Variance", fontsize=8.5, color=theme.TEXT_2)
        ax_clu.legend(fontsize=8, frameon=False)

        for ax in (ax_hist, ax_clu):
            ax.tick_params(labelsize=8, colors=theme.MUTED)
            ax.grid(True, linestyle=":", alpha=0.5, color="#E2E8F0")
            for side in ("top", "right"):
                ax.spines[side].set_visible(False)
            ax.spines["left"].set_color(theme.BORDER)
            ax.spines["bottom"].set_color(theme.BORDER)

        fig.tight_layout()
        self.canvas.draw_idle()
