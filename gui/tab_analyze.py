"""Tab 2 - ML & Statistical Quality Analyzer, security gate, and cluster plots."""

from typing import Any, Dict, Optional

import numpy as np
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QDoubleSpinBox,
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
from .widgets import Banner, Card, MplCanvas, badge_cell, wrap_scroll

COLUMNS = [
    "Source",
    "Shannon\n(bits/B)",
    "Min-entropy\n(bits/B)",
    "Bit balance\n(1s / 0s)",
    "Window\nmean",
    "Window\nvariance",
    "Lag-1\nautocorr.",
    "KMeans\ndispersion",
    "Verdict",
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
        layout.setContentsMargins(4, 14, 4, 14)
        layout.setSpacing(12)

        # ---- thresholds ----
        gate = Card(
            "2. Security gate thresholds",
            "A source passes only if BOTH checks pass. Change the values and press Apply to "
            "re-run the analysis on the data already captured (useful for tuning with a good "
            "capture versus a covered camera).",
        )
        row = QHBoxLayout()
        row.setSpacing(10)
        row.addWidget(QLabel("Min-entropy ≥"))
        self.spin_entropy = QDoubleSpinBox()
        self.spin_entropy.setRange(0.0, 8.0)
        self.spin_entropy.setSingleStep(0.1)
        self.spin_entropy.setDecimals(2)
        self.spin_entropy.setSuffix(" bits/byte")
        self.spin_entropy.setValue(state.min_entropy_threshold)
        row.addWidget(self.spin_entropy)
        row.addSpacing(14)
        row.addWidget(QLabel("KMeans (k=2) dispersion ≥"))
        self.spin_dispersion = QDoubleSpinBox()
        self.spin_dispersion.setRange(0.0, 5000.0)
        self.spin_dispersion.setSingleStep(5.0)
        self.spin_dispersion.setDecimals(1)
        self.spin_dispersion.setValue(state.dispersion_threshold)
        row.addWidget(self.spin_dispersion)
        row.addSpacing(14)
        window = QLabel(f"Window size: {analyzer.WINDOW_SIZE} bytes")
        window.setObjectName("caption")
        row.addWidget(window)
        row.addStretch(1)
        self.btn_apply = QPushButton("Apply")
        self.btn_apply.setObjectName("primary")
        self.btn_apply.clicked.connect(self._apply)
        row.addWidget(self.btn_apply)
        self.btn_reset = QPushButton("Reset defaults")
        self.btn_reset.clicked.connect(self._reset)
        row.addWidget(self.btn_reset)
        gate.body.addLayout(row)
        layout.addWidget(gate)

        # ---- gate verdict + table ----
        self.banner = Banner("Capture entropy in tab 1 to evaluate it here.", "info")
        layout.addWidget(self.banner)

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
        self.table.horizontalHeader().setMinimumHeight(44)
        self.table.horizontalHeader().setMinimumSectionSize(58)
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.table.itemSelectionChanged.connect(self._draw_plots)
        layout.addWidget(self.table)

        self.reason = QLabel("")
        self.reason.setObjectName("muted")
        self.reason.setWordWrap(True)
        layout.addWidget(self.reason)

        # ---- plots ----
        plots = Card(
            "Data patterns (select a row above)",
            "Left: how often each byte value appears — random data is flat. Right: every 64-byte "
            "window as a point (mean vs. variance), coloured by its KMeans cluster; X marks the "
            "cluster centres. Random data forms a wide cloud, a stuck source collapses to a dot.",
        )
        self.canvas = MplCanvas()
        plots.body.addWidget(self.canvas)
        layout.addWidget(plots)

        # ---- navigation ----
        nav = QHBoxLayout()
        back = QPushButton("←  Back to Harvest")
        back.clicked.connect(self.go_back.emit)
        nav.addWidget(back)
        nav.addStretch(1)
        self.btn_next = QPushButton("Go to Key Vault  →")
        self.btn_next.setEnabled(False)
        self.btn_next.clicked.connect(self.go_next.emit)
        nav.addWidget(self.btn_next)
        layout.addLayout(nav)
        layout.addStretch(1)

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
            label = r["source"] + ("  (simulated)" if r["source"] in self.state.simulated else "")
            bit_balance = r["bit_balance"]
            values = [
                label,
                f"{r['shannon_entropy'] + 0.0:.4f}",   # "+ 0.0" turns -0.0 into 0.0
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
            self.table.setRowHeight(row, 38)
        self.table.blockSignals(False)

        if not results:
            self.banner.set("info", "Capture entropy in tab 1 to evaluate it here.")
            self.btn_next.setEnabled(False)
            self.reason.setText("")
            self._draw_empty_plot()
            return

        passing = list(self.state.passing)
        if passing:
            self.banner.set(
                "ok",
                f"Security gate PASSED — {', '.join(passing)} selected for HKDF conditioning "
                f"({len(passing)} of {len(results)} sources).",
            )
        else:
            self.banner.set(
                "bad",
                "Security gate BLOCKED — no source met the quality thresholds. "
                "Key generation is disabled.",
            )
        self.btn_next.setEnabled(True)

        # keep the previous selection if possible, otherwise select the first row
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
                f"min-entropy {r['min_entropy']:.2f} is below {self.state.min_entropy_threshold:g} bits/byte"
            )
        if r["dispersion_score"] < self.state.dispersion_threshold:
            parts.append(
                f"KMeans dispersion {r['dispersion_score']:.2f} is below {self.state.dispersion_threshold:g}"
            )
        if parts:
            return f"{r['source']} was BLOCKED: " + " and ".join(parts) + "."
        return (
            f"{r['source']} passed: min-entropy {r['min_entropy']:.2f} ≥ {self.state.min_entropy_threshold:g} "
            f"and KMeans dispersion {r['dispersion_score']:.2f} ≥ {self.state.dispersion_threshold:g}."
        )

    def _draw_empty_plot(self) -> None:
        fig = self.canvas.figure
        fig.clear()
        ax = fig.add_subplot(111)
        ax.axis("off")
        ax.text(0.5, 0.5, "No data yet", ha="center", va="center", color=theme.MUTED, fontsize=12)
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
        ax_hist = fig.add_subplot(1, 2, 1)
        ax_clu = fig.add_subplot(1, 2, 2)

        ax_hist.hist(byte_values, bins=32, range=(0, 256), color=theme.PRIMARY, edgecolor="white")
        expected = len(byte_values) / 32.0
        ax_hist.axhline(expected, color=theme.AMBER_PLOT, linestyle="--", linewidth=1.2,
                        label="perfectly flat")
        ax_hist.set_title("Byte value distribution", fontsize=10, color=theme.TEXT)
        ax_hist.set_xlabel("byte value (0–255)", fontsize=9)
        ax_hist.set_ylabel("count", fontsize=9)
        ax_hist.legend(fontsize=8, frameon=False)

        palette = [theme.PRIMARY, theme.AMBER_PLOT]
        for cluster_id in (0, 1):
            mask = labels == cluster_id
            if mask.any():
                ax_clu.scatter(features[mask, 0], features[mask, 1], s=26, alpha=0.8,
                               color=palette[cluster_id], label=f"cluster {cluster_id + 1} ({int(mask.sum())})")
        ax_clu.scatter(centres[:, 0], centres[:, 1], marker="X", s=120, color=theme.TEXT,
                       edgecolor="white", linewidth=1.2, label="centres", zorder=5)
        ax_clu.set_title(f"Window clusters — dispersion {result['dispersion_score']:.1f}",
                         fontsize=10, color=theme.TEXT)
        ax_clu.set_xlabel("window mean", fontsize=9)
        ax_clu.set_ylabel("window variance", fontsize=9)
        ax_clu.legend(fontsize=8, frameon=False)

        for ax in (ax_hist, ax_clu):
            ax.tick_params(labelsize=8)
            for side in ("top", "right"):
                ax.spines[side].set_visible(False)
        fig.tight_layout()
        self.canvas.draw_idle()
