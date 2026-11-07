"""Tab 4 - NIST SP 800-22 benchmark and the 2^20 brute-force exploit demonstration."""

from typing import Any, Dict, List, Optional

from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core import attack

from .state import AppState
from .widgets import Badge, Banner, Card, KeyField, badge_cell, wrap_scroll
from .workers import Worker

NIST_COLUMNS = [
    "NIST SP 800-22 test",
    "Raw IKM (4,096 B)\np-value",
    "Raw result",
    "HKDF output (4,096 B)\np-value",
    "HKDF result",
]


class AttackTab(QWidget):
    go_back = pyqtSignal()

    def __init__(self, state: AppState):
        super().__init__()
        self.setObjectName("page")
        self.state = state
        self._workers: List[Worker] = []

        content = QWidget()
        content.setObjectName("page")
        layout = QVBoxLayout(content)
        layout.setContentsMargins(4, 14, 4, 14)
        layout.setSpacing(12)

        # ---- NIST ----
        nist = Card(
            "4a. NIST SP 800-22 statistical randomness benchmark  (pass if p ≥ 0.01)",
            "Side-by-side comparison of the first 4,096 bytes of the raw concatenated IKM against "
            "4,096 bytes produced by a single HKDF(length=4096) call.",
        )
        self.nist_info = Banner("Derive keys in tab 3 first to benchmark raw IKM against the HKDF output.", "info")
        nist.body.addWidget(self.nist_info)
        self.nist_table = QTableWidget(0, len(NIST_COLUMNS))
        self.nist_table.setHorizontalHeaderLabels(NIST_COLUMNS)
        self.nist_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.nist_table.setSelectionMode(QAbstractItemView.NoSelection)
        self.nist_table.verticalHeader().setVisible(False)
        self.nist_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.nist_table.horizontalHeader().setMinimumHeight(44)
        self.nist_table.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nist_table.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nist_table.setFixedHeight(44 + 3 * 38 + 6)
        nist.body.addWidget(self.nist_table)
        layout.addWidget(nist)

        # ---- exploit ----
        exploit = Card(
            "4b. Exploit demo: key recovery from low-entropy input (20-bit seed space)",
            "Enumerates all 2^20 = 1,048,576 candidate seeds. A key made by hashing an unverified "
            "20-bit seed with SHA-256 is cracked in about a second, while the gated, "
            "HKDF-conditioned key survives the same attack.",
        )
        self.target_note = QLabel("")
        self.target_note.setObjectName("caption")
        self.target_note.setWordWrap(True)
        exploit.body.addWidget(self.target_note)

        run_row = QHBoxLayout()
        self.btn_run = QPushButton("Run 2^20 brute-force exploit")
        self.btn_run.setObjectName("danger")
        self.btn_run.setMinimumHeight(38)
        self.btn_run.clicked.connect(self._run_exploit)
        run_row.addWidget(self.btn_run)
        self.progress_label = QLabel("")
        self.progress_label.setObjectName("muted")
        run_row.addWidget(self.progress_label, 1)
        exploit.body.addLayout(run_row)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        exploit.body.addWidget(self.progress)
        layout.addWidget(exploit)

        self.results_row = QHBoxLayout()
        self.results_row.setSpacing(12)
        self.results_host = QWidget()
        self.results_host.setObjectName("page")
        self.results_host.setLayout(self.results_row)
        self.results_host.hide()
        layout.addWidget(self.results_host)

        nav = QHBoxLayout()
        back = QPushButton("←  Back to Key Vault")
        back.clicked.connect(self.go_back.emit)
        nav.addWidget(back)
        nav.addStretch(1)
        layout.addLayout(nav)
        layout.addStretch(1)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(wrap_scroll(content))

        state.vault_changed.connect(self.refresh_nist)
        state.exploit_changed.connect(self.show_exploit)
        self.refresh_nist()

    # ---------------------------------------------------------------- NIST
    def refresh_nist(self) -> None:
        rows = self.state.nist_rows
        if not rows:
            self.nist_info.show()
            self.nist_table.setRowCount(0)
            self.target_note.setText(
                "No derived key yet — the demo will use a random 256-bit key as the stand-in "
                "for the gated key. Derive keys in tab 3 to attack your real HKDF key."
            )
            return
        self.nist_info.hide()
        self.target_note.setText("The gated target is the AES-256 key you derived in tab 3.")
        self.nist_table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            cells = [
                row["test"],
                f"{row['raw_p_value']:.6f}",
                row["raw_status"],
                f"{row['hkdf_p_value']:.6f}",
                row["hkdf_status"],
            ]
            for c, text in enumerate(cells):
                is_status = text in ("PASS", "FAIL")
                item = QTableWidgetItem("" if is_status else text)
                item.setTextAlignment(Qt.AlignVCenter | (Qt.AlignLeft if c == 0 else Qt.AlignCenter))
                self.nist_table.setItem(r, c, item)
                if is_status:
                    self.nist_table.setCellWidget(r, c, badge_cell(text, "pass" if text == "PASS" else "fail"))
            self.nist_table.setRowHeight(r, 38)

    # ---------------------------------------------------------------- exploit
    def _run_exploit(self) -> None:
        conditioned_key: Optional[bytes] = self.state.vault["aes_key"] if self.state.vault else None
        self.btn_run.setEnabled(False)
        self.progress.setValue(0)
        self.progress_label.setText("Starting…")

        def job(progress) -> Dict[str, Any]:
            def cb(phase: str, done: int, total: int) -> None:
                progress(phase, done, total)

            return attack.run_low_entropy_exploit(conditioned_aes_key=conditioned_key, progress_cb=cb)

        worker = Worker(job)
        worker.progress.connect(self._on_progress)
        worker.succeeded.connect(self._exploit_done)
        worker.failed.connect(self._exploit_failed)
        self._workers = [w for w in self._workers if not w.isFinished()]
        self._workers.append(worker)
        worker.start()

    def _on_progress(self, phase: str, done: int, total: int) -> None:
        if total <= 0:
            return
        pct = int(done * 100 / total)
        self.progress.setValue(pct)
        who = "unverified 20-bit-seed key" if phase == "weak" else "gated HKDF key"
        self.progress_label.setText(f"Attacking the {who}…  {done:,} / {total:,} candidates")

    def _exploit_done(self, result: Dict[str, Any]) -> None:
        self.btn_run.setEnabled(True)
        self.progress.setValue(100)
        self.progress_label.setText("Finished.")
        self.state.set_exploit(result)

    def _exploit_failed(self, message: str) -> None:
        self.btn_run.setEnabled(True)
        self.progress_label.setText(f"Exploit demo failed: {message}")

    def show_exploit(self) -> None:
        exp = self.state.exploit
        while self.results_row.count():
            item = self.results_row.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
        if exp is None:
            self.results_host.hide()
            return

        weak = Card()
        weak.setStyleSheet(f"QFrame#card {{ border-top: 4px solid #DC2626; }}")
        head = QHBoxLayout()
        title = QLabel("Unverified weak key (20-bit seed)")
        title.setObjectName("h2")
        head.addWidget(title)
        head.addStretch(1)
        head.addWidget(Badge("COMPROMISED" if exp["weak_compromised"] else "SURVIVED",
                             "fail" if exp["weak_compromised"] else "pass"))
        weak.body.addLayout(head)
        for label, value in [
            ("Attempts & time taken",
             f"{exp['weak_attempts']:,} / {exp['search_space']:,} seeds in {exp['weak_elapsed_sec']:.4f} s"),
            ("Recovered 20-bit seed", f"{exp['weak_recovered_seed']}  (original: {exp['weak_seed']})"),
            ("Recovered AES-256 key", exp["weak_recovered_key_hex"] or "—"),
            ("Decrypted secret message", exp["weak_recovered_plaintext"] or "—"),
        ]:
            field = KeyField(label)
            field.set_value(str(value))
            weak.body.addWidget(field)

        strong = Card()
        strong.setStyleSheet(f"QFrame#card {{ border-top: 4px solid #16A34A; }}")
        head2 = QHBoxLayout()
        title2 = QLabel("Gated & HKDF-conditioned key")
        title2.setObjectName("h2")
        head2.addWidget(title2)
        head2.addStretch(1)
        head2.addWidget(Badge("COMPROMISED" if exp["strong_compromised"] else "SECURE",
                              "fail" if exp["strong_compromised"] else "pass"))
        strong.body.addLayout(head2)
        for label, value in [
            ("Attempts & time taken",
             f"{exp['strong_attempts']:,} / {exp['search_space']:,} seeds in {exp['strong_elapsed_sec']:.4f} s"),
            ("Recovered seed", "None (search space exhausted)" if not exp["strong_compromised"] else "FOUND"),
            ("Target HKDF AES-256 key", exp["strong_key_hex"]),
            ("Attack outcome",
             "0 keys matched — plaintext remains protected" if not exp["strong_compromised"]
             else "Key recovered!"),
        ]:
            field = KeyField(label)
            field.set_value(str(value))
            strong.body.addWidget(field)

        self.results_row.addWidget(weak, 1)
        self.results_row.addWidget(strong, 1)
        self.results_host.show()
