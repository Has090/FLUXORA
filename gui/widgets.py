"""Small reusable widgets shared by all four tabs."""

from typing import Optional

import numpy as np
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QImage, QPixmap
from PyQt5.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from . import theme


def repolish(widget: QWidget) -> None:
    """Re-applies the style sheet after a dynamic property (kind="...") changed."""
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def wrap_scroll(content: QWidget) -> QScrollArea:
    """Puts a page into a scroll area so small screens still work."""
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)  # pages wrap instead of scrolling sideways
    area.setWidget(content)
    return area


def bgr_to_pixmap(frame: np.ndarray, max_width: int = 220) -> QPixmap:
    """Converts an OpenCV BGR frame to a QPixmap for the camera preview."""
    rgb = np.ascontiguousarray(frame[..., ::-1])
    height, width = rgb.shape[:2]
    image = QImage(rgb.data, width, height, 3 * width, QImage.Format_RGB888).copy()
    return QPixmap.fromImage(image).scaledToWidth(max_width, Qt.SmoothTransformation)


def badge_cell(text: str, kind: str) -> QWidget:
    """A centred Badge for use with QTableWidget.setCellWidget (keeps its colour when the row is selected)."""
    host = QWidget()
    host.setAttribute(Qt.WA_TranslucentBackground, True)
    layout = QHBoxLayout(host)
    layout.setContentsMargins(4, 4, 4, 4)
    layout.setAlignment(Qt.AlignCenter)
    layout.addWidget(Badge(text, kind))
    return host


class Card(QFrame):
    """White rounded panel with an optional title and caption."""

    def __init__(self, title: str = "", caption: str = "", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(18, 16, 18, 16)
        self.body.setSpacing(10)
        if title:
            heading = QLabel(title)
            heading.setObjectName("h2")
            self.body.addWidget(heading)
        if caption:
            note = QLabel(caption)
            note.setObjectName("caption")
            note.setWordWrap(True)
            self.body.addWidget(note)


class Badge(QLabel):
    """Small coloured pill: kind is pass / fail / warn / neutral."""

    def __init__(self, text: str = "", kind: str = "neutral", parent: Optional[QWidget] = None):
        super().__init__(text, parent)
        self.setObjectName("badge")
        self.setAlignment(Qt.AlignCenter)
        self.set_kind(kind, text)

    def set_kind(self, kind: str, text: Optional[str] = None) -> None:
        if text is not None:
            self.setText(text)
        self.setProperty("kind", kind)
        repolish(self)


class Banner(QFrame):
    """Full-width status message: kind is ok / bad / warn / info."""

    def __init__(self, text: str = "", kind: str = "info", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("banner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        self._label = QLabel()
        self._label.setWordWrap(True)
        layout.addWidget(self._label)
        self.set(kind, text)

    def set(self, kind: str, text: str) -> None:
        self._label.setText(text)
        self.setProperty("kind", kind)
        repolish(self)
        repolish(self._label)  # the child label has its own kind-dependent colour


class KeyField(QFrame):
    """Label + read-only monospace value + Copy button (+ Show/Hide for secrets)."""

    def __init__(self, label: str, secret: bool = False, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("inner")
        self._secret = secret
        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 8, 12, 10)
        outer.setSpacing(4)

        caption = QLabel(label.upper())
        caption.setObjectName("label")
        outer.addWidget(caption)

        row = QHBoxLayout()
        row.setSpacing(6)
        self.edit = QLineEdit()
        self.edit.setReadOnly(True)
        self.edit.setProperty("mono", True)
        self.edit.setCursorPosition(0)
        row.addWidget(self.edit, 1)

        self.reveal_btn: Optional[QPushButton] = None
        if secret:
            self.edit.setEchoMode(QLineEdit.Password)
            self.reveal_btn = QPushButton("Show")
            self.reveal_btn.setObjectName("small")
            self.reveal_btn.setCheckable(True)
            self.reveal_btn.toggled.connect(self._toggle_reveal)
            row.addWidget(self.reveal_btn)

        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setObjectName("small")
        self.copy_btn.clicked.connect(self._copy)
        row.addWidget(self.copy_btn)
        outer.addLayout(row)

    def set_value(self, value: str) -> None:
        self.edit.setText(value)
        self.edit.setCursorPosition(0)
        self.edit.setToolTip("" if self._secret else value)

    def value(self) -> str:
        return self.edit.text()

    def clear(self) -> None:
        self.edit.clear()
        if self.reveal_btn is not None:
            self.reveal_btn.setChecked(False)

    def _toggle_reveal(self, shown: bool) -> None:
        self.edit.setEchoMode(QLineEdit.Normal if shown else QLineEdit.Password)
        self.reveal_btn.setText("Hide" if shown else "Show")

    def _copy(self) -> None:
        QApplication.clipboard().setText(self.edit.text())
        self.copy_btn.setText("Copied")
        QTimer.singleShot(1200, lambda: self.copy_btn.setText("Copy"))


class MplCanvas(FigureCanvasQTAgg):
    """Matplotlib figure that lives inside a Qt widget."""

    def __init__(self, width: float = 8.0, height: float = 3.2, parent: Optional[QWidget] = None):
        self.figure = Figure(figsize=(width, height), dpi=100, facecolor="white")
        super().__init__(self.figure)
        self.setParent(parent)
        self.setMinimumHeight(250)


class PassphraseDialog(QDialog):
    """Asks for a passphrase (twice when confirm=True, for saving a new vault)."""

    def __init__(self, title: str, message: str, confirm: bool, min_length: int = 8,
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(420)
        self._confirm = confirm
        self._min_length = min_length

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        info = QLabel(message)
        info.setWordWrap(True)
        layout.addWidget(info)

        form = QFormLayout()
        self.first = QLineEdit()
        self.first.setEchoMode(QLineEdit.Password)
        form.addRow("Passphrase:", self.first)
        self.second: Optional[QLineEdit] = None
        if confirm:
            self.second = QLineEdit()
            self.second.setEchoMode(QLineEdit.Password)
            form.addRow("Repeat:", self.second)
        layout.addLayout(form)

        self.error = QLabel("")
        self.error.setStyleSheet(f"color: {theme.RED};")
        layout.addWidget(self.error)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _check(self) -> None:
        if self._confirm:
            if len(self.first.text()) < self._min_length:
                self.error.setText(f"Use at least {self._min_length} characters.")
                return
            if self.second is not None and self.first.text() != self.second.text():
                self.error.setText("The two passphrases do not match.")
                return
        elif not self.first.text():
            self.error.setText("Enter the passphrase.")
            return
        self.accept()

    def passphrase(self) -> str:
        return self.first.text()
