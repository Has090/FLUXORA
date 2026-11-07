"""Small reusable widgets shared by all four tabs."""

from typing import Optional

import numpy as np
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QColor, QFont, QImage, QPixmap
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
    QSizePolicy,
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
    """Puts a page into a scroll area with custom styled scrollbars."""
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    area.setWidget(content)
    return area


def bgr_to_pixmap(frame: np.ndarray, max_width: int = 180) -> QPixmap:
    """Converts an OpenCV BGR frame to a QPixmap for the camera preview."""
    rgb = np.ascontiguousarray(frame[..., ::-1])
    height, width = rgb.shape[:2]
    image = QImage(rgb.data, width, height, 3 * width, QImage.Format_RGB888).copy()
    return QPixmap.fromImage(image).scaledToWidth(max_width, Qt.SmoothTransformation)


def badge_cell(text: str, kind: str) -> QWidget:
    """A centred Badge for use with QTableWidget.setCellWidget."""
    host = QWidget()
    host.setAttribute(Qt.WA_TranslucentBackground, True)
    layout = QHBoxLayout(host)
    layout.setContentsMargins(4, 2, 4, 2)
    layout.setAlignment(Qt.AlignCenter)
    badge = Badge(text, kind)
    layout.addWidget(badge)
    return host


class Card(QFrame):
    """White rounded panel with clean hierarchy, optional title and caption."""

    def __init__(self, title: str = "", caption: str = "", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(18, 16, 18, 16)
        self.body.setSpacing(10)

        if title or caption:
            header_layout = QVBoxLayout()
            header_layout.setSpacing(3)
            if title:
                heading = QLabel(title)
                heading.setObjectName("h2")
                header_layout.addWidget(heading)
            if caption:
                note = QLabel(caption)
                note.setObjectName("caption")
                note.setWordWrap(True)
                header_layout.addWidget(note)
            self.body.addLayout(header_layout)


class Tile(QFrame):
    """Sub-panel with clean borders for grouping related controls."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("tile")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(12, 10, 12, 10)
        self.layout.setSpacing(6)


class Badge(QLabel):
    """Small coloured pill: kind is pass / fail / warn / info / neutral."""

    ICONS = {
        "pass": "✓ ",
        "fail": "✕ ",
        "warn": "⚠ ",
        "info": "ℹ ",
        "neutral": "",
    }

    def __init__(self, text: str = "", kind: str = "neutral", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("badge")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setAlignment(Qt.AlignCenter)
        self.set_kind(kind, text)

    def set_kind(self, kind: str, text: Optional[str] = None) -> None:
        if text is not None:
            prefix = self.ICONS.get(kind, "")
            display_text = text if text.startswith(("✓", "✕", "⚠", "ℹ")) else f"{prefix}{text}"
            self.setText(display_text)
        self.setProperty("kind", kind)
        repolish(self)


class Banner(QFrame):
    """Full-width status message: kind is ok / bad / warn / info."""

    ICONS = {
        "ok": "✓",
        "bad": "✕",
        "warn": "⚠",
        "info": "ℹ",
    }

    def __init__(self, text: str = "", kind: str = "info", parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("banner")
        self.setAttribute(Qt.WA_StyledBackground, True)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 9, 14, 9)
        layout.setSpacing(10)

        self._icon = QLabel()
        self._icon.setObjectName("h2")
        self._icon.setFixedWidth(20)
        self._icon.setAlignment(Qt.AlignCenter)
        layout.addWidget(self._icon)

        self._label = QLabel()
        self._label.setWordWrap(True)
        layout.addWidget(self._label, 1)

        self.set(kind, text)

    def set(self, kind: str, text: str) -> None:
        self._icon.setText(self.ICONS.get(kind, "ℹ"))
        self._label.setText(text)
        self.setProperty("kind", kind)
        repolish(self)
        repolish(self._label)
        repolish(self._icon)


class KeyField(QFrame):
    """Modern key display: micro-header + read-only monospace value + Copy button + Show/Hide toggle."""

    def __init__(self, label: str, secret: bool = False, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("inner")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self._secret = secret
        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 7, 12, 9)
        outer.setSpacing(4)

        caption = QLabel(label.upper())
        caption.setObjectName("label")
        outer.addWidget(caption)

        row = QHBoxLayout()
        row.setSpacing(6)
        self.edit = QLineEdit()
        self.edit.setReadOnly(True)
        self.edit.setProperty("mono", True)
        self.edit.setMinimumHeight(28)
        self.edit.setCursorPosition(0)
        row.addWidget(self.edit, 1)

        self.reveal_btn: Optional[QPushButton] = None
        if secret:
            self.edit.setEchoMode(QLineEdit.Password)
            self.reveal_btn = QPushButton("Show")
            self.reveal_btn.setObjectName("small")
            self.reveal_btn.setMinimumHeight(28)
            self.reveal_btn.setCheckable(True)
            self.reveal_btn.toggled.connect(self._toggle_reveal)
            row.addWidget(self.reveal_btn)

        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setObjectName("small")
        self.copy_btn.setMinimumHeight(28)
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
        text = self.edit.text()
        if text:
            QApplication.clipboard().setText(text)
            self.copy_btn.setText("✓ Copied")
            QTimer.singleShot(1500, lambda: self.copy_btn.setText("Copy"))


class EmptyState(QFrame):
    """Elegant empty state placeholder with clean visual hierarchy."""

    def __init__(self, icon: str, title: str, description: str, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setObjectName("card")
        self.setAttribute(Qt.WA_StyledBackground, True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 48, 32, 48)
        layout.setSpacing(10)
        layout.setAlignment(Qt.AlignCenter)

        icon_label = QLabel(icon)
        icon_font = QFont(theme.UI_FONT, 34)
        icon_label.setFont(icon_font)
        icon_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(icon_label)

        title_label = QLabel(title)
        title_label.setObjectName("h2")
        title_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(title_label)

        desc_label = QLabel(description)
        desc_label.setObjectName("muted")
        desc_label.setWordWrap(True)
        desc_label.setAlignment(Qt.AlignCenter)
        desc_label.setMaximumWidth(460)
        layout.addWidget(desc_label)


class MplCanvas(FigureCanvasQTAgg):
    """High-dpi Matplotlib figure styled to match the theme."""

    def __init__(self, width: float = 8.0, height: float = 3.2, parent: Optional[QWidget] = None):
        self.figure = Figure(figsize=(width, height), dpi=100, facecolor="#FFFFFF")
        super().__init__(self.figure)
        self.setParent(parent)
        self.setMinimumHeight(260)


class PassphraseDialog(QDialog):
    """Asks for a passphrase (twice when confirm=True, for saving a new vault)."""

    def __init__(self, title: str, message: str, confirm: bool, min_length: int = 8,
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(440)
        self._confirm = confirm
        self._min_length = min_length

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        info = QLabel(message)
        info.setObjectName("muted")
        info.setWordWrap(True)
        layout.addWidget(info)

        form = QFormLayout()
        form.setSpacing(10)
        self.first = QLineEdit()
        self.first.setEchoMode(QLineEdit.Password)
        self.first.setPlaceholderText("Enter secure passphrase...")
        form.addRow("Passphrase:", self.first)

        self.second: Optional[QLineEdit] = None
        if confirm:
            self.second = QLineEdit()
            self.second.setEchoMode(QLineEdit.Password)
            self.second.setPlaceholderText("Re-type passphrase...")
            form.addRow("Confirm:", self.second)
        layout.addLayout(form)

        self.error = QLabel("")
        self.error.setStyleSheet(f"color: {theme.RED}; font-weight: 600;")
        layout.addWidget(self.error)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _check(self) -> None:
        if self._confirm:
            if len(self.first.text()) < self._min_length:
                self.error.setText(f"Passphrase must be at least {self._min_length} characters.")
                return
            if self.second is not None and self.first.text() != self.second.text():
                self.error.setText("Passphrases do not match.")
                return
        elif not self.first.text():
            self.error.setText("Please enter the passphrase.")
            return
        self.accept()

    def passphrase(self) -> str:
        return self.first.text()
