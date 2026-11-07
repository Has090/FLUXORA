"""Background thread helper so capture and the brute-force demo never freeze the window."""

from typing import Any, Callable

from PyQt5.QtCore import QThread, pyqtSignal


class Worker(QThread):
    """
    Runs fn(progress) in a background thread.
      progress(text, done, total)  -> Worker.progress signal (total == 0 means "busy")
      return value                 -> Worker.succeeded signal
      exception                    -> Worker.failed signal with a readable message
    """

    progress = pyqtSignal(str, int, int)
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, fn: Callable[[Callable[[str, int, int], None]], Any], parent=None):
        super().__init__(parent)
        self._fn = fn

    def run(self) -> None:
        try:
            result = self._fn(self.progress.emit)
        except Exception as exc:  # noqa: BLE001 - show every error to the user
            self.failed.emit(f"{type(exc).__name__}: {exc}")
        else:
            self.succeeded.emit(result)
