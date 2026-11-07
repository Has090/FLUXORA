import os

# Make matplotlib use the same Qt binding as the app (PyQt5) even if PyQt6/PySide are installed too.
os.environ.setdefault("QT_API", "pyqt5")
