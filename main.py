"""
Entropy Quality Assessment & Key Generation Tool - desktop application.
CS3002 Information Security (BCS-7K), FAST-NU Lahore

Run with:   python main.py
Check the installation without opening a window:   python main.py --selftest
"""

import os
import sys

# Make matplotlib use PyQt5 even if other Qt bindings are installed.
os.environ.setdefault("QT_API", "pyqt5")

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QColor, QIcon, QPalette
from PyQt5.QtWidgets import QApplication


def resource_path(relative: str) -> str:
    """Works both from source and inside a PyInstaller bundle."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative)


def selftest() -> int:
    """Runs the whole pipeline once without a window (also works inside the packaged program)."""
    import os

    from core import analyzer, attack, ingestion, keyderive, nist_tests, vault_store

    print("1. timing-jitter capture ...", end=" ")
    timing = ingestion.capture_timing_jitter()
    print(f"{len(timing)} bytes")
    print("2. analyzer + KMeans gate ...", end=" ")
    results, passing = analyzer.analyze_all_sources({"Timing Jitter": timing, "Covered camera (demo)": bytes(4096)})
    print({r["source"]: r["verdict"] for r in results})
    good = {"Reference (os.urandom)": os.urandom(4096)}
    print("3. HKDF key derivation ...", end=" ")
    vault = keyderive.derive_keys_and_streams(good)
    print("AES-GCM verified" if vault["gcm_verified"] else "FAILED")
    print("4. NIST tests ...", end=" ")
    nist = nist_tests.compare_raw_vs_hkdf(vault["raw_nist_stream"], vault["hkdf_nist_stream"])
    print([(r["test"], r["hkdf_status"]) for r in nist])
    print("5. encrypted vault file ...", end=" ")
    import tempfile
    path = os.path.join(tempfile.mkdtemp(), "selftest.evault")
    vault_store.save_vault(path, "selftest-passphrase", vault)
    ok = vault_store.load_vault(path, "selftest-passphrase")["aes_key_hex"] == vault["aes_key_hex"]
    print("round trip OK" if ok else "FAILED")
    print("6. brute-force exploit demo ...", end=" ")
    result = attack.run_low_entropy_exploit(conditioned_aes_key=vault["aes_key"])
    ok = ok and result["weak_compromised"] and not result["strong_compromised"]
    print(f"weak key cracked={result['weak_compromised']}, gated key cracked={result['strong_compromised']}")
    print("SELFTEST " + ("PASSED" if ok and vault["gcm_verified"] else "FAILED"))
    return 0 if ok and vault["gcm_verified"] else 1


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setApplicationName("Entropy Quality & Key Vault")

    # Fusion looks identical on Windows / Linux / macOS; the light palette keeps dark-mode
    # system themes from turning the combo boxes and spin boxes dark.
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.Window, QColor("#F8FAFC"))
    palette.setColor(QPalette.WindowText, QColor("#0F172A"))
    palette.setColor(QPalette.Base, QColor("#FFFFFF"))
    palette.setColor(QPalette.AlternateBase, QColor("#F8FAFC"))
    palette.setColor(QPalette.Text, QColor("#0F172A"))
    palette.setColor(QPalette.Button, QColor("#FFFFFF"))
    palette.setColor(QPalette.ButtonText, QColor("#0F172A"))
    palette.setColor(QPalette.Highlight, QColor("#2563EB"))
    palette.setColor(QPalette.HighlightedText, QColor("#FFFFFF"))
    app.setPalette(palette)

    from gui.main_window import MainWindow
    from gui.theme import STYLESHEET

    app.setStyleSheet(STYLESHEET)
    icon_file = resource_path(os.path.join("assets", "icon.png"))
    if os.path.exists(icon_file):
        app.setWindowIcon(QIcon(icon_file))

    window = MainWindow()
    window.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
