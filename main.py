"""
Entropy Quality Assessment & Key Generation Tool - FLUXORA.
Physical Entropy Conditioning, Quality Gating, and Key Vault.

Default run:
    python main.py             (Modern high-fidelity native Desktop Webview UI)
    python main.py --browser   (Opens in default web browser)
    python main.py --qt        (Legacy Qt5 UI fallback)
    python main.py --selftest  (Headless verification of cryptographic pipeline)

Security gate:
    NIST SP 800-90B health tests + Isolation Forest are enabled by default.
    python main.py --nist               (run NIST SP 800-90B health tests only)
"""

import os
import sys


def resource_path(relative: str) -> str:
    """Works both from source and inside a PyInstaller bundle."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative)


def selftest() -> int:
    """Runs the whole pipeline once without a window (also works inside the packaged program)."""
    import os

    from core.analyze import analyzer
    from core.attack_nist import attack, nist_tests
    from core.harvest import ingestion
    from core.key_vault import keyderive, vault_store

    import numpy as np

    print("1. LSB packing & demo weak source ...", end=" ")
    packed = ingestion.pack_lsb_bits(np.ones(32768, dtype=np.uint8), 4096)
    weak = ingestion.simulate_weak_source(4096)
    ok_step1 = len(packed) == 4096 and weak == bytes(4096)
    print("4096 bytes OK" if ok_step1 else "FAILED")
    print("2. analyzer + default NIST SP 800-90B gate ...", end=" ")
    good_sample = os.urandom(4096)
    results, passing = analyzer.analyze_all_sources(
        {"Webcam Sensor (test)": good_sample, "Covered camera (demo)": weak},
        method=analyzer.METHOD_NIST_800_90B,
    )
    ok_gate = "Webcam Sensor (test)" in passing and "Covered camera (demo)" not in passing
    print({r["source"]: r["verdict"] for r in results})
    print("2b. default gate + Isolation Forest second option ...", end=" ")
    res_iso, pass_iso = analyzer.analyze_all_sources(
        {"Webcam Sensor (test)": good_sample, "Covered camera (demo)": weak},
        method=analyzer.METHOD_ISOLATION_FOREST,
    )
    ok_iso = "Webcam Sensor (test)" in pass_iso and "Covered camera (demo)" not in pass_iso
    print("OK" if ok_iso else "FAILED")
    ok_gate = ok_gate and ok_iso
    good = {"Webcam Sensor (test)": good_sample}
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
    ok = ok_step1 and ok_gate and vault_store.load_vault(path, "selftest-passphrase")["aes_key_hex"] == vault["aes_key_hex"]
    print("round trip OK" if ok else "FAILED")
    print("6. brute-force exploit demo ...", end=" ")
    result = attack.run_low_entropy_exploit(conditioned_aes_key=vault["aes_key"])
    ok = ok and result["weak_compromised"] and not result["strong_compromised"]
    print(f"weak key cracked={result['weak_compromised']}, gated key cracked={result['strong_compromised']}")
    print("7. Module 5 threshold custody & lifecycle ...", end=" ")
    from core import lifecycle_vault
    cv = lifecycle_vault.KeyLifecycleVault(":memory:")
    kmeta = cv.register_key(vault["aes_key"], "selftest-passphrase", threshold_k=3, total_shares_n=5, ttl_seconds=300)
    rec = cv.reconstruct_key(kmeta["key_id"], [1, 3, 5], "selftest-passphrase")
    theft = cv.run_theft_resistance_demo(kmeta["key_id"], "selftest-passphrase")
    tamper = cv.run_tamper_detection_demo(kmeta["key_id"], 2, "selftest-passphrase")
    cv.revoke_key(kmeta["key_id"], "selftest revocation")
    revoked_blocked = False
    try:
        cv.reconstruct_key(kmeta["key_id"], [1, 2, 3], "selftest-passphrase")
    except lifecycle_vault.LifecyclePolicyError:
        revoked_blocked = True
    rot = cv.rotate_key(kmeta["key_id"], os.urandom(32), "selftest-passphrase")
    ok_m5 = (
        rec["recovered_key_bytes"] == vault["aes_key"]
        and theft["zero_information_leaked"]
        and tamper["tamper_detected"]
        and revoked_blocked
        and rot["new_key"]["version"] == 2
    )
    cv.close()
    ok = ok and ok_m5
    print("3-of-5 recovery, theft, tamper, revoke & rotate OK" if ok_m5 else "FAILED")
    print("SELFTEST " + ("PASSED" if ok and vault["gcm_verified"] else "FAILED"))
    return 0 if ok and vault["gcm_verified"] else 1


def launch_web(port: int = 8765, use_browser: bool = False) -> int:
    """Launches the modern web UI inside a native desktop window (or browser fallback)."""
    import socket
    import threading
    import time
    import webbrowser
    import uvicorn
    from web.server import app

    # Detect if port is in use; if so, pick an open port
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        s.close()
    except OSError:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()

    server_config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(server_config)

    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    index_path = resource_path(os.path.join("web", "static", "index.html"))
    cache_bust = int(os.path.getmtime(index_path)) if os.path.exists(index_path) else int(time.time())
    url = f"http://127.0.0.1:{port}/?v={cache_bust}"
    print(f"FLUXORA Engine active at: {url}")

    if use_browser:
        webbrowser.open(url)
        print("Opened in default browser. Keep this window open while using FLUXORA.")
        try:
            while server_thread.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            return 0
        return 0

    try:
        import webview
        window = webview.create_window(
            title="FLUXORA — Entropy Quality Assessment & Key Generation Tool",
            url=url,
            width=1280,
            height=860,
            min_size=(960, 640),
            text_select=True,
        )
        webview.start(private_mode=False)
        return 0
    except Exception as exc:
        print(f"Native desktop window unavailable ({exc}); launching system browser...")
        webbrowser.open(url)
        print("Opened in default browser. Keep this window open while using FLUXORA.")
        try:
            while server_thread.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            return 0
        return 0


def launch_qt() -> int:
    """Legacy PyQt5 interface."""
    os.environ.setdefault("QT_API", "pyqt5")
    from PyQt5.QtCore import Qt
    from PyQt5.QtGui import QColor, QFont, QIcon, QPalette
    from PyQt5.QtWidgets import QApplication

    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setApplicationName("FLUXORA (Legacy Qt5)")

    app_font = QFont("Segoe UI", 9)
    app_font.setStyleHint(QFont.SansSerif)
    app.setFont(app_font)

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


def resolve_default_method() -> str:
    """
    Returns the default security gate method without prompting interactively.
    NIST SP 800-90B health tests + Isolation Forest are enabled by default unless
    --nist / --default-gate is explicitly passed on the command line.
    """
    from core.analyze import analyzer

    if "--nist" in sys.argv or "--default-gate" in sys.argv:
        return analyzer.METHOD_NIST_800_90B

    return analyzer.METHOD_ISOLATION_FOREST


def main() -> int:
    if "--help" in sys.argv or "-h" in sys.argv:
        print(__doc__)
        return 0
    if "--selftest" in sys.argv:
        return selftest()

    chosen_method = resolve_default_method()
    from web.server import set_default_method
    set_default_method(chosen_method)

    if "--qt" in sys.argv:
        return launch_qt()
    use_browser = "--browser" in sys.argv
    return launch_web(use_browser=use_browser)


if __name__ == "__main__":
    sys.exit(main())
