"""End-to-end test of the desktop window with fake devices (runs without a screen).

Run from the project folder:   python -m pytest -q
"""

import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import numpy as np
import pytest

pytest.importorskip("PyQt5")

from PyQt5.QtWidgets import QApplication

from core import ingestion

from .test_core import FakeCV, FakeSD, FakeCap


@pytest.fixture(scope="module")
def app():
    from gui.theme import STYLESHEET

    application = QApplication.instance() or QApplication([])
    application.setStyle("Fusion")
    application.setStyleSheet(STYLESHEET)
    return application


@pytest.fixture()
def window(app, monkeypatch):
    monkeypatch.setattr(ingestion, "cv2", FakeCV)
    monkeypatch.setattr(ingestion, "sd", FakeSD)
    FakeCap.static = False
    from gui.main_window import MainWindow

    win = MainWindow()
    win.show()
    yield win
    win.close()


def wait_until(app, condition, timeout=40.0):
    start = time.time()
    while not condition():
        app.processEvents()
        time.sleep(0.01)
        assert time.time() - start < timeout, "timed out waiting for the GUI"
    app.processEvents()


def capture(app, win):
    tab = win.harvest_tab
    tab.btn_capture.click()
    assert not tab.btn_capture.isEnabled()  # disabled while the worker thread runs
    wait_until(app, tab.btn_capture.isEnabled)


def test_full_flow_pass_derive_attack(app, window):
    s = window.state
    capture(app, window)
    assert set(s.harvested) == {"Camera", "Microphone", "Timing Jitter"}
    assert all(r["verdict"] == "PASS" for r in s.analyses)
    assert "(3/3 pass)" in window.tabs.tabText(1)

    window.vault_tab.btn_derive.click()
    assert s.vault is not None and s.vault["gcm_verified"]
    assert window.vault_tab.f_aes.value() == s.vault["aes_key_hex"]
    assert window.vault_tab.f_aes.edit.echoMode() != 0  # secret hidden by default
    assert len(s.nist_rows) == 3 and window.attack_tab.nist_table.rowCount() == 3

    window.attack_tab.btn_run.click()
    wait_until(app, lambda: s.exploit is not None)
    assert s.exploit["weak_compromised"] and not s.exploit["strong_compromised"]
    assert not window.attack_tab.results_host.isHidden()  # (isVisible() is False on a tab that is not selected)
    assert s.exploit["strong_key_hex"] == s.vault["aes_key_hex"]


def test_demo_toggles_block_sources_and_lock_the_vault(app, window):
    tab = window.harvest_tab
    tab.cb_timing.setChecked(False)
    tab.cb_sim_camera.setChecked(True)
    tab.cb_sim_mic.setChecked(True)
    capture(app, window)
    s = window.state
    assert s.simulated == {"Camera", "Microphone"}
    assert [r["verdict"] for r in s.analyses] == ["BLOCKED", "BLOCKED"]
    assert not window.vault_tab.btn_derive.isEnabled()
    assert "LOCKED" in window.vault_tab.banner._label.text()
    with pytest.raises(ValueError):
        s.derive()


def test_covered_camera_through_real_capture_path_is_blocked(app, window):
    tab = window.harvest_tab
    tab.cb_mic.setChecked(False)
    tab.cb_timing.setChecked(False)
    FakeCap.static = True
    try:
        capture(app, window)
    finally:
        FakeCap.static = False
    assert window.state.analyses[0]["verdict"] == "BLOCKED"
    assert "Camera" not in window.state.simulated


def test_changing_thresholds_reanalyzes_and_invalidates_vault(app, window):
    capture(app, window)
    s = window.state
    window.vault_tab.btn_derive.click()
    assert s.vault is not None

    window.analyze_tab.spin_entropy.setValue(7.9)  # stricter than the data can satisfy
    window.analyze_tab.btn_apply.click()
    assert not s.passing and s.vault is None and s.nist_rows == []
    assert not window.vault_tab.btn_derive.isEnabled()

    window.analyze_tab.btn_reset.click()
    assert len(s.passing) == 3 and window.vault_tab.btn_derive.isEnabled()


def test_missing_camera_shows_error_but_other_sources_still_work(app, window, monkeypatch):
    class BrokenCap(FakeCap):
        def isOpened(self):
            return False

    class BrokenCV:
        VideoCapture = BrokenCap

    monkeypatch.setattr(ingestion, "cv2", BrokenCV)
    capture(app, window)
    assert set(window.state.harvested) == {"Microphone", "Timing Jitter"}
    assert "Camera" in window.harvest_tab.status._label.text()


def test_app_starts_without_audio_driver(app, monkeypatch):
    monkeypatch.setattr(ingestion, "sd", None)
    from gui.main_window import MainWindow

    win = MainWindow()
    assert not win.harvest_tab.cb_mic.isEnabled()
    assert "PortAudio" in win.harvest_tab.mic_status.text()
    win.close()


def test_export_report_text(app, window):
    from core import analyzer, report

    capture(app, window)
    s = window.state
    text = report.build_report(s.analyses, s.min_entropy_threshold, s.dispersion_threshold,
                               analyzer.WINDOW_SIZE, sorted(s.simulated), s.vault, s.nist_rows, s.exploit)
    assert "Session Report" in text and "Timing Jitter" in text


def test_save_export_and_open_vault_through_the_gui(app, window, monkeypatch, tmp_path):
    """Drives the Save / Export / Open buttons with the dialogs replaced by canned answers."""
    from PyQt5.QtWidgets import QDialog, QFileDialog, QMessageBox

    from core import vault_store
    from gui import tab_vault
    from gui.widgets import PassphraseDialog

    capture(app, window)
    window.vault_tab.btn_derive.click()
    vault = window.state.vault
    vault_path = str(tmp_path / "my_keys.evault")
    pem_path = str(tmp_path / "pub.pem")

    monkeypatch.setattr(PassphraseDialog, "exec_", lambda self: QDialog.Accepted)
    monkeypatch.setattr(PassphraseDialog, "passphrase", lambda self: "a good passphrase")
    monkeypatch.setattr(QMessageBox, "information", staticmethod(lambda *a, **k: None))
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: None))

    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (vault_path, "")))
    window.vault_tab.btn_save.click()
    assert os.path.exists(vault_path)

    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (pem_path, "")))
    window.vault_tab.btn_pem.click()
    assert open(pem_path, "rb").read().startswith(b"-----BEGIN PUBLIC KEY-----")

    shown = {}

    class FakeViewDialog:
        def __init__(self, data, parent=None):
            shown.update(data)

        def exec_(self):
            return 0

    monkeypatch.setattr(tab_vault, "VaultViewDialog", FakeViewDialog)
    monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (vault_path, "")))
    window.vault_tab.btn_open.click()
    assert shown["aes_key_hex"] == vault["aes_key_hex"]
    assert shown["ecdsa_private_key_hex"] == vault["ecdsa_private_key_hex"]

    # wrong passphrase -> warning, no crash
    monkeypatch.setattr(PassphraseDialog, "passphrase", lambda self: "totally wrong one")
    shown.clear()
    window.vault_tab.btn_open.click()
    assert shown == {}


def test_vault_view_dialog_builds(app):
    from gui.tab_vault import VaultViewDialog

    data = {"aes_key_hex": "aa" * 32, "ecdsa_private_key_hex": "bb" * 32, "ecdsa_public_key_hex": "04" + "cc" * 64,
            "signature_nonce_128_hex": "dd" * 16, "hkdf_salt_hex": "ee" * 32, "created_utc": "now",
            "entropy_sources": ["Camera"]}
    dialog = VaultViewDialog(data)
    assert dialog.windowTitle() == "Opened vault"
    dialog.close()
