"""Tab 3 - Cryptographic Extraction & Key Derivation (HKDF) and the local Key Vault file."""

from typing import Optional

from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core import vault_store

from .state import AppState
from .widgets import Badge, Banner, Card, KeyField, PassphraseDialog, wrap_scroll


class VaultViewDialog(QDialog):
    """Shows the decrypted contents of a .evault file (secrets masked until 'Show')."""

    def __init__(self, data: dict, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Opened vault")
        self.setMinimumWidth(640)
        layout = QVBoxLayout(self)
        layout.setSpacing(8)
        info = QLabel(
            f"Created (UTC): {data.get('created_utc', '?')}    "
            f"Entropy sources: {', '.join(data.get('entropy_sources', [])) or '?'}"
        )
        info.setObjectName("muted")
        layout.addWidget(info)
        for label, key, secret in [
            ("HKDF salt", "hkdf_salt_hex", False),
            ("AES-256 key", "aes_key_hex", True),
            ("ECDSA P-256 private key", "ecdsa_private_key_hex", True),
            ("ECDSA P-256 public key", "ecdsa_public_key_hex", False),
            ("Signature nonce (128-bit)", "signature_nonce_128_hex", True),
        ]:
            field = KeyField(label, secret=secret)
            field.set_value(data.get(key, ""))
            layout.addWidget(field)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        layout.addWidget(close)


class VaultTab(QWidget):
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

        head = Card(
            "3. Cryptographic extraction & key derivation (RFC 5869 HKDF-SHA256)",
            "Concatenates the sources that passed the gate into input keying material (IKM) and "
            "derives an AES-256 key, an ECDSA P-256 key pair and a 128-bit signature nonce.",
        )
        self.banner = Banner("Capture and analyze entropy first.", "info")
        head.body.addWidget(self.banner)
        row = QHBoxLayout()
        self.btn_derive = QPushButton("Derive keys with HKDF-SHA256")
        self.btn_derive.setObjectName("primary")
        self.btn_derive.setMinimumHeight(38)
        self.btn_derive.clicked.connect(self._derive)
        row.addWidget(self.btn_derive)
        self.metrics = QLabel("")
        self.metrics.setObjectName("muted")
        row.addWidget(self.metrics, 1)
        head.body.addLayout(row)
        layout.addWidget(head)

        self.keys_card = Card("Derived keys")
        self.f_salt = KeyField("HKDF random salt (256-bit / 32 bytes)")
        self.f_aes = KeyField("AES-256 symmetric key (256-bit / 32 bytes)", secret=True)
        self.f_priv = KeyField("ECDSA P-256 private key (SECP256R1 scalar)", secret=True)
        self.f_pub = KeyField("ECDSA P-256 public key (uncompressed point)")
        self.f_nonce = KeyField("Signature nonce (128-bit / 16 bytes)", secret=True)
        for field in (self.f_salt, self.f_aes, self.f_priv, self.f_pub, self.f_nonce):
            self.keys_card.body.addWidget(field)
        layout.addWidget(self.keys_card)

        self.gcm_card = Card(
            "AES-GCM encrypt / decrypt verification",
            "Uses the derived AES-256 key and a separate 96-bit nonce.",
        )
        self.f_gcm_nonce = KeyField("Separate AES-GCM nonce (96-bit / 12 bytes)")
        self.f_gcm_cipher = KeyField("Ciphertext + authentication tag (hex)")
        self.f_gcm_plain = KeyField("Decrypted plaintext")
        for field in (self.f_gcm_nonce, self.f_gcm_cipher, self.f_gcm_plain):
            self.gcm_card.body.addWidget(field)
        self.gcm_badge = Badge("", "neutral")
        self.gcm_card.body.addWidget(self.gcm_badge)
        layout.addWidget(self.gcm_card)

        self.vault_card = Card(
            "Key Vault file",
            "Save the derived secrets to this computer, encrypted with your passphrase "
            "(scrypt + AES-256-GCM). The public key can also be exported as a standard PEM file.",
        )
        buttons = QHBoxLayout()
        self.btn_save = QPushButton("Save encrypted vault…")
        self.btn_save.clicked.connect(self._save_vault)
        self.btn_pem = QPushButton("Export public key (PEM)…")
        self.btn_pem.clicked.connect(self._export_pem)
        self.btn_open = QPushButton("Open vault file…")
        self.btn_open.clicked.connect(self.open_vault_file)
        for b in (self.btn_save, self.btn_pem, self.btn_open):
            buttons.addWidget(b)
        buttons.addStretch(1)
        self.vault_card.body.addLayout(buttons)
        layout.addWidget(self.vault_card)

        nav = QHBoxLayout()
        back = QPushButton("←  Back to Analyze")
        back.clicked.connect(self.go_back.emit)
        nav.addWidget(back)
        nav.addStretch(1)
        self.btn_next = QPushButton("Go to Attack && Tests  →")
        self.btn_next.clicked.connect(self.go_next.emit)
        nav.addWidget(self.btn_next)
        layout.addLayout(nav)
        layout.addStretch(1)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(wrap_scroll(content))

        state.analysis_changed.connect(self.refresh)
        state.vault_changed.connect(self.refresh)
        self.refresh()

    # ---------------------------------------------------------------- display
    def refresh(self) -> None:
        passing = list(self.state.passing)
        vault = self.state.vault

        if not self.state.analyses:
            self.banner.set("info", "Capture and analyze entropy first (tabs 1 and 2).")
        elif not passing:
            self.banner.set(
                "bad",
                "Key derivation is LOCKED: no source passed the security gate in tab 2. "
                "Unverified entropy is never turned into keys.",
            )
        elif vault is None:
            self.banner.set("ok", f"Gate passed. Ready to derive keys from: {', '.join(passing)}.")
        else:
            self.banner.set("ok", f"Keys derived from: {', '.join(vault['passing_source_names'])}.")

        self.btn_derive.setEnabled(bool(passing))
        self.btn_save.setEnabled(vault is not None)
        self.btn_pem.setEnabled(vault is not None)
        self.keys_card.setVisible(vault is not None)
        self.gcm_card.setVisible(vault is not None)

        if vault is None:
            self.metrics.setText("")
            for field in (self.f_salt, self.f_aes, self.f_priv, self.f_pub, self.f_nonce,
                          self.f_gcm_nonce, self.f_gcm_cipher, self.f_gcm_plain):
                field.clear()
            return

        self.metrics.setText(
            f"Sources used: {', '.join(vault['passing_source_names'])}   |   "
            f"IKM size: {len(vault['ikm']):,} bytes"
        )
        self.f_salt.set_value(vault["salt_hex"])
        self.f_aes.set_value(vault["aes_key_hex"])
        self.f_priv.set_value(vault["ecdsa_private_key_hex"])
        self.f_pub.set_value(vault["ecdsa_public_key_hex"])
        self.f_nonce.set_value(vault["signature_nonce_128_hex"])
        self.f_gcm_nonce.set_value(vault["gcm_nonce_96_hex"])
        self.f_gcm_cipher.set_value(vault["gcm_ciphertext_hex"])
        self.f_gcm_plain.set_value(vault["gcm_decrypted_text"])
        if vault["gcm_verified"]:
            self.gcm_badge.set_kind("pass", "VERIFIED — AES-GCM encryption and decryption round-trip succeeded")
        else:
            self.gcm_badge.set_kind("fail", "FAILED — decrypted text does not match")

    # ---------------------------------------------------------------- actions
    def _derive(self) -> None:
        try:
            self.state.derive()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Key derivation failed", str(exc))

    def _save_vault(self) -> None:
        vault = self.state.vault
        if vault is None:
            return
        dialog = PassphraseDialog(
            "Protect the vault",
            "Choose a passphrase. It is NOT stored anywhere — if you forget it, the vault cannot "
            "be opened.",
            confirm=True,
            min_length=vault_store.MIN_PASSPHRASE_LENGTH,
            parent=self,
        )
        if dialog.exec_() != QDialog.Accepted:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save encrypted vault", "keys" + vault_store.FILE_EXTENSION,
            f"Entropy Vault (*{vault_store.FILE_EXTENSION})",
        )
        if not path:
            return
        if not path.endswith(vault_store.FILE_EXTENSION):
            path += vault_store.FILE_EXTENSION
        try:
            vault_store.save_vault(path, dialog.passphrase(), vault)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Could not save vault", str(exc))
            return
        QMessageBox.information(self, "Vault saved", f"Encrypted vault written to:\n{path}")

    def _export_pem(self) -> None:
        vault = self.state.vault
        if vault is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export public key", "public_key.pem", "PEM public key (*.pem)"
        )
        if not path:
            return
        try:
            with open(path, "wb") as handle:
                handle.write(vault_store.public_key_pem(vault["ecdsa_public_key_hex"]))
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Could not export key", str(exc))
            return
        QMessageBox.information(self, "Public key exported", f"Written to:\n{path}")

    def open_vault_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open vault file", "", f"Entropy Vault (*{vault_store.FILE_EXTENSION});;All files (*)"
        )
        if not path:
            return
        dialog = PassphraseDialog("Open vault", "Enter the vault passphrase.", confirm=False, parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        try:
            data = vault_store.load_vault(path, dialog.passphrase())
        except vault_store.VaultFileError as exc:
            QMessageBox.warning(self, "Could not open vault", str(exc))
            return
        VaultViewDialog(data, self).exec_()
