"""Tab 3 - Cryptographic Extraction & Key Derivation (HKDF) and the local Key Vault file."""

from typing import Optional

from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.key_vault import vault_store

from .state import AppState
from .widgets import Badge, Banner, Card, KeyField, PassphraseDialog, Tile, wrap_scroll


class VaultViewDialog(QDialog):
    """Shows the decrypted contents of a .evault file (secrets masked until 'Show')."""

    def __init__(self, data: dict, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle("Opened vault")
        self.setMinimumWidth(680)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        meta_card = Card()
        meta_card.body.setContentsMargins(14, 10, 14, 10)
        info = QLabel(
            f"Created (UTC): {data.get('created_utc', '?')}    |    "
            f"Entropy Sources: {', '.join(data.get('entropy_sources', [])) or '?'}"
        )
        info.setObjectName("muted")
        meta_card.body.addWidget(info)
        layout.addWidget(meta_card)

        for label, key, secret in [
            ("HKDF Salt (256-bit / 32 bytes)", "hkdf_salt_hex", False),
            ("AES-256 Symmetric Key (256-bit)", "aes_key_hex", True),
            ("ECDSA P-256 Private Signing Key", "ecdsa_private_key_hex", True),
            ("ECDSA P-256 Public Key (Uncompressed)", "ecdsa_public_key_hex", False),
            ("Signature Nonce (128-bit)", "signature_nonce_128_hex", True),
        ]:
            field = KeyField(label, secret=secret)
            field.set_value(data.get(key, ""))
            layout.addWidget(field)

        close = QPushButton("Close")
        close.setMinimumHeight(36)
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
        layout.setContentsMargins(6, 12, 6, 12)
        layout.setSpacing(14)

        # ---- Card 1: HKDF Extraction Pipeline ----
        head = Card(
            "RFC 5869 HKDF-SHA256 Cryptographic Extraction",
            "Physical noise passing the gate is concatenated into Input Keying Material (IKM). "
            "HKDF-Extract conditions the non-uniform entropy with a 256-bit salt, and HKDF-Expand "
            "derives cryptographically independent keys with unique application context strings.",
        )

        self.banner = Banner("Capture and verify entropy in tabs 1 and 2 first.", "info")
        head.body.addWidget(self.banner)

        action_tile = Tile()
        row = QHBoxLayout()
        row.setSpacing(12)

        self.btn_derive = QPushButton("🔐  Derive Cryptographic Keys (HKDF-SHA256)")
        self.btn_derive.setObjectName("primary")
        self.btn_derive.setMinimumHeight(40)
        self.btn_derive.clicked.connect(self._derive)
        row.addWidget(self.btn_derive)

        self.metrics = QLabel("")
        self.metrics.setObjectName("muted")
        row.addWidget(self.metrics, 1)

        action_tile.layout.addLayout(row)
        head.body.addWidget(action_tile)
        layout.addWidget(head)

        # ---- Card 2: Derived Keys Vault ----
        self.keys_card = Card(
            "Cryptographic Key Vault",
            "Isolated keys derived using domain-separated HKDF 'info' strings.",
        )
        self.f_salt = KeyField("HKDF Extraction Salt (256-bit / 32 bytes)")
        self.f_aes = KeyField("AES-256 Symmetric Encryption Key (256-bit / 32 bytes)", secret=True)
        self.f_priv = KeyField("ECDSA P-256 Private Signing Key (SECP256R1 scalar)", secret=True)
        self.f_pub = KeyField("ECDSA P-256 Public Verification Key (Uncompressed (x, y) point)")
        self.f_nonce = KeyField("Deterministic Signature Nonce (128-bit / 16 bytes)", secret=True)

        for field in (self.f_salt, self.f_aes, self.f_priv, self.f_pub, self.f_nonce):
            self.keys_card.body.addWidget(field)
        layout.addWidget(self.keys_card)

        # ---- Card 3: AES-GCM Verification ----
        self.gcm_card = Card(
            "AES-GCM Authenticated Round-Trip Verification",
            "Encrypts and decrypts a verification payload using the derived AES-256 key and a 96-bit nonce.",
        )
        self.f_gcm_nonce = KeyField("AES-GCM Initialization Nonce (96-bit / 12 bytes)")
        self.f_gcm_cipher = KeyField("Ciphertext + 128-bit Authentication Tag (Hex)")
        self.f_gcm_plain = KeyField("Decrypted Plaintext")

        for field in (self.f_gcm_nonce, self.f_gcm_cipher, self.f_gcm_plain):
            self.gcm_card.body.addWidget(field)

        self.gcm_badge = Badge("", "neutral")
        self.gcm_card.body.addWidget(self.gcm_badge)
        layout.addWidget(self.gcm_card)

        # ---- Card 4: Vault File Management ----
        self.vault_card = Card(
            "Key Vault File & Export",
            "Store keys securely on disk encrypted with Scrypt + AES-256-GCM, or export the public key as standard PEM.",
        )

        buttons_tile = Tile()
        buttons = QHBoxLayout()
        buttons.setSpacing(10)

        self.btn_save = QPushButton("💾  Save Encrypted Vault (.evault)…")
        self.btn_save.setMinimumHeight(36)
        self.btn_save.clicked.connect(self._save_vault)
        buttons.addWidget(self.btn_save)

        self.btn_pem = QPushButton("📄  Export Public Key (PEM)…")
        self.btn_pem.setMinimumHeight(36)
        self.btn_pem.clicked.connect(self._export_pem)
        buttons.addWidget(self.btn_pem)

        self.btn_open = QPushButton("📂  Open Existing Vault File…")
        self.btn_open.setMinimumHeight(36)
        self.btn_open.clicked.connect(self.open_vault_file)
        buttons.addWidget(self.btn_open)

        buttons.addStretch(1)
        buttons_tile.layout.addLayout(buttons)
        self.vault_card.body.addWidget(buttons_tile)
        layout.addWidget(self.vault_card)

        # ---- Bottom Navigation ----
        nav = QHBoxLayout()
        back = QPushButton("←  Back to Quality Gate")
        back.setMinimumHeight(38)
        back.clicked.connect(self.go_back.emit)
        nav.addWidget(back)

        nav.addStretch(1)

        self.btn_next = QPushButton("Proceed to Attack & Tests  →")
        self.btn_next.setObjectName("primary")
        self.btn_next.setMinimumHeight(38)
        self.btn_next.clicked.connect(self.go_next.emit)
        nav.addWidget(self.btn_next)

        layout.addLayout(nav)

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
                "Key derivation is LOCKED: No hardware source met the security gate thresholds. "
                "Unverified entropy cannot be used for cryptographic key derivation.",
            )
        elif vault is None:
            self.banner.set("ok", f"Gate PASSED. Ready to condition & derive keys from: {', '.join(passing)}.")
        else:
            self.banner.set("ok", f"Keys derived successfully from: {', '.join(vault['passing_source_names'])}.")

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
            f"Sources: {', '.join(vault['passing_source_names'])}   |   "
            f"IKM Size: {len(vault['ikm']):,} bytes ({len(vault['ikm'])*8:,} bits)"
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
            self.gcm_badge.set_kind("pass", "AES-GCM Round-Trip VERIFIED — Ciphertext decrypted with valid authentication tag")
        else:
            self.gcm_badge.set_kind("fail", "AES-GCM Authentication FAILED — Decrypted plaintext mismatch")

    # ---------------------------------------------------------------- actions
    def _derive(self) -> None:
        try:
            self.state.derive()
        except Exception as exc:
            QMessageBox.critical(self, "Key Derivation Error", str(exc))

    def _save_vault(self) -> None:
        vault = self.state.vault
        if vault is None:
            return
        dialog = PassphraseDialog(
            "Protect Key Vault",
            "Choose a passphrase to protect your key vault on disk. Keys are encrypted using Scrypt KDF + AES-256-GCM.",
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
        except Exception as exc:
            QMessageBox.critical(self, "Could not save vault", str(exc))
            return
        QMessageBox.information(self, "Vault Saved", f"Encrypted vault written to:\n{path}")

    def _export_pem(self) -> None:
        vault = self.state.vault
        if vault is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Public Key", "public_key.pem", "PEM public key (*.pem)"
        )
        if not path:
            return
        try:
            with open(path, "wb") as handle:
                handle.write(vault_store.public_key_pem(vault["ecdsa_public_key_hex"]))
        except Exception as exc:
            QMessageBox.critical(self, "Could not export key", str(exc))
            return
        QMessageBox.information(self, "Public Key Exported", f"Written to:\n{path}")

    def open_vault_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open Key Vault File", "", f"Entropy Vault (*{vault_store.FILE_EXTENSION});;All files (*)"
        )
        if not path:
            return
        dialog = PassphraseDialog("Open Vault", "Enter the passphrase used to encrypt this vault.", confirm=False, parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        try:
            data = vault_store.load_vault(path, dialog.passphrase())
        except vault_store.VaultFileError as exc:
            QMessageBox.warning(self, "Could not open vault", str(exc))
            return
        VaultViewDialog(data, self).exec_()
