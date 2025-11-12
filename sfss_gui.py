#!/usr/bin/env python3
"""
sfss_gui.py - Simple PyQt5 GUI front-end for the SFSS CLI.
It attempts to import encrypt_file/decrypt_file from sfss_cli_debug.py.
If that module is not present, it falls back to an internal implementation.
"""

import sys
import os
import traceback
from functools import partial
from PyQt5 import QtWidgets, QtCore
from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
    QLineEdit, QFileDialog, QTextEdit, QCheckBox, QMessageBox, QProgressBar
)

# Try to import user's CLI functions if available
try:
    import sfss_cli_debug as cli_module
    HAS_CLI_MODULE = True
except Exception:
    cli_module = None
    HAS_CLI_MODULE = False

# If CLI module exists and provides encrypt_file/decrypt_file, we'll call those.
# Otherwise we define a minimal internal implementation that matches the CLI behavior.
if HAS_CLI_MODULE and hasattr(cli_module, "encrypt_file") and hasattr(cli_module, "decrypt_file"):
    encrypt_impl = cli_module.encrypt_file
    decrypt_impl = cli_module.decrypt_file
else:
    # provide internal fallback (same logic as CLI)
    import json, struct, secrets
    from hashlib import sha256
    from datetime import datetime
    try:
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as e:
        AESGCM = None  # will error later

    MAGIC = b"SFSS"
    VERSION = b"\x01"
    SALT_SIZE = 16
    NONCE_SIZE = 12
    PBKDF2_ITERS = 200_000

    def derive_key(password: bytes, salt: bytes):
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
        return kdf.derive(password)

    def file_sha256_bytes(data: bytes) -> str:
        return sha256(data).hexdigest()

    def build_metadata(filename: str, plaintext_bytes: bytes) -> bytes:
        meta = {
            "original_filename": os.path.basename(filename),
            "timestamp_utc": datetime.utcnow().isoformat() + "Z",
            "sha256": file_sha256_bytes(plaintext_bytes),
            "size_bytes": len(plaintext_bytes),
        }
        return json.dumps(meta, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def encrypt_impl(inpath: str, outpath: str, password: bytes):
        if AESGCM is None:
            raise RuntimeError("cryptography not available")
        with open(inpath, "rb") as f:
            plaintext = f.read()
        salt = secrets.token_bytes(SALT_SIZE)
        key = derive_key(password, salt)
        aes = AESGCM(key)
        meta_plain = build_metadata(inpath, plaintext)
        nonce_meta = secrets.token_bytes(NONCE_SIZE)
        nonce_data = secrets.token_bytes(NONCE_SIZE)
        enc_meta = aes.encrypt(nonce_meta, meta_plain, None)
        enc_data = aes.encrypt(nonce_data, plaintext, None)
        with open(outpath, "wb") as fout:
            fout.write(MAGIC); fout.write(VERSION)
            fout.write(salt); fout.write(nonce_meta); fout.write(nonce_data)
            fout.write(struct.pack(">Q", len(enc_meta)))
            fout.write(enc_meta); fout.write(enc_data)

    def decrypt_impl(inpath: str, outpath: str or None, password: bytes):
        if AESGCM is None:
            raise RuntimeError("cryptography not available")
        with open(inpath, "rb") as f:
            data = f.read()
        cursor = 0
        if data[cursor:cursor+4] != MAGIC:
            raise ValueError("Bad magic — not an SFSS file.")
        cursor += 4
        version = data[cursor:cursor+1]; cursor += 1
        if version != VERSION:
            raise ValueError("Unsupported version.")
        salt = data[cursor:cursor+SALT_SIZE]; cursor += SALT_SIZE
        nonce_meta = data[cursor:cursor+NONCE_SIZE]; cursor += NONCE_SIZE
        nonce_data = data[cursor:cursor+NONCE_SIZE]; cursor += NONCE_SIZE
        meta_len = struct.unpack(">Q", data[cursor:cursor+8])[0]; cursor += 8
        enc_meta = data[cursor:cursor+meta_len]; cursor += meta_len
        enc_data = data[cursor:]
        key = derive_key(password, salt)
        aes = AESGCM(key)
        meta_plain = aes.decrypt(nonce_meta, enc_meta, None)
        meta = json.loads(meta_plain.decode("utf-8"))
        plaintext = aes.decrypt(nonce_data, enc_data, None)
        computed_hash = file_sha256_bytes(plaintext)
        if computed_hash != meta.get("sha256"):
            raise ValueError("SHA-256 mismatch (integrity check failed).")
        out_final = outpath or meta.get("original_filename") or "decrypted_output"
        if os.path.exists(out_final):
            base, ext = os.path.splitext(out_final)
            idx = 1
            while os.path.exists(out_final):
                out_final = f"{base}.restored{idx}{ext}"; idx += 1
        with open(out_final, "wb") as fo:
            fo.write(plaintext)

    decrypt_impl  # keep name in locals
    decrypt_impl = decrypt_impl
    encrypt_impl = encrypt_impl

# Worker thread to run encrypt/decrypt without freezing UI
class Worker(QtCore.QThread):
    finished = QtCore.pyqtSignal(str)
    error = QtCore.pyqtSignal(str)

    def __init__(self, op, src, dst, password):
        super().__init__()
        self.op = op  # "encrypt" or "decrypt"
        self.src = src
        self.dst = dst
        self.password = password

    def run(self):
        try:
            if self.op == "encrypt":
                encrypt_impl(self.src, self.dst, self.password)
                self.finished.emit(f"Encrypted -> {self.dst}")
            else:
                decrypt_impl(self.src, self.dst, self.password)
                self.finished.emit(f"Decrypted -> {self.dst or 'restored file'}")
        except Exception as e:
            tb = traceback.format_exc()
            self.error.emit(f"{type(e).__name__}: {e}\n{tb}")

class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SFSS - Secure File Storage (GUI)")
        self.resize(620, 320)
        layout = QVBoxLayout()

        # Source file selector
        row = QHBoxLayout()
        self.src_edit = QLineEdit(); self.src_edit.setPlaceholderText("Select file to encrypt/decrypt")
        btn_browse = QPushButton("Browse")
        btn_browse.clicked.connect(self.browse_file)
        row.addWidget(self.src_edit); row.addWidget(btn_browse)
        layout.addLayout(row)

        # Output file selector
        row2 = QHBoxLayout()
        self.out_edit = QLineEdit(); self.out_edit.setPlaceholderText("Optional: set output file (leave empty to auto)")
        btn_out = QPushButton("Output")
        btn_out.clicked.connect(self.browse_output)
        row2.addWidget(self.out_edit); row2.addWidget(btn_out)
        layout.addLayout(row2)

        # Password and show checkbox
        row3 = QHBoxLayout()
        self.pwd_edit = QLineEdit(); self.pwd_edit.setEchoMode(QLineEdit.Password)
        self.pwd_edit.setPlaceholderText("Enter password")
        self.show_chk = QCheckBox("Show")
        self.show_chk.stateChanged.connect(self.toggle_show)
        row3.addWidget(QLabel("Password:")); row3.addWidget(self.pwd_edit); row3.addWidget(self.show_chk)
        layout.addLayout(row3)

        # Buttons
        row4 = QHBoxLayout()
        self.encrypt_btn = QPushButton("Encrypt")
        self.decrypt_btn = QPushButton("Decrypt")
        self.encrypt_btn.clicked.connect(partial(self.start_op, "encrypt"))
        self.decrypt_btn.clicked.connect(partial(self.start_op, "decrypt"))
        row4.addWidget(self.encrypt_btn); row4.addWidget(self.decrypt_btn)
        layout.addLayout(row4)

        # Progress / status area
        self.status = QLabel("Ready")
        self.log = QTextEdit(); self.log.setReadOnly(True); self.log.setFixedHeight(120)
        layout.addWidget(self.status)
        layout.addWidget(self.log)

        self.setLayout(layout)
        self.worker = None

    def browse_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select file")
        if path:
            self.src_edit.setText(path)

    def browse_output(self):
        path, _ = QFileDialog.getSaveFileName(self, "Select output file")
        if path:
            self.out_edit.setText(path)

    def toggle_show(self, state):
        if state:
            self.pwd_edit.setEchoMode(QLineEdit.Normal)
        else:
            self.pwd_edit.setEchoMode(QLineEdit.Password)

    def start_op(self, op):
        src = self.src_edit.text().strip()
        if not src or not os.path.isfile(src):
            QMessageBox.critical(self, "Error", "Select a valid source file.")
            return

        # Determine output path:
        out_text = self.out_edit.text().strip()
        if out_text == "":
            # If user didn't provide output: use sensible defaults
            if op == "encrypt":
                out = src + ".enc"   # default for encrypt
            else:
                out = None           # decrypt will use metadata/original filename
        else:
            out = out_text

        pwd = self.pwd_edit.text().encode("utf-8")
        if not pwd:
            QMessageBox.warning(self, "Warning", "Password cannot be empty.")
            return

        # disable UI
        self.encrypt_btn.setEnabled(False); self.decrypt_btn.setEnabled(False)
        self.status.setText(f"{op.capitalize()} in progress...")
        self.log.append(f"Starting {op} for: {src} -> {out or '(auto)'}")

        self.worker = Worker(op, src, out, pwd)
        self.worker.finished.connect(self.on_finished)
        self.worker.error.connect(self.on_error)
        self.worker.start()

    def on_finished(self, msg):
        self.log.append(msg)
        self.status.setText("Ready")
        self.encrypt_btn.setEnabled(True); self.decrypt_btn.setEnabled(True)
        QMessageBox.information(self, "Done", msg)

    def on_error(self, err):
        self.log.append("ERROR: " + err)
        self.status.setText("Ready")
        self.encrypt_btn.setEnabled(True); self.decrypt_btn.setEnabled(True)
        QMessageBox.critical(self, "Operation failed", err)

def main():
    app = QApplication(sys.argv)
    w = MainWindow()
    w.show()
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
