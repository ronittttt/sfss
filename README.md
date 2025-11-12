# sfss
🔐 SFSS — Secure File Storage System (AES-256 Encryption)

Advanced local file encryption & decryption system built with Python, AES-GCM, and PyQt5.

SFSS (Secure File Storage System) is a lightweight, high-security file encryption application that protects your sensitive data using industry-grade AES-256-GCM encryption.
It provides both a command-line interface (CLI) and an intuitive graphical user interface (GUI) powered by PyQt5 — allowing users to securely encrypt, decrypt, and verify file integrity in a single click.

🧠 Core Features

⚙️ Encryption
• Uses AES-256 (Galois/Counter Mode) providing authenticated encryption (confidentiality + integrity).
• Keys are derived via PBKDF2-HMAC-SHA256 with 200,000 iterations and random 128-bit salts.
• Stores metadata (filename, timestamp, hash) inside encrypted payload.

🔓 Decryption
• Verifies authenticity and integrity using SHA-256 hash validation.
• Recovers original metadata automatically.
• Detects tampering instantly.

🧾 Integrity Verification
• Every file carries an embedded SHA-256 digest.
• On decryption, stored and computed hashes are compared — if mismatched, decryption stops.

🧑‍💻 User Interfaces
CLI — for developers and automation.
GUI — for everyday users with password field, file picker, and detailed log output.

🧩 Tech Stack

Language: Python 3.11+
Cryptography: cryptography (AESGCM, PBKDF2HMAC)
GUI: PyQt5
Packaging: PyInstaller
Hashing: SHA-256
Key Derivation: PBKDF2-HMAC-SHA256
Mode: AES-GCM (Authenticated Encryption)

🚀 How It Works

Key derivation — user enters password, PBKDF2 creates 256-bit key with random salt.

AES-GCM encryption — plaintext and metadata encrypted with unique nonces.

Integrity — ciphertext includes authentication tag and SHA-256 digest.

Decryption — key regenerated, file verified, restored to original safely.

🧰 Installation (Developer Mode)

Clone the repository
git clone https://github.com/ronittttt/sfss.git

cd sfss

Create a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

Install dependencies
pip install -r requirements.txt

Run the GUI
python sfss_gui.py

💻 Building a Stand-Alone EXE

To bundle the app into a single Windows executable:

pip install pyinstaller
pyinstaller --onefile --windowed sfss_gui.py

The file dist\sfss_gui.exe will be created — you can copy it anywhere and run it without installing Python.

⚔️ Security Details

Algorithm: AES-256-GCM
Key Length: 256 bits
Nonce Length: 96 bits
Salt: 128 bits
PBKDF2 Iterations: 200,000
Hash: SHA-256
Integrity: AES-GCM tag + SHA-256
Encrypted Extension: .enc
Metadata: filename, timestamp, sha256, file size

🪪 File Structure

sfss/
│
├── sfss_cli_debug.py — CLI encryption/decryption module
├── sfss_gui.py — PyQt5 GUI front-end
├── requirements.txt — dependencies
├── .gitignore — excluded folders (venv, build, dist, etc.)
└── README.md — documentation

🧩 Usage Examples

Encrypt a file (CLI):
python sfss_cli_debug.py encrypt report.pdf
→ Output: report.pdf.enc

Decrypt a file (CLI):
python sfss_cli_debug.py decrypt report.pdf.enc
→ Output: report.pdf

Run GUI:
python sfss_gui.py
Then select file, enter password, and click Encrypt or Decrypt.

⚡ Why SFSS?

• No servers — fully offline local encryption.
• Zero plaintext leakage — all operations done in memory.
• Detects tampering, truncation, or corruption instantly.
• Ideal for cybersecurity students, developers, and privacy enthusiasts.

🧑‍🏭 Developer Notes

• Upgrade to Argon2 for stronger GPU-resistant key derivation (future).
• Add progress bar and drag-drop (roadmap).
• Planned encrypted cloud sync in SFSS v2.

🛠️ Roadmap

✔ AES-256-GCM encryption engine
✔ GUI implementation
✔ Integrity verification
☐ Progress bar for large files
☐ Multi-file encryption
☐ Keyfile-based mode
☐ Argon2 KDF
☐ Cloud sync support

📜 License

MIT License — free to use, modify, and distribute with attribution.
