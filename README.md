# sfss
How to run the SFSS .exe (for non-developers)
1) Get the EXE

Download sfss_gui.exe from your GitHub repository’s Releases page (or from the dist/ folder if you shared it directly).

Save it somewhere convenient, e.g. C:\Users\<You>\Downloads or C:\Program Files\SFSS.

2) (Optional) Check file integrity

If you publish a SHA-256 checksum with the release, verify it before running:

Open PowerShell and run:

Get-FileHash .\sfss_gui.exe -Algorithm SHA256


Compare the output hash to the checksum you provided. If they match, file is unchanged.

3) Unblock the file (if Windows flags it)

If Windows marks the file as downloaded from the Internet, right-click → Properties → check Unblock (if present) → OK.

4) Run the EXE

Double-click sfss_gui.exe — the app window should open.

If Windows SmartScreen warns “Windows protected your PC”, click More info → Run anyway to proceed (only do this for files you downloaded from a trusted source — i.e., your repo).

Tip: Right-click → Run as administrator only if the app must write to a protected folder. Normal usage does not require admin rights.

5) Basic usage (GUI)

Click Browse and select the file you want to encrypt (any file type).

(Optional) Type an output filename in Output; otherwise the app will create yourfile.ext.enc.

Enter a password (strong, memorable — or a randomly generated key you back up).

Click Encrypt. You’ll get a success dialog; the .enc file will appear in the chosen output location.

To decrypt: Browse to the .enc file, enter the same password, click Decrypt. The original file will be restored (filename from metadata).

6) If you prefer the command line (advanced)

If you also generated a CLI EXE (sfss_cli_debug.exe) or an unbundled Python version, usage examples:

Encrypt:

.\sfss_cli_debug.exe encrypt "C:\path\to\file.pdf"
# or with custom output
.\sfss_cli_debug.exe encrypt "C:\path\to\file.pdf" -o "C:\path\to\file.pdf.enc"


Decrypt:

.\sfss_cli_debug.exe decrypt "C:\path\to\file.pdf.enc"
# or specify output
.\sfss_cli_debug.exe decrypt "C:\path\to\file.pdf.enc" -o "C:\path\to\file.pdf"


(If you only built the GUI exe, use the GUI.)

7) Troubleshooting

Nothing happens / app won’t start

Try running from PowerShell to see errors:

cd C:\path\to\
.\sfss_gui.exe


If you see a missing DLL error, install the Microsoft Visual C++ Redistributable for Visual Studio (2015–2022). Many PyInstaller bundles require it.

SmartScreen / Antivirus blocks it

This is common for newly built, unsigned apps. You can:

Click More info → Run anyway in SmartScreen.

Upload the EXE to [VirusTotal] to check community flags.

Sign the binary with a code-signing certificate in future releases to avoid warnings.

Decryption fails (authentication/integrity error)

Ensure you used the exact same password used for encryption.

Make sure the .enc file was not modified (corrupted or partially downloaded).

If you tampered the file intentionally, AES-GCM will reject it — that’s expected.

File restored with a different name (collision)

If the tool would overwrite an existing file, it appends .restored1, .restored2, etc. Check the app’s folder.

8) Security advice for users

Use a strong password (long, unique). Consider a password manager.

Back up your password or keyfile — losing it means permanent loss of data.

Don’t store plaintext passwords in unencrypted locations.

Prefer offline use (no need to upload files to internet services).
