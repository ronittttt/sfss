#!/usr/bin/env python3
# sfss_cli_debug.py - Secure File Storage CLI with AES-256-GCM

import argparse, os, sys, json, struct, secrets
from getpass import getpass
from datetime import datetime
from hashlib import sha256

try:
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception as e:
    print("ERROR: missing cryptography or import failed:", e, file=sys.stderr)
    sys.exit(2)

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

def encrypt_file(inpath: str, outpath: str, password: bytes):
    print(f"[+] encrypting {inpath} -> {outpath}")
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
    print("[+] done")

def decrypt_file(inpath: str, outpath: str or None, password: bytes):
    print(f"[+] decrypting {inpath}")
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
    print("[+] decrypted to", out_final)
    print(" metadata:", json.dumps(meta, indent=2))

def parse_args():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encrypt"); e.add_argument("input"); e.add_argument("-o","--output")
    d = sub.add_parser("decrypt"); d.add_argument("input"); d.add_argument("-o","--output")
    return p.parse_args()

def main():
    args = parse_args()
    try:
        if args.cmd == "encrypt":
            if not os.path.isfile(args.input): raise FileNotFoundError("Input not found.")
            out = args.output or (args.input + ".enc")
            pwd = getpass("Password: ").encode("utf-8")
            if not pwd: raise ValueError("Empty password not allowed")
            encrypt_file(args.input, out, pwd)
        elif args.cmd == "decrypt":
            if not os.path.isfile(args.input): raise FileNotFoundError("Input not found.")
            pwd = getpass("Password: ").encode("utf-8")
            if not pwd: raise ValueError("Empty password not allowed")
            decrypt_file(args.input, args.output, pwd)
    except Exception as e:
        print("ERROR:", type(e).__name__, str(e), file=sys.stderr)
        sys.exit(3)

if __name__ == "__main__":
    main()
