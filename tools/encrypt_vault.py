#!/usr/bin/env python3
"""
Encrypts a private invitation JSON payload (layer 1: invitation + kids wishes + optional media;
layer 2: hidden destination reveal) into docs/vault.json using AES-256-GCM + PBKDF2-HMAC-SHA256.
Compatible 1:1 with the browser Web Crypto API in docs/app.js.
"""
import argparse
import base64
import json
import mimetypes
import os
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 200_000


def normalize_passcode(code: str) -> bytes:
    return code.strip().lower().encode("utf-8")


def encrypt_json(obj: dict, passcode: str) -> dict:
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = kdf.derive(normalize_passcode(passcode))
    plaintext = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)
    return {
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }


def inline_media(payload: dict, base_dir: Path) -> dict:
    """Optionally inline local media files referenced by mediaFile into data URLs before encrypting."""
    for card in payload.get("greetings", []):
        media_file = card.pop("mediaFile", None)
        if media_file:
            p = (base_dir / media_file).resolve()
            if p.exists() and p.is_file():
                mime, _ = mimetypes.guess_type(str(p))
                mime = mime or "application/octet-stream"
                raw = p.read_bytes()
                b64 = base64.b64encode(raw).decode("ascii")
                if mime.startswith("image/"):
                    kind = "image"
                elif mime.startswith("audio/"):
                    kind = "audio"
                elif mime.startswith("video/"):
                    kind = "video"
                else:
                    kind = "file"
                card["media"] = {
                    "kind": kind,
                    "mime": mime,
                    "dataUrl": f"data:{mime};base64,{b64}",
                }
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt private invitation vault.")
    parser.add_argument("--input", required=True, help="Path to local plaintext JSON config")
    parser.add_argument("--output", default="docs/vault.json", help="Output encrypted vault path")
    parser.add_argument("--code1", required=True, help="Layer 1 passcode (printed on card)")
    parser.add_argument("--code2", required=True, help="Layer 2 passcode (location reveal)")
    args = parser.parse_args()

    in_path = Path(args.input).resolve()
    data = json.loads(in_path.read_text(encoding="utf-8"))

    invitation = inline_media(data["invitation"], in_path.parent)
    secrets = data["secrets"]

    vault = {
        "v": 1,
        "invitation": encrypt_json(invitation, args.code1),
        "secrets": encrypt_json(secrets, args.code2),
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vault, indent=2), encoding="utf-8")
    print(f"Encrypted vault written to {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
