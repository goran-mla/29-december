#!/usr/bin/env python3
"""
v2 Encryptor for the private invitation site.
- Encrypts text/manifests into docs/vault.json (AES-256-GCM + PBKDF2-HMAC-SHA256, 200k iter).
- Encrypts any referenced local media files (images, audio, video) into lazy-loaded
  raw binary blobs at docs/media/<id>.enc ([12-byte IV || AES-256-GCM ciphertext])
  using a random 256-bit mediaKey stored inside the encrypted Layer-1 payload.
"""
import argparse
import base64
import json
import mimetypes
import os
import re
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


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "-", text.lower()).strip("-") or "item"


def encrypt_media_file(
    file_path: Path,
    media_id: str,
    media_key: bytes,
    media_out_dir: Path,
) -> dict:
    mime, _ = mimetypes.guess_type(str(file_path))
    mime = mime or "application/octet-stream"
    if mime.startswith("image/"):
        kind = "image"
    elif mime.startswith("audio/"):
        kind = "audio"
    elif mime.startswith("video/"):
        kind = "video"
    else:
        kind = "file"

    raw = file_path.read_bytes()
    iv = os.urandom(12)
    ct = AESGCM(media_key).encrypt(iv, raw, None)

    media_out_dir.mkdir(parents=True, exist_ok=True)
    enc_name = f"{slugify(media_id)}.enc"
    (media_out_dir / enc_name).write_bytes(iv + ct)

    return {
        "id": slugify(media_id),
        "kind": kind,
        "mime": mime,
        "path": f"media/{enc_name}",
        "bytes": len(raw),
    }


def process_media_refs(invitation: dict, base_dir: Path, media_key: bytes, media_out_dir: Path) -> None:
    def maybe_encrypt(holder: dict, prefix: str) -> None:
        media_file = holder.pop("mediaFile", None)
        if not media_file:
            return
        p = (base_dir / media_file).resolve()
        if p.exists() and p.is_file():
            holder["media"] = encrypt_media_file(p, prefix, media_key, media_out_dir)

    if isinstance(invitation.get("hero"), dict):
        maybe_encrypt(invitation["hero"], "h-1")

    welcome_audio_file = invitation.pop("welcomeAudioFile", None)
    if welcome_audio_file:
        p = (base_dir / welcome_audio_file).resolve()
        if p.exists() and p.is_file():
            invitation["welcomeAudio"] = encrypt_media_file(p, "w-audio", media_key, media_out_dir)

    for idx, g in enumerate(invitation.get("greetings", [])):
        maybe_encrypt(g, f"g-{idx + 1}")

    year37 = invitation.get("year37")
    if isinstance(year37, dict):
        entries = year37.get("items") if isinstance(year37.get("items"), list) else year37.get("months", [])
        for idx, m in enumerate(entries):
            maybe_encrypt(m, f"y-{idx + 1:02d}")

    for idx, f in enumerate(invitation.get("familyPhotos", [])):
        maybe_encrypt(f, f"f-{idx + 1}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt private invitation vault (v2).")
    parser.add_argument("--input", required=True, help="Path to local plaintext JSON config")
    parser.add_argument("--output", default="docs/vault.json", help="Output encrypted vault path")
    parser.add_argument("--code1", required=True, help="Layer 1 access passcode")
    parser.add_argument("--code2", required=True, help="Host override passcode")
    args = parser.parse_args()

    in_path = Path(args.input).resolve()
    out_path = Path(args.output).resolve()
    media_out_dir = out_path.parent / "media"

    data = json.loads(in_path.read_text(encoding="utf-8"))
    invitation = data["invitation"]

    if invitation.get("mediaKey"):
        media_key = base64.b64decode(invitation["mediaKey"])
    else:
        media_key = os.urandom(32)
        invitation["mediaKey"] = base64.b64encode(media_key).decode("ascii")

    process_media_refs(invitation, in_path.parent, media_key, media_out_dir)

    host_payload = data.get("host", {"ok": True})

    vault = {
        "v": 2,
        "invitation": encrypt_json(invitation, args.code1),
        "host": encrypt_json(host_payload, args.code2),
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vault, indent=2), encoding="utf-8")
    print(f"Encrypted v2 vault written to {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
