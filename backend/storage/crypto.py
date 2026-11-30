"""Cryptographic helpers for password hashing and encrypted biometric template storage (NF04)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import List


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Return salted PBKDF2-HMAC-SHA256 password digest formatted as salt$hash."""
    actual_salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt, 200_000)
    return f"{base64.b64encode(actual_salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 digest in constant time."""
    try:
        salt_b64, digest_b64 = stored_hash.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return hmac.compare_digest(actual, expected)


class TemplateCipher:
    """Authenticated stream cipher (SHA256-CTR + HMAC-SHA256) for biometric templates."""

    def __init__(self, key_path: Path) -> None:
        self._key_path = key_path
        self._master_key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        env_key = os.getenv("SMARTLOCK_MASTER_KEY")
        if env_key:
            return hashlib.sha256(env_key.encode("utf-8")).digest()

        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        if self._key_path.exists():
            raw = self._key_path.read_bytes().strip()
            if len(raw) >= 32:
                return hashlib.sha256(raw).digest()

        key = secrets.token_bytes(32)
        self._key_path.write_bytes(base64.b64encode(key))
        try:
            os.chmod(self._key_path, 0o600)
        except OSError:
            pass
        return key

    def _derive_keys(self, nonce: bytes) -> tuple[bytes, bytes]:
        enc_key = hmac.new(self._master_key, b"enc|" + nonce, hashlib.sha256).digest()
        mac_key = hmac.new(self._master_key, b"mac|" + nonce, hashlib.sha256).digest()
        return enc_key, mac_key

    @staticmethod
    def _keystream(enc_key: bytes, length: int) -> bytes:
        blocks = []
        counter = 0
        while sum(len(b) for b in blocks) < length:
            blocks.append(
                hashlib.sha256(enc_key + counter.to_bytes(4, "big")).digest()
            )
            counter += 1
        return b"".join(blocks)[:length]

    def encrypt_vector(self, vector: List[float]) -> str:
        """Encrypt a biometric embedding vector and return a base64 token."""
        plaintext = json.dumps([round(float(x), 7) for x in vector]).encode("utf-8")
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = self._derive_keys(nonce)
        stream = self._keystream(enc_key, len(plaintext))
        ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        blob = nonce + tag + ciphertext
        return base64.b64encode(blob).decode("ascii")

    def decrypt_vector(self, token: str) -> List[float]:
        """Authenticate and decrypt a biometric embedding token."""
        blob = base64.b64decode(token.encode("ascii"))
        if len(blob) < 48:
            raise ValueError("Template chiffre invalide ou corrompu")
        nonce = blob[:16]
        tag = blob[16:48]
        ciphertext = blob[48:]
        enc_key, mac_key = self._derive_keys(nonce)
        expected_tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Integrite du template biometrique compromise")
        stream = self._keystream(enc_key, len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return [float(v) for v in json.loads(plaintext.decode("utf-8"))]

    def fingerprint(self, token: str) -> str:
        """Return a short non-reversible SHA-256 preview hash for audit/display."""
        return hashlib.sha256(token.encode("ascii")).hexdigest()[:16]
