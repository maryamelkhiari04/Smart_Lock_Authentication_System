"""End-to-end unit and HTTP integration tests for Smart Lock 2FA Biometric System."""

from __future__ import annotations

import base64
import io
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import requests
import uvicorn
from PIL import Image

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.main import create_app
from backend.storage.crypto import TemplateCipher, hash_password, verify_password
from scripts.seed_demo import make_synthetic_face_b64, make_synthetic_voice_b64


class SmartLockSystemTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_smartlock.db"
        self.key_path = Path(self.tmp.name) / ".test_master.key"
        self.app = create_app(db_path=self.db_path, key_path=self.key_path)

        # Start ephemeral uvicorn server on an available port
        config = uvicorn.Config(self.app, host="127.0.0.1", port=0, log_level="warning")
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()

        # Wait until bound socket port is ready
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if self.server.started and self.server.servers:
                break
            time.sleep(0.05)
        port = self.server.servers[0].sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{port}"

    def tearDown(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=3.0)
        self.tmp.cleanup()

    def _admin_token(self) -> str:
        resp = requests.post(
            f"{self.base_url}/api/admin/login",
            json={"username": "admin", "password": os.getenv("SMARTLOCK_ADMIN_PASS", "Admin@2026!")},
            timeout=5,
        )
        self.assertEqual(resp.status_code, 200)
        return resp.json()["token"]

    def test_crypto_and_encrypted_templates_at_rest(self) -> None:
        digest = hash_password("Secret#2026")
        self.assertTrue(verify_password("Secret#2026", digest))
        self.assertFalse(verify_password("WrongPass", digest))

        cipher = TemplateCipher(self.key_path)
        vec = [0.1234, -0.5678, 0.9101]
        token = cipher.encrypt_vector(vec)
        self.assertNotIn("0.1234", token)
        recovered = cipher.decrypt_vector(token)
        self.assertAlmostEqual(recovered[0], 0.1234, places=4)
        self.assertAlmostEqual(recovered[1], -0.5678, places=4)

    def test_admin_auth_and_enrollment_flow(self) -> None:
        # Unauthenticated access must fail
        unauth = requests.get(f"{self.base_url}/api/admin/users", timeout=5)
        self.assertEqual(unauth.status_code, 401)

        token = self._admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        # Enroll user with face + voice
        faces = [make_synthetic_face_b64(15, v) for v in range(3)]
        voices = [make_synthetic_voice_b64(130.0, 0.95, v) for v in range(2)]
        enroll = requests.post(
            f"{self.base_url}/api/admin/users",
            headers=headers,
            json={
                "user_id": "alice_test",
                "full_name": "Alice Test",
                "department": "IoT Lab",
                "role_label": "Chercheuse",
                "email": "alice@iot.local",
                "notes": "Profil test unitaire",
                "face_images_b64": faces,
                "voice_audios_b64": voices,
            },
            timeout=10,
        )
        self.assertEqual(enroll.status_code, 201)
        user_data = enroll.json()["user"]
        self.assertTrue(user_data["ready_for_2fa"])
        self.assertTrue(user_data["templates"]["face"]["encrypted_at_rest"])

        # Verify SQLite does not store plaintext vector floats
        conn = sqlite3.connect(str(self.db_path))
        raw_enc = conn.execute("SELECT encrypted_vector FROM biometric_templates WHERE user_id='alice_test'").fetchone()[0]
        conn.close()
        self.assertNotIn("[", raw_enc)

        # Detail endpoint
        detail = requests.get(f"{self.base_url}/api/admin/users/alice_test", headers=headers, timeout=5)
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["user"]["full_name"], "Alice Test")

    def test_strict_2fa_face_alone_never_unlocks_and_voice_completes_unlock(self) -> None:
        token = self._admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        # Enroll two distinct users
        requests.post(
            f"{self.base_url}/api/admin/users",
            headers=headers,
            json={
                "user_id": "user_a",
                "full_name": "Mohammed Harrous",
                "face_images_b64": [make_synthetic_face_b64(11, v) for v in range(3)],
                "voice_audios_b64": [make_synthetic_voice_b64(122.0, 0.90, v) for v in range(2)],
            },
            timeout=10,
        )
        requests.post(
            f"{self.base_url}/api/admin/users",
            headers=headers,
            json={
                "user_id": "user_b",
                "full_name": "Hafsa Bejhe",
                "face_images_b64": [make_synthetic_face_b64(83, v) for v in range(3)],
                "voice_audios_b64": [make_synthetic_voice_b64(235.0, 1.38, v) for v in range(2)],
            },
            timeout=10,
        )

        # Step 1: Face auth for user_a -> accepted for Factor 1, BUT door MUST remain locked
        face_res = requests.post(
            f"{self.base_url}/api/auth/face",
            json={"image_b64": make_synthetic_face_b64(11, 5)},
            timeout=5,
        ).json()
        self.assertTrue(face_res["accepted"])
        self.assertFalse(face_res["door_unlocked"])
        self.assertEqual(face_res["stage"], "AWAITING_VOICE_2FA")
        self.assertEqual(face_res["user_id"], "user_a")

        status_mid = requests.get(f"{self.base_url}/api/terminal/status", timeout=5).json()
        self.assertTrue(status_mid["actuator"]["locked"])

        # Step 2 (impostor voice from user_b) -> MUST deny and keep door locked
        bad_voice = requests.post(
            f"{self.base_url}/api/auth/voice",
            json={
                "challenge_token": face_res["challenge_token"],
                "audio_b64": make_synthetic_voice_b64(235.0, 1.38, 4),
            },
            timeout=5,
        ).json()
        self.assertFalse(bad_voice["accepted"])
        self.assertFalse(bad_voice["door_unlocked"])

        # Re-run Step 1 + matching Step 2 voice for user_a -> UNLOCKS door
        face_res2 = requests.post(
            f"{self.base_url}/api/auth/face",
            json={"image_b64": make_synthetic_face_b64(11, 6)},
            timeout=5,
        ).json()
        good_voice = requests.post(
            f"{self.base_url}/api/auth/voice",
            json={
                "challenge_token": face_res2["challenge_token"],
                "audio_b64": make_synthetic_voice_b64(122.0, 0.90, 6),
            },
            timeout=5,
        ).json()
        self.assertTrue(good_voice["accepted"])
        self.assertTrue(good_voice["door_unlocked"])
        self.assertEqual(good_voice["stage"], "DOOR_UNLOCKED")
        self.assertLess(good_voice["latency_ms"], 2000.0)

    def test_anti_spoofing_rejects_flat_image(self) -> None:
        token = self._admin_token()
        requests.post(
            f"{self.base_url}/api/admin/users",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "user_id": "user_x",
                "full_name": "Oussama Hammouch",
                "face_images_b64": [make_synthetic_face_b64(47, v) for v in range(2)],
                "voice_audios_b64": [make_synthetic_voice_b64(158.0, 1.12, v) for v in range(2)],
            },
            timeout=10,
        )

        blank = Image.new("RGB", (160, 160), (120, 120, 120))
        buf = io.BytesIO()
        blank.save(buf, format="PNG")
        blank_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

        res = requests.post(
            f"{self.base_url}/api/auth/face",
            json={"image_b64": blank_b64},
            timeout=5,
        ).json()
        self.assertFalse(res["accepted"])
        self.assertEqual(res["stage"], "SPOOF_REJECTED")

    def test_frontend_served_at_root(self) -> None:
        resp = requests.get(f"{self.base_url}/", timeout=5)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("AegisLock IoT", resp.text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
