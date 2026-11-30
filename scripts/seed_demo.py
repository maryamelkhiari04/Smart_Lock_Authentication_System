"""Utility script to generate synthetic biometric test samples (PNG faces + WAV voices) and optionally seed demo users."""

from __future__ import annotations

import base64
import io
import math
import sys
import wave
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.access_control.auth_service import AccessControlService
from backend.communication.iot_hub import IoTHub
from backend.logging.audit import AuditLogger
from backend.storage.database import StorageRepository
from infrastructure.hardware.actuator import SmartLockActuator


def make_synthetic_face_b64(seed: int, variation: int = 0) -> str:
    """Create a structured 160x160 portrait image with deterministic facial geometry for testing."""
    rng = np.random.default_rng(seed * 100 + variation)
    img = Image.new("RGB", (160, 160), (35 + (seed * 17) % 40, 28 + (seed * 23) % 35, 32 + (seed * 13) % 45))
    draw = ImageDraw.Draw(img)

    skin = (195 + (seed * 9) % 35, 150 + (seed * 7) % 30, 125 + (seed * 5) % 25)
    dx = int(rng.integers(-3, 4))
    dy = int(rng.integers(-3, 4))

    # Head oval
    head_w = 78 + (seed % 14)
    head_h = 98 + (seed % 12)
    cx, cy = 80 + dx, 80 + dy
    draw.ellipse([cx - head_w // 2, cy - head_h // 2, cx + head_w // 2, cy + head_h // 2], fill=skin)

    # Hair band
    hair_color = (25 + (seed * 29) % 70, 20 + (seed * 19) % 50, 18 + (seed * 11) % 40)
    draw.chord([cx - head_w // 2, cy - head_h // 2 - 4, cx + head_w // 2, cy - 10], 180, 360, fill=hair_color)

    # Eyes
    eye_y = cy - 12 + (seed % 6)
    eye_sep = 16 + (seed % 7)
    eye_color = (20, 25, 35)
    draw.ellipse([cx - eye_sep - 6, eye_y - 4, cx - eye_sep + 6, eye_y + 4], fill=(240, 240, 240))
    draw.ellipse([cx + eye_sep - 6, eye_y - 4, cx + eye_sep + 6, eye_y + 4], fill=(240, 240, 240))
    draw.ellipse([cx - eye_sep - 3, eye_y - 3, cx - eye_sep + 3, eye_y + 3], fill=eye_color)
    draw.ellipse([cx + eye_sep - 3, eye_y - 3, cx + eye_sep + 3, eye_y + 3], fill=eye_color)

    # Eyebrows
    brow_offset = 9 + (seed % 4)
    draw.line([cx - eye_sep - 8, eye_y - brow_offset, cx - eye_sep + 8, eye_y - brow_offset - (seed % 3)], fill=hair_color, width=3)
    draw.line([cx + eye_sep - 8, eye_y - brow_offset - (seed % 3), cx + eye_sep + 8, eye_y - brow_offset], fill=hair_color, width=3)

    # Nose
    nose_len = 14 + (seed % 8)
    draw.polygon([(cx, eye_y + 6), (cx - 6, eye_y + 6 + nose_len), (cx + 6, eye_y + 6 + nose_len)], fill=(skin[0] - 25, skin[1] - 25, skin[2] - 22))

    # Mouth
    mouth_y = cy + 24 + (seed % 6)
    mouth_w = 14 + (seed % 9)
    draw.arc([cx - mouth_w, mouth_y - 5, cx + mouth_w, mouth_y + 7], 10, 170, fill=(130, 50, 55), width=3)

    # Subtle textured background pattern for realistic sharpness
    arr = np.asarray(img, dtype=np.int16)
    noise = rng.integers(-6, 7, size=arr.shape)
    arr = np.clip(arr + noise, 0, 255).astype(np.uint8)
    out = Image.fromarray(arr)
    buf = io.BytesIO()
    out.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def make_synthetic_voice_b64(fundamental_hz: float, formant_shift: float = 1.0, variation: int = 0) -> str:
    """Create a 1.3s harmonic speech-like WAV signal with syllable envelope for testing."""
    sr = 16000
    dur = 1.3
    t = np.linspace(0.0, dur, int(sr * dur), endpoint=False)

    f0 = fundamental_hz * (1.0 + 0.015 * np.sin(2.0 * math.pi * 2.5 * t + variation))
    phase = 2.0 * math.pi * np.cumsum(f0) / sr

    # Glottal harmonic series shaped by speaker-specific formant weights
    signal = np.zeros_like(t)
    for k in range(1, 12):
        freq_k = k * fundamental_hz
        f1 = 500.0 * formant_shift
        f2 = 1550.0 * formant_shift
        f3 = 2600.0 * formant_shift
        gain = (
            math.exp(-((freq_k - f1) / 220.0) ** 2) * 1.0
            + math.exp(-((freq_k - f2) / 300.0) ** 2) * 0.75
            + math.exp(-((freq_k - f3) / 420.0) ** 2) * 0.45
            + 0.12 / k
        )
        signal += gain * np.sin(k * phase + variation * 0.2 * k)

    # Syllable amplitude modulation (natural speech cadence)
    envelope = 0.25 + 0.75 * np.abs(np.sin(2.0 * math.pi * 2.2 * t + 0.3))
    envelope *= np.minimum(1.0, t / 0.08) * np.minimum(1.0, (dur - t) / 0.08)
    audio = signal * envelope
    peak = np.max(np.abs(audio)) or 1.0
    pcm = (np.clip(audio / peak * 0.8, -1.0, 1.0) * 32767.0).astype(np.int16)

    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm.tobytes())
    return base64.b64encode(buf.getvalue()).decode("ascii")


def seed_demo_users() -> None:
    repo = StorageRepository()
    iot_hub = IoTHub()
    actuator = SmartLockActuator()
    audit = AuditLogger(repo)
    service = AccessControlService(repo, actuator, audit, iot_hub)

    profiles = [
        ("mohammed_harrous", "Mohammed Harrous", "Integration & Architecture", "Chef de projet", 11, 125.0, 0.92),
        ("oussama_hammouch", "Oussama Hammouch", "IA & Biometrie", "Ingenieur IA", 47, 158.0, 1.12),
        ("hafsa_bejhe", "Hafsa Bejhe", "Embedded & Hardware", "Ingenieure Embarque", 83, 220.0, 1.32),
    ]

    for uid, name, dept, role, face_seed, f0, fshift in profiles:
        faces = [make_synthetic_face_b64(face_seed, v) for v in range(3)]
        voices = [make_synthetic_voice_b64(f0, fshift, v) for v in range(2)]
        service.enroll_user(
            user_id=uid,
            full_name=name,
            department=dept,
            role_label=role,
            email=f"{uid}@iot-smartlock.local",
            notes="Profil de demonstration genere pour tests 2FA (visage + voix).",
            face_images_b64=faces,
            voice_audios_b64=voices,
            admin_username="admin",
        )
        print(f"[OK] Utilisateur enrole : {name} ({uid})")


if __name__ == "__main__":
    seed_demo_users()
