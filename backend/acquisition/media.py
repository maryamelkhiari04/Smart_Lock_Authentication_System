"""Biometric media acquisition: decodes Base64 images and WAV/PCM audio into numpy arrays."""

from __future__ import annotations

import base64
import io
import wave
from typing import Tuple

import numpy as np
from PIL import Image, ImageOps


class MediaAcquisitionError(ValueError):
    """Raised when incoming camera or microphone payload cannot be decoded."""


def _strip_data_uri(payload: str) -> bytes:
    if not payload or not isinstance(payload, str):
        raise MediaAcquisitionError("Donnee biometrique vide ou invalide.")
    raw = payload.strip()
    if "," in raw and raw.startswith("data:"):
        raw = raw.split(",", 1)[1]
    try:
        return base64.b64decode(raw, validate=False)
    except Exception as exc:
        raise MediaAcquisitionError(f"Decodage Base64 impossible: {exc}") from exc


def decode_image_b64(image_b64: str) -> np.ndarray:
    """Decode a Base64 PNG/JPEG/WebP image into an RGB uint8 numpy array (H, W, 3)."""
    data = _strip_data_uri(image_b64)
    try:
        with Image.open(io.BytesIO(data)) as img:
            img = ImageOps.exif_transpose(img).convert("RGB")
            arr = np.asarray(img, dtype=np.uint8)
    except Exception as exc:
        raise MediaAcquisitionError(f"Image faciale illisible: {exc}") from exc

    if arr.ndim != 3 or arr.shape[0] < 32 or arr.shape[1] < 32:
        raise MediaAcquisitionError("Resolution d'image insuffisante (minimum 32x32 px).")
    return arr


def decode_wav_b64(audio_b64: str) -> Tuple[np.ndarray, int]:
    """Decode a Base64 WAV file into a mono float32 waveform in [-1.0, 1.0] and sample rate."""
    data = _strip_data_uri(audio_b64)
    try:
        with wave.open(io.BytesIO(data), "rb") as wf:
            n_channels = wf.getnchannels()
            sample_width = wf.getsampwidth()
            sample_rate = wf.getframerate()
            n_frames = wf.getnframes()
            raw_frames = wf.readframes(n_frames)
    except Exception as exc:
        raise MediaAcquisitionError(f"Flux audio WAV invalide: {exc}") from exc

    if n_frames == 0 or sample_rate <= 0:
        raise MediaAcquisitionError("Enregistrement vocal vide.")

    if sample_width == 1:
        samples = (np.frombuffer(raw_frames, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
    elif sample_width == 2:
        samples = np.frombuffer(raw_frames, dtype=np.int16).astype(np.float32) / 32768.0
    elif sample_width == 4:
        samples = np.frombuffer(raw_frames, dtype=np.int32).astype(np.float32) / 2147483648.0
    else:
        raise MediaAcquisitionError(f"Format PCM non supporte ({sample_width * 8} bits).")

    if n_channels > 1:
        samples = samples.reshape(-1, n_channels).mean(axis=1)

    return np.clip(samples, -1.0, 1.0), int(sample_rate)
