"""Biometric pre-processing: face ROI cropping/normalization and audio VAD/filtering."""

from __future__ import annotations

from typing import Tuple

import numpy as np
from PIL import Image
from scipy import signal


def _detect_face_bbox(rgb: np.ndarray) -> Tuple[int, int, int, int]:
    """Heuristic face-region locator combining skin-tone/foreground saliency and portrait prior."""
    h, w, _ = rgb.shape
    r = rgb[:, :, 0].astype(np.float32)
    g = rgb[:, :, 1].astype(np.float32)
    b = rgb[:, :, 2].astype(np.float32)

    skin_mask = (
        (r > 60)
        & (g > 35)
        & (b > 20)
        & ((r - g) > 8)
        & (r > b)
        & (np.abs(r - g) < 110)
    )
    yy, xx = np.mgrid[0:h, 0:w]
    center_prior = (
        (np.abs(xx - w * 0.5) < w * 0.36)
        & (np.abs(yy - h * 0.48) < h * 0.42)
    )
    mask = skin_mask & center_prior

    if np.sum(mask) > (h * w * 0.03):
        ys, xs = np.where(mask)
        y1, y2 = int(np.percentile(ys, 5)), int(np.percentile(ys, 95))
        x1, x2 = int(np.percentile(xs, 5)), int(np.percentile(xs, 95))
        bw = max(32, x2 - x1)
        bh = max(32, y2 - y1)
        if bw >= w * 0.14 and bh >= h * 0.16:
            pad_x = int(bw * 0.12)
            pad_y = int(bh * 0.15)
            return (
                max(0, x1 - pad_x),
                max(0, y1 - pad_y),
                min(w, x2 + pad_x),
                min(h, y2 + pad_y),
            )

    side = int(min(h, w) * 0.68)
    cx, cy = w // 2, int(h * 0.48)
    x1 = max(0, cx - side // 2)
    y1 = max(0, cy - side // 2)
    return x1, y1, min(w, x1 + side), min(h, y1 + side)


def preprocess_face(rgb: np.ndarray, target_size: int = 64) -> Tuple[np.ndarray, np.ndarray]:
    """Extract normalized 64x64 grayscale float [0,1] and RGB float [0,1] face patches."""
    x1, y1, x2, y2 = _detect_face_bbox(rgb)
    crop = rgb[y1:y2, x1:x2]
    if crop.size == 0:
        crop = rgb

    pil_rgb = Image.fromarray(crop).resize((target_size, target_size), Image.Resampling.BILINEAR)
    rgb_norm = np.asarray(pil_rgb, dtype=np.float32) / 255.0

    gray = np.asarray(pil_rgb.convert("L"), dtype=np.float32) / 255.0
    p2, p98 = np.percentile(gray, (2, 98))
    if p98 - p2 > 1e-4:
        gray = np.clip((gray - p2) / (p98 - p2), 0.0, 1.0)
    return gray, rgb_norm


def preprocess_audio(
    samples: np.ndarray,
    sample_rate: int,
    target_rate: int = 16000,
) -> Tuple[np.ndarray, int, float]:
    """Resample to 16kHz, remove DC offset, trim silence (VAD), and apply pre-emphasis."""
    if sample_rate != target_rate:
        new_len = max(1, int(round(len(samples) * target_rate / sample_rate)))
        samples = signal.resample(samples, new_len).astype(np.float32)
        sample_rate = target_rate

    samples = samples - float(np.mean(samples))
    peak = float(np.max(np.abs(samples))) if samples.size else 0.0
    if peak > 1e-6:
        samples = samples / peak

    frame_len = int(0.025 * sample_rate)
    hop = int(0.010 * sample_rate)
    if len(samples) > frame_len:
        energies = []
        for start in range(0, len(samples) - frame_len + 1, hop):
            frame = samples[start : start + frame_len]
            energies.append(float(np.sqrt(np.mean(frame * frame))))
        energies_arr = np.asarray(energies, dtype=np.float32)
        threshold = max(0.02, float(np.percentile(energies_arr, 35)) * 1.4)
        active = np.where(energies_arr >= threshold)[0]
        if len(active) > 0:
            start_idx = max(0, int(active[0]) * hop - hop * 2)
            end_idx = min(len(samples), int(active[-1]) * hop + frame_len + hop * 2)
            trimmed = samples[start_idx:end_idx]
            if len(trimmed) >= int(0.25 * sample_rate):
                samples = trimmed

    active_duration = len(samples) / float(sample_rate)

    emphasized = np.append(samples[0], samples[1:] - 0.97 * samples[:-1]).astype(np.float32)
    rms = float(np.sqrt(np.mean(emphasized * emphasized))) if emphasized.size else 0.0
    if rms > 1e-6:
        emphasized = emphasized / (rms * 5.0)
        emphasized = np.clip(emphasized, -1.0, 1.0)

    return emphasized, sample_rate, active_duration
