"""Lightweight anti-spoofing checks for face liveness and voice replay resistance (UC7)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import numpy as np
from PIL import Image
from scipy import ndimage


@dataclass
class SpoofCheckResult:
    passed: bool
    reason: str
    metrics: dict


def check_face_liveness(
    rgb: np.ndarray,
    min_sharpness: float = 18.0,
    second_rgb: Optional[np.ndarray] = None,
) -> SpoofCheckResult:
    """Detect blurred photos, flat/blank frames, and optional static-photo replays."""
    pil_gray = Image.fromarray(rgb).resize((128, 128), Image.Resampling.BILINEAR).convert("L")
    gray = np.asarray(pil_gray, dtype=np.float32)

    contrast = float(np.std(gray))
    lap = ndimage.laplace(gray)
    sharpness = float(np.var(lap))

    if contrast < 10.0:
        return SpoofCheckResult(
            passed=False,
            reason="Image trop uniforme ou cachee (contraste insuffisant).",
            metrics={"contrast": round(contrast, 2), "sharpness": round(sharpness, 2)},
        )

    if sharpness < min_sharpness:
        return SpoofCheckResult(
            passed=False,
            reason="Protection anti-spoofing : image trop floue ou photo de mauvaise qualite.",
            metrics={"contrast": round(contrast, 2), "sharpness": round(sharpness, 2)},
        )

    motion_delta: Optional[float] = None
    if second_rgb is not None:
        gray2 = np.asarray(
            Image.fromarray(second_rgb).resize((128, 128), Image.Resampling.BILINEAR).convert("L"),
            dtype=np.float32,
        )
        motion_delta = float(np.mean(np.abs(gray - gray2)))
        if motion_delta < 0.35:
            return SpoofCheckResult(
                passed=False,
                reason="Protection anti-spoofing : aucun micro-mouvement detecte (image figee).",
                metrics={
                    "contrast": round(contrast, 2),
                    "sharpness": round(sharpness, 2),
                    "motion_delta": round(motion_delta, 3),
                },
            )

    return SpoofCheckResult(
        passed=True,
        reason="Controle de vivacite faciale valide.",
        metrics={
            "contrast": round(contrast, 2),
            "sharpness": round(sharpness, 2),
            "motion_delta": round(motion_delta, 3) if motion_delta is not None else None,
        },
    )


def check_voice_liveness(
    samples: np.ndarray,
    sample_rate: int,
    active_duration: float,
    min_duration_s: float = 0.65,
) -> SpoofCheckResult:
    """Verify sufficient speech duration, dynamic amplitude modulation, and low clipping."""
    if active_duration < min_duration_s:
        return SpoofCheckResult(
            passed=False,
            reason=f"Signal vocal trop court ({active_duration:.2f}s < {min_duration_s:.2f}s).",
            metrics={"active_duration": round(active_duration, 2)},
        )

    clipping_ratio = float(np.mean(np.abs(samples) > 0.985))
    if clipping_ratio > 0.25:
        return SpoofCheckResult(
            passed=False,
            reason="Signal vocal sature ou artificiellement amplifie (replay suspect).",
            metrics={"clipping_ratio": round(clipping_ratio, 3)},
        )

    frame_len = max(1, int(0.03 * sample_rate))
    n_frames = len(samples) // frame_len
    if n_frames >= 3:
        frames = samples[: n_frames * frame_len].reshape(n_frames, frame_len)
        env = np.sqrt(np.mean(frames * frames, axis=1))
        mean_env = float(np.mean(env))
        mod_index = float(np.std(env) / mean_env) if mean_env > 1e-6 else 0.0
    else:
        mod_index = 0.0

    if mod_index < 0.05:
        return SpoofCheckResult(
            passed=False,
            reason="Protection anti-spoofing : enveloppe vocale plate (signal non naturel).",
            metrics={"modulation_index": round(mod_index, 3), "active_duration": round(active_duration, 2)},
        )

    return SpoofCheckResult(
        passed=True,
        reason="Controle anti-replay vocal valide.",
        metrics={
            "active_duration": round(active_duration, 2),
            "modulation_index": round(mod_index, 3),
            "clipping_ratio": round(clipping_ratio, 3),
        },
    )
