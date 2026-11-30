"""Voice biometric embedding extraction (MFCC + Spectral + Delta) and verification."""

from __future__ import annotations

from typing import List, Sequence, Tuple

import numpy as np
from scipy.fft import dct, rfft

from backend.biometric_engine.face_engine import cosine_similarity
from backend.pre_processing.signals import preprocess_audio


def _hz_to_mel(hz: float) -> float:
    return 2595.0 * np.log10(1.0 + hz / 700.0)


def _mel_to_hz(mel: float) -> float:
    return 700.0 * (10.0 ** (mel / 2595.0) - 1.0)


def _mel_filterbank(sample_rate: int, n_fft: int = 512, n_mels: int = 32) -> np.ndarray:
    low_mel = _hz_to_mel(80.0)
    high_mel = _hz_to_mel(min(7600.0, sample_rate / 2.0 - 50.0))
    mel_points = np.linspace(low_mel, high_mel, n_mels + 2)
    hz_points = np.array([_mel_to_hz(m) for m in mel_points])
    bins = np.floor((n_fft + 1) * hz_points / sample_rate).astype(int)

    fbank = np.zeros((n_mels, n_fft // 2 + 1), dtype=np.float32)
    for m in range(1, n_mels + 1):
        left, center, right = bins[m - 1], bins[m], bins[m + 1]
        if center > left:
            for k in range(left, center):
                fbank[m - 1, k] = (k - left) / (center - left)
        if right > center:
            for k in range(center, right):
                fbank[m - 1, k] = (right - k) / (right - center)
    return fbank


def _l2_normalize(vec: np.ndarray) -> np.ndarray:
    norm = float(np.linalg.norm(vec))
    if norm < 1e-8:
        return vec.astype(np.float32)
    return (vec / norm).astype(np.float32)


def extract_voice_embedding(samples: np.ndarray, sample_rate: int) -> Tuple[List[float], float]:
    """Extract a speaker embedding from WAV audio and return (embedding, active_duration_s)."""
    emphasized, sr, active_duration = preprocess_audio(samples, sample_rate, target_rate=16000)

    n_fft = 512
    win_len = 400  # 25ms
    hop_len = 160  # 10ms

    if len(emphasized) < win_len:
        emphasized = np.pad(emphasized, (0, win_len - len(emphasized)))

    window = np.hanning(win_len).astype(np.float32)
    frames = []
    for start in range(0, len(emphasized) - win_len + 1, hop_len):
        frames.append(emphasized[start : start + win_len] * window)
    frame_mat = np.stack(frames, axis=0)

    mag_spec = np.abs(rfft(frame_mat, n=n_fft, axis=1)).astype(np.float32)
    pow_spec = (mag_spec ** 2) / n_fft

    fbank = _mel_filterbank(sr, n_fft=n_fft, n_mels=32)
    mel_energy = np.dot(pow_spec, fbank.T)
    log_mel = np.log(np.maximum(mel_energy, 1e-8))

    # 20 MFCCs (skipping c0 energy coefficient for volume invariance)
    mfcc = dct(log_mel, type=2, axis=1, norm="ortho")[:, 1:21]
    # Cepstral mean subtraction reduces microphone channel bias
    mfcc_norm = mfcc - np.mean(mfcc, axis=0, keepdims=True)
    mfcc_raw_mean = np.mean(mfcc, axis=0)
    mfcc_std = np.std(mfcc_norm, axis=0)

    # Delta MFCCs
    if mfcc.shape[0] >= 3:
        delta = np.diff(mfcc, axis=0)
        delta_mean = np.mean(delta, axis=0)
        delta_std = np.std(delta, axis=0)
    else:
        delta_mean = np.zeros(20, dtype=np.float32)
        delta_std = np.zeros(20, dtype=np.float32)

    # Spectral descriptors (centroid, bandwidth, rolloff, ZCR)
    freqs = np.linspace(0.0, sr / 2.0, mag_spec.shape[1], dtype=np.float32)
    spec_sum = np.sum(mag_spec, axis=1) + 1e-8
    centroid = np.sum(mag_spec * freqs[None, :], axis=1) / spec_sum / (sr / 2.0)
    bandwidth = np.sqrt(
        np.sum(mag_spec * ((freqs[None, :] / (sr / 2.0) - centroid[:, None]) ** 2), axis=1) / spec_sum
    )
    cum_energy = np.cumsum(pow_spec, axis=1)
    total_energy = cum_energy[:, -1:] + 1e-8
    rolloff_idx = np.argmax(cum_energy >= 0.85 * total_energy, axis=1)
    rolloff = rolloff_idx.astype(np.float32) / mag_spec.shape[1]
    zcr = np.mean(np.abs(np.diff(np.signbit(frame_mat), axis=1)), axis=1).astype(np.float32)

    spectral_feats = np.array(
        [
            float(np.mean(centroid)),
            float(np.std(centroid)),
            float(np.mean(bandwidth)),
            float(np.std(bandwidth)),
            float(np.mean(rolloff)),
            float(np.std(rolloff)),
            float(np.mean(zcr)),
            float(np.std(zcr)),
        ],
        dtype=np.float32,
    )

    vec = np.concatenate(
        [
            _l2_normalize(mfcc_raw_mean) * 0.50,
            _l2_normalize(mfcc_std) * 0.20,
            _l2_normalize(delta_mean) * 0.10,
            _l2_normalize(delta_std) * 0.10,
            _l2_normalize(spectral_feats) * 0.10,
        ]
    )
    vec = _l2_normalize(vec)
    return [round(float(v), 7) for v in vec], round(active_duration, 3)


def verify_voice_1_to_1(
    probe: Sequence[float],
    reference: Sequence[float],
) -> float:
    """Compute 1:1 cosine similarity between probe voice embedding and user's stored voice template."""
    return cosine_similarity(probe, reference)
