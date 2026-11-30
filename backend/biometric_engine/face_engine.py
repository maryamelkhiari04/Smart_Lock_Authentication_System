"""Facial biometric embedding extraction and similarity matching."""

from __future__ import annotations

from typing import List, Sequence, Tuple

import numpy as np
from scipy.fft import dctn

from backend.pre_processing.signals import preprocess_face


def _l2_normalize(vec: np.ndarray) -> np.ndarray:
    norm = float(np.linalg.norm(vec))
    if norm < 1e-8:
        return vec.astype(np.float32)
    return (vec / norm).astype(np.float32)


def _hog_descriptor(gray: np.ndarray, grid: int = 4, bins: int = 9) -> np.ndarray:
    """Compute unsigned gradient orientation histograms over a 4x4 spatial grid."""
    gx = np.zeros_like(gray)
    gy = np.zeros_like(gray)
    gx[:, 1:-1] = gray[:, 2:] - gray[:, :-2]
    gy[1:-1, :] = gray[2:, :] - gray[:-2, :]

    mag = np.sqrt(gx * gx + gy * gy)
    ang = np.degrees(np.arctan2(gy, gx)) % 180.0

    h, w = gray.shape
    ch, cw = h // grid, w // grid
    feats = []
    bin_edges = np.linspace(0.0, 180.0, bins + 1)

    for r in range(grid):
        for c in range(grid):
            cell_mag = mag[r * ch : (r + 1) * ch, c * cw : (c + 1) * cw].ravel()
            cell_ang = ang[r * ch : (r + 1) * ch, c * cw : (c + 1) * cw].ravel()
            hist, _ = np.histogram(cell_ang, bins=bin_edges, weights=cell_mag)
            feats.append(hist)

    return _l2_normalize(np.concatenate(feats).astype(np.float32))


def _lbp_descriptor(gray: np.ndarray, grid: int = 2, bins: int = 16) -> np.ndarray:
    """Compute compact 8-neighbor Local Binary Pattern texture histograms."""
    center = gray[1:-1, 1:-1]
    offsets = [
        (-1, -1), (-1, 0), (-1, 1), (0, 1),
        (1, 1), (1, 0), (1, -1), (0, -1),
    ]
    h_in, w_in = center.shape
    code = np.zeros((h_in, w_in), dtype=np.uint8)
    for bit, (dy, dx) in enumerate(offsets):
        neighbor = gray[1 + dy : 1 + dy + h_in, 1 + dx : 1 + dx + w_in]
        code |= ((neighbor >= center).astype(np.uint8) << bit)

    quantized = (code // 16).astype(np.int32)
    ch, cw = h_in // grid, w_in // grid
    feats = []
    for r in range(grid):
        for c in range(grid):
            patch = quantized[r * ch : (r + 1) * ch, c * cw : (c + 1) * cw].ravel()
            hist = np.bincount(patch, minlength=bins)[:bins].astype(np.float32)
            feats.append(hist)
    return _l2_normalize(np.concatenate(feats))


def _dct_descriptor(gray: np.ndarray) -> np.ndarray:
    """Extract low-frequency 2D DCT facial structure coefficients (8x8 block minus DC)."""
    centered = gray - float(np.mean(gray))
    coeff = dctn(centered, type=2, norm="ortho")
    block = coeff[:8, :8].ravel()[1:]  # skip DC component [0,0]
    return _l2_normalize(block.astype(np.float32))


def _color_descriptor(rgb_norm: np.ndarray) -> np.ndarray:
    """Compute coarse 2x2 opponent-color & luminance distribution."""
    h, w, _ = rgb_norm.shape
    hh, hw = h // 2, w // 2
    r = rgb_norm[:, :, 0]
    g = rgb_norm[:, :, 1]
    b = rgb_norm[:, :, 2]
    rg = r - g
    yb = 0.5 * (r + g) - b
    lum = 0.299 * r + 0.587 * g + 0.114 * b

    feats = []
    for row in range(2):
        for col in range(2):
            ys = slice(row * hh, (row + 1) * hh)
            xs = slice(col * hw, (col + 1) * hw)
            for ch in (rg, yb, lum):
                patch = ch[ys, xs]
                feats.extend([float(np.mean(patch)), float(np.std(patch))])
    return _l2_normalize(np.asarray(feats, dtype=np.float32))


def extract_face_embedding(rgb: np.ndarray) -> List[float]:
    """Return a 295-dimensional L2-normalized facial embedding."""
    gray, rgb_norm = preprocess_face(rgb, target_size=64)
    hog = _hog_descriptor(gray) * 0.45
    lbp = _lbp_descriptor(gray) * 0.25
    dct = _dct_descriptor(gray) * 0.20
    col = _color_descriptor(rgb_norm) * 0.10
    combined = _l2_normalize(np.concatenate([hog, lbp, dct, col]))
    return [round(float(v), 7) for v in combined]


def average_embeddings(embeddings: Sequence[Sequence[float]]) -> List[float]:
    """Compute the L2-normalized centroid of multiple enrollment embeddings."""
    mat = np.asarray(embeddings, dtype=np.float32)
    mean_vec = _l2_normalize(np.mean(mat, axis=0))
    return [round(float(v), 7) for v in mean_vec]


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Return cosine similarity clamped to [0.0, 1.0]."""
    a = np.asarray(vec_a, dtype=np.float32)
    b = np.asarray(vec_b, dtype=np.float32)
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom < 1e-8:
        return 0.0
    score = float(np.dot(a, b) / denom)
    return round(max(0.0, min(1.0, score)), 4)


def identify_best_match(
    probe: Sequence[float],
    gallery: Sequence[dict],
) -> Tuple[dict | None, float]:
    """Find the closest enrolled user in 1:N mode and return (candidate, score)."""
    best_item = None
    best_score = -1.0
    for item in gallery:
        score = cosine_similarity(probe, item["embedding"])
        if score > best_score:
            best_score = score
            best_item = item
    if best_item is None:
        return None, 0.0
    return best_item, best_score
