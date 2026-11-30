"""Central configuration settings for the Smart Lock Biometric Authentication System."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.getenv("SMARTLOCK_DATA_DIR", BASE_DIR / "data"))
DB_PATH = Path(os.getenv("SMARTLOCK_DB_PATH", DATA_DIR / "smartlock.db"))
SECRET_KEY_PATH = Path(os.getenv("SMARTLOCK_KEY_PATH", DATA_DIR / ".master.key"))


@dataclass
class SecurityThresholds:
    """Configurable biometric decision and anti-spoofing thresholds."""

    face_threshold: float = 0.72
    voice_threshold: float = 0.70
    anti_spoof_enabled: bool = True
    min_face_sharpness: float = 18.0
    min_voice_duration_s: float = 0.65
    two_factor_ttl_seconds: int = 90
    max_failed_attempts: int = 4
    lockout_seconds: int = 30
    unlock_duration_seconds: int = 6


@dataclass
class SystemConfig:
    """Application-level configuration."""

    app_name: str = "AegisLock IoT — Authentification Biométrique 2FA"
    version: str = "1.0.0"
    default_admin_username: str = os.getenv("SMARTLOCK_ADMIN_USER", "admin")
    default_admin_password: str = os.getenv("SMARTLOCK_ADMIN_PASS", "Admin@2026!")
    iot_webhook_url: str = os.getenv("SMARTLOCK_IOT_WEBHOOK", "")
    offline_mode_resilient: bool = True
    challenge_phrases: List[str] = field(
        default_factory=lambda: [
            "Sécurité embarquée validée",
            "Accès biométrique autorisé",
            "Ouverture porte intelligente",
            "Identité vocale confirmée",
            "Prototype IoT opérationnel",
            "Vérification double facteur",
        ]
    )


DEFAULT_THRESHOLDS = SecurityThresholds()
SYSTEM_CONFIG = SystemConfig()
