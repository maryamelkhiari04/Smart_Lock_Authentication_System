"""Hardware and simulated actuator driver (Relay / Smart Lock / LED / Buzzer)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional


@dataclass
class ActuatorState:
    """Represents the physical or simulated state of the IoT door lock."""

    locked: bool = True
    relay_active: bool = False
    led_color: str = "cerulean"  # cerulean (idle), emerald (unlocked), sceptre (denied), amber (step1)
    buzzer_state: str = "silent"  # silent, chime_ok, alert_deny
    last_actor: Optional[str] = None
    last_reason: str = "Système initialisé en mode verrouillé"
    updated_at: str = ""
    auto_relock_at: Optional[float] = None


class SmartLockActuator:
    """Controls the door lock relay, status LED, and buzzer with auto-relock."""

    def __init__(
        self,
        on_state_change: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._relock_timer: Optional[threading.Timer] = None
        self._on_state_change = on_state_change
        self._state = ActuatorState(
            updated_at=datetime.now(timezone.utc).isoformat()
        )

    def get_state(self) -> Dict[str, Any]:
        """Return a thread-safe snapshot of the current actuator state."""
        with self._lock:
            payload = asdict(self._state)
            if self._state.auto_relock_at and not self._state.locked:
                payload["remaining_unlock_seconds"] = max(
                    0.0, round(self._state.auto_relock_at - time.time(), 1)
                )
            else:
                payload["remaining_unlock_seconds"] = 0.0
            return payload

    def unlock(self, actor: str, duration_seconds: int = 6, reason: str = "2FA biométrique validée") -> Dict[str, Any]:
        """Activate relay to unlock the door, then schedule automatic re-lock."""
        with self._lock:
            if self._relock_timer is not None:
                self._relock_timer.cancel()
            now_iso = datetime.now(timezone.utc).isoformat()
            self._state = ActuatorState(
                locked=False,
                relay_active=True,
                led_color="emerald",
                buzzer_state="chime_ok",
                last_actor=actor,
                last_reason=reason,
                updated_at=now_iso,
                auto_relock_at=time.time() + max(1, duration_seconds),
            )
            self._relock_timer = threading.Timer(max(1, duration_seconds), self.lock, kwargs={"reason": "Reverrouillage automatique"})
            self._relock_timer.daemon = True
            self._relock_timer.start()
            snapshot = asdict(self._state)
            snapshot["remaining_unlock_seconds"] = float(max(1, duration_seconds))
        self._notify(snapshot)
        return snapshot

    def deny(self, actor: Optional[str], reason: str) -> Dict[str, Any]:
        """Keep relay locked and flash denial LED/buzzer."""
        with self._lock:
            if self._relock_timer is not None:
                self._relock_timer.cancel()
                self._relock_timer = None
            self._state = ActuatorState(
                locked=True,
                relay_active=False,
                led_color="sceptre",
                buzzer_state="alert_deny",
                last_actor=actor,
                last_reason=reason,
                updated_at=datetime.now(timezone.utc).isoformat(),
                auto_relock_at=None,
            )
            snapshot = asdict(self._state)
            snapshot["remaining_unlock_seconds"] = 0.0
        self._notify(snapshot)
        return snapshot

    def set_awaiting_voice(self, actor: str) -> Dict[str, Any]:
        """Indicate Factor 1 (face) passed and Factor 2 (voice) is required."""
        with self._lock:
            self._state = ActuatorState(
                locked=True,
                relay_active=False,
                led_color="amber",
                buzzer_state="silent",
                last_actor=actor,
                last_reason="Visage validé — en attente de la vérification vocale (2FA)",
                updated_at=datetime.now(timezone.utc).isoformat(),
                auto_relock_at=None,
            )
            snapshot = asdict(self._state)
            snapshot["remaining_unlock_seconds"] = 0.0
        self._notify(snapshot)
        return snapshot

    def lock(self, reason: str = "Verrouillage manuel") -> Dict[str, Any]:
        """Engage the lock and reset LED/buzzer to idle state."""
        with self._lock:
            if self._relock_timer is not None:
                self._relock_timer.cancel()
                self._relock_timer = None
            self._state = ActuatorState(
                locked=True,
                relay_active=False,
                led_color="cerulean",
                buzzer_state="silent",
                last_actor=self._state.last_actor,
                last_reason=reason,
                updated_at=datetime.now(timezone.utc).isoformat(),
                auto_relock_at=None,
            )
            snapshot = asdict(self._state)
            snapshot["remaining_unlock_seconds"] = 0.0
        self._notify(snapshot)
        return snapshot

    def _notify(self, snapshot: Dict[str, Any]) -> None:
        if self._on_state_change is not None:
            try:
                self._on_state_change(snapshot)
            except Exception:
                pass
