"""2FA Biometric Access Control Service (Face -> Voice sequential enforcement)."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from backend.acquisition.media import MediaAcquisitionError, decode_image_b64, decode_wav_b64
from backend.biometric_engine.anti_spoofing import check_face_liveness, check_voice_liveness
from backend.biometric_engine.face_engine import (
    average_embeddings,
    extract_face_embedding,
    identify_best_match,
)
from backend.biometric_engine.voice_engine import extract_voice_embedding, verify_voice_1_to_1
from backend.communication.iot_hub import IoTHub
from backend.logging.audit import AuditLogger
from backend.storage.database import StorageRepository
from infrastructure.configuration.settings import SYSTEM_CONFIG
from infrastructure.hardware.actuator import SmartLockActuator


@dataclass
class PendingTwoFactorChallenge:
    token: str
    user_id: str
    user_name: str
    role_label: str
    face_score: float
    challenge_phrase: str
    created_at: float
    expires_at: float


class AccessControlService:
    """Orchestrates strict Face + Voice 2FA authentication, enrollment, and brute-force defense."""

    def __init__(
        self,
        repo: StorageRepository,
        actuator: SmartLockActuator,
        audit: AuditLogger,
        iot_hub: IoTHub,
    ) -> None:
        self.repo = repo
        self.actuator = actuator
        self.audit = audit
        self.iot_hub = iot_hub
        self._lock = threading.Lock()
        self._pending_2fa: Dict[str, PendingTwoFactorChallenge] = {}
        self._failed_attempts: int = 0
        self._lockout_until: float = 0.0

    def _check_lockout(self) -> Optional[float]:
        with self._lock:
            now = time.time()
            if now < self._lockout_until:
                return round(self._lockout_until - now, 1)
            return None

    def _register_failure(self, settings: Dict[str, Any]) -> Optional[float]:
        with self._lock:
            self._failed_attempts += 1
            max_attempts = int(settings.get("max_failed_attempts", 4))
            lockout_s = int(settings.get("lockout_seconds", 30))
            if self._failed_attempts >= max_attempts:
                self._lockout_until = time.time() + lockout_s
                self._failed_attempts = 0
                return float(lockout_s)
            return None

    def _reset_failures(self) -> None:
        with self._lock:
            self._failed_attempts = 0
            self._lockout_until = 0.0

    def _cleanup_expired_challenges(self) -> None:
        now = time.time()
        expired = [k for k, v in self._pending_2fa.items() if v.expires_at < now]
        for k in expired:
            del self._pending_2fa[k]

    # --- Step 1: Face Authentication ---

    def authenticate_face_step1(
        self,
        image_b64: str,
        liveness_frame_b64: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify facial identity (Factor 1) and issue a short-lived 2FA voice challenge.

        IMPORTANT: Factor 1 NEVER unlocks the door on its own.
        """
        t0 = time.perf_counter()
        settings = self.repo.get_settings()

        remaining_lockout = self._check_lockout()
        if remaining_lockout is not None:
            reason = f"Temporisation anti brute-force active ({remaining_lockout:.0f}s restantes)."
            self.actuator.deny(None, reason)
            self.audit.record("BRUTE_FORCE_BLOCK", "face", "DENIED", reason)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "LOCKED_OUT",
                "reason": reason,
                "lockout_remaining_s": remaining_lockout,
            }

        try:
            rgb = decode_image_b64(image_b64)
            second_rgb = decode_image_b64(liveness_frame_b64) if liveness_frame_b64 else None
        except MediaAcquisitionError as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            self.actuator.deny(None, str(exc))
            self.audit.record("AUTH_FACE", "face", "ERROR", str(exc), latency_ms=latency_ms)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "FACE_ERROR",
                "reason": str(exc),
                "latency_ms": latency_ms,
            }

        if bool(settings.get("anti_spoof_enabled", True)):
            spoof = check_face_liveness(
                rgb,
                min_sharpness=float(settings.get("min_face_sharpness", 18.0)),
                second_rgb=second_rgb,
            )
            if not spoof.passed:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                self._register_failure(settings)
                self.actuator.deny(None, spoof.reason)
                log_entry = self.audit.record(
                    "ANTI_SPOOF", "face", "SPOOF_DETECTED", spoof.reason, latency_ms=latency_ms, iot_dispatched=True
                )
                self.iot_hub.publish("security_alert", log_entry)
                return {
                    "accepted": False,
                    "door_unlocked": False,
                    "stage": "SPOOF_REJECTED",
                    "reason": spoof.reason,
                    "liveness": spoof.metrics,
                    "latency_ms": latency_ms,
                }

        gallery = self.repo.get_active_templates("face")
        if not gallery:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            reason = "Aucun profil facial enrole et actif dans le systeme."
            self.actuator.deny(None, reason)
            self.audit.record("AUTH_FACE", "face", "DENIED", reason, latency_ms=latency_ms)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "NO_ENROLLED_USERS",
                "reason": reason,
                "latency_ms": latency_ms,
            }

        probe = extract_face_embedding(rgb)
        candidate, score = identify_best_match(probe, gallery)
        threshold = float(settings.get("face_threshold", 0.72))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        if candidate is None or score < threshold:
            lockout = self._register_failure(settings)
            reason = (
                f"Visage non reconnu (similarite {score:.2f} < seuil {threshold:.2f})."
                if candidate is None
                else f"Identite faciale rejetee (score {score:.2f} < seuil {threshold:.2f})."
            )
            if lockout:
                reason += f" Blocage temporaire de {lockout:.0f}s."
            self.actuator.deny(candidate["user_id"] if candidate else None, reason)
            log_entry = self.audit.record(
                "AUTH_FACE",
                "face",
                "DENIED",
                reason,
                user_id=candidate["user_id"] if candidate and score >= 0.45 else None,
                user_name=candidate["full_name"] if candidate and score >= 0.45 else None,
                face_score=score,
                latency_ms=latency_ms,
                iot_dispatched=True,
            )
            self.iot_hub.publish("access_event", log_entry)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "FACE_DENIED",
                "face_score": score,
                "threshold": threshold,
                "reason": reason,
                "latency_ms": latency_ms,
            }

        # Ensure user also has voice template enrolled for mandatory 2FA
        voice_tpl = self.repo.get_user_template(candidate["user_id"], "voice")
        if voice_tpl is None:
            reason = f"Profil '{candidate['full_name']}' incomplet : empreinte vocale requise pour la 2FA."
            self.actuator.deny(candidate["user_id"], reason)
            self.audit.record(
                "AUTH_FACE",
                "face",
                "DENIED",
                reason,
                user_id=candidate["user_id"],
                user_name=candidate["full_name"],
                face_score=score,
                latency_ms=latency_ms,
            )
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "VOICE_NOT_ENROLLED",
                "face_score": score,
                "reason": reason,
                "latency_ms": latency_ms,
            }

        ttl = int(settings.get("two_factor_ttl_seconds", 90))
        phrase = secrets.choice(SYSTEM_CONFIG.challenge_phrases)
        challenge_token = secrets.token_urlsafe(24)
        now = time.time()

        with self._lock:
            self._cleanup_expired_challenges()
            self._pending_2fa[challenge_token] = PendingTwoFactorChallenge(
                token=challenge_token,
                user_id=candidate["user_id"],
                user_name=candidate["full_name"],
                role_label=candidate["role_label"],
                face_score=score,
                challenge_phrase=phrase,
                created_at=now,
                expires_at=now + ttl,
            )

        self.actuator.set_awaiting_voice(candidate["user_id"])
        log_entry = self.audit.record(
            "AUTH_FACE",
            "face",
            "FACTOR1_OK",
            "Facteur 1 (visage) valide ; en attente du facteur 2 (voix).",
            user_id=candidate["user_id"],
            user_name=candidate["full_name"],
            face_score=score,
            latency_ms=latency_ms,
            iot_dispatched=True,
        )
        self.iot_hub.publish("access_event", log_entry)

        return {
            "accepted": True,
            "door_unlocked": False,  # Strict 2FA: NEVER unlocks on face alone!
            "stage": "AWAITING_VOICE_2FA",
            "challenge_token": challenge_token,
            "challenge_phrase": phrase,
            "expires_in_seconds": ttl,
            "user_id": candidate["user_id"],
            "user_name": candidate["full_name"],
            "role_label": candidate["role_label"],
            "face_score": score,
            "threshold": threshold,
            "reason": "Reconnaissance faciale validee. Veuillez maintenant authentifier votre voix.",
            "latency_ms": latency_ms,
        }

    # --- Step 2: Voice Authentication (completes 2FA) ---

    def authenticate_voice_step2(
        self,
        challenge_token: str,
        audio_b64: str,
    ) -> Dict[str, Any]:
        """Verify voice (Factor 2) bound to the pending Factor 1 challenge and unlock if valid."""
        t0 = time.perf_counter()
        settings = self.repo.get_settings()

        remaining_lockout = self._check_lockout()
        if remaining_lockout is not None:
            reason = f"Temporisation anti brute-force active ({remaining_lockout:.0f}s restantes)."
            self.actuator.deny(None, reason)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "LOCKED_OUT",
                "reason": reason,
                "lockout_remaining_s": remaining_lockout,
            }

        with self._lock:
            self._cleanup_expired_challenges()
            challenge = self._pending_2fa.pop(challenge_token, None)

        if challenge is None:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            reason = "Session 2FA absente ou expiree. Recommencez par la reconnaissance faciale."
            self.actuator.deny(None, reason)
            self.audit.record("AUTH_VOICE", "voice", "DENIED", reason, latency_ms=latency_ms)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "CHALLENGE_EXPIRED",
                "reason": reason,
                "latency_ms": latency_ms,
            }

        try:
            samples, sample_rate = decode_wav_b64(audio_b64)
        except MediaAcquisitionError as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            self.actuator.deny(challenge.user_id, str(exc))
            self.audit.record(
                "AUTH_VOICE",
                "voice",
                "ERROR",
                str(exc),
                user_id=challenge.user_id,
                user_name=challenge.user_name,
                face_score=challenge.face_score,
                latency_ms=latency_ms,
            )
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "VOICE_ERROR",
                "reason": str(exc),
                "latency_ms": latency_ms,
            }

        probe_vec, active_duration = extract_voice_embedding(samples, sample_rate)

        if bool(settings.get("anti_spoof_enabled", True)):
            spoof = check_voice_liveness(
                samples,
                sample_rate,
                active_duration,
                min_duration_s=float(settings.get("min_voice_duration_s", 0.65)),
            )
            if not spoof.passed:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                self._register_failure(settings)
                self.actuator.deny(challenge.user_id, spoof.reason)
                log_entry = self.audit.record(
                    "ANTI_SPOOF",
                    "voice",
                    "SPOOF_DETECTED",
                    spoof.reason,
                    user_id=challenge.user_id,
                    user_name=challenge.user_name,
                    face_score=challenge.face_score,
                    latency_ms=latency_ms,
                    iot_dispatched=True,
                )
                self.iot_hub.publish("security_alert", log_entry)
                return {
                    "accepted": False,
                    "door_unlocked": False,
                    "stage": "VOICE_SPOOF_REJECTED",
                    "reason": spoof.reason,
                    "liveness": spoof.metrics,
                    "latency_ms": latency_ms,
                }

        ref_voice = self.repo.get_user_template(challenge.user_id, "voice")
        if ref_voice is None:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            reason = "Empreinte vocale introuvable pour cet utilisateur."
            self.actuator.deny(challenge.user_id, reason)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "VOICE_DENIED",
                "reason": reason,
                "latency_ms": latency_ms,
            }

        voice_score = verify_voice_1_to_1(probe_vec, ref_voice)
        threshold = float(settings.get("voice_threshold", 0.70))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        if voice_score < threshold:
            lockout = self._register_failure(settings)
            reason = (
                f"Acces refuse : voix non conforme pour {challenge.user_name} "
                f"(score {voice_score:.2f} < seuil {threshold:.2f})."
            )
            if lockout:
                reason += f" Blocage temporaire de {lockout:.0f}s."
            self.actuator.deny(challenge.user_id, reason)
            log_entry = self.audit.record(
                "AUTH_COMPLETE",
                "2fa",
                "DENIED",
                reason,
                user_id=challenge.user_id,
                user_name=challenge.user_name,
                face_score=challenge.face_score,
                voice_score=voice_score,
                latency_ms=latency_ms,
                iot_dispatched=True,
            )
            self.iot_hub.publish("access_event", log_entry)
            return {
                "accepted": False,
                "door_unlocked": False,
                "stage": "VOICE_DENIED",
                "user_id": challenge.user_id,
                "user_name": challenge.user_name,
                "face_score": challenge.face_score,
                "voice_score": voice_score,
                "threshold": threshold,
                "reason": reason,
                "latency_ms": latency_ms,
            }

        # Both Face (Factor 1) and Voice (Factor 2) validated -> UNLOCK DOOR
        self._reset_failures()
        unlock_secs = int(settings.get("unlock_duration_seconds", 6))
        reason = (
            f"Acces autorise pour {challenge.user_name} "
            f"(2FA Visage {challenge.face_score:.2f} + Voix {voice_score:.2f})."
        )
        actuator_state = self.actuator.unlock(
            actor=challenge.user_id,
            duration_seconds=unlock_secs,
            reason=reason,
        )
        log_entry = self.audit.record(
            "AUTH_COMPLETE",
            "2fa",
            "GRANTED",
            reason,
            user_id=challenge.user_id,
            user_name=challenge.user_name,
            face_score=challenge.face_score,
            voice_score=voice_score,
            latency_ms=latency_ms,
            iot_dispatched=True,
        )
        self.iot_hub.publish("access_granted", log_entry)

        return {
            "accepted": True,
            "door_unlocked": True,
            "stage": "DOOR_UNLOCKED",
            "user_id": challenge.user_id,
            "user_name": challenge.user_name,
            "role_label": challenge.role_label,
            "face_score": challenge.face_score,
            "voice_score": voice_score,
            "threshold": threshold,
            "unlock_duration_seconds": unlock_secs,
            "actuator": actuator_state,
            "reason": reason,
            "latency_ms": latency_ms,
        }

    # --- Admin Enrollment ---

    def enroll_user(
        self,
        user_id: str,
        full_name: str,
        department: str,
        role_label: str,
        email: str,
        notes: str,
        face_images_b64: List[str],
        voice_audios_b64: List[str],
        admin_username: str,
    ) -> Dict[str, Any]:
        """Enroll or re-enroll a user with encrypted face and voice biometric templates."""
        if not face_images_b64 or not voice_audios_b64:
            raise ValueError("L'enrolement exige au moins une capture faciale ET une capture vocale (2FA).")

        face_embeddings: List[List[float]] = []
        for img_b64 in face_images_b64:
            rgb = decode_image_b64(img_b64)
            face_embeddings.append(extract_face_embedding(rgb))

        voice_embeddings: List[List[float]] = []
        for aud_b64 in voice_audios_b64:
            samples, sr = decode_wav_b64(aud_b64)
            emb, dur = extract_voice_embedding(samples, sr)
            if dur < 0.35:
                raise ValueError("Un des echantillons vocaux est trop court pour generer une empreinte fiable.")
            voice_embeddings.append(emb)

        face_centroid = average_embeddings(face_embeddings)
        voice_centroid = average_embeddings(voice_embeddings)

        self.repo.create_or_update_user(
            user_id=user_id,
            full_name=full_name,
            department=department,
            role_label=role_label,
            email=email,
            notes=notes,
            is_active=True,
        )
        self.repo.upsert_template(user_id, "face", face_centroid, sample_count=len(face_embeddings))
        self.repo.upsert_template(user_id, "voice", voice_centroid, sample_count=len(voice_embeddings))

        log_entry = self.audit.record(
            "ADMIN_ENROLL",
            "2fa",
            "ENROLLED",
            f"Utilisateur enrole par '{admin_username}' ({len(face_embeddings)} visage(s), {len(voice_embeddings)} voix).",
            user_id=user_id,
            user_name=full_name,
            iot_dispatched=True,
        )
        self.iot_hub.publish("admin_action", log_entry)
        detail = self.repo.get_user_detail(user_id)
        assert detail is not None
        return detail
