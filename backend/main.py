"""FastAPI backend application for the Smart Lock 2FA Biometric Authentication System."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.access_control.auth_service import AccessControlService
from backend.communication.iot_hub import IoTHub
from backend.logging.audit import AuditLogger
from backend.storage.database import StorageRepository
from infrastructure.configuration.settings import DB_PATH, SECRET_KEY_PATH, SYSTEM_CONFIG
from infrastructure.hardware.actuator import SmartLockActuator


FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"


# --- Pydantic Schemas ---


class FaceAuthRequest(BaseModel):
    image_b64: str = Field(..., min_length=10)
    liveness_frame_b64: Optional[str] = None


class VoiceAuthRequest(BaseModel):
    challenge_token: str = Field(..., min_length=8)
    audio_b64: str = Field(..., min_length=10)


class AdminLoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class EnrollUserRequest(BaseModel):
    user_id: Optional[str] = None
    full_name: str = Field(..., min_length=2, max_length=100)
    department: str = Field(default="Standard", max_length=80)
    role_label: str = Field(default="Utilisateur autorise", max_length=80)
    email: str = Field(default="", max_length=120)
    notes: str = Field(default="", max_length=400)
    face_images_b64: List[str] = Field(..., min_length=1, max_length=6)
    voice_audios_b64: List[str] = Field(..., min_length=1, max_length=5)


class UserStatusRequest(BaseModel):
    is_active: bool


class SettingsUpdateRequest(BaseModel):
    face_threshold: Optional[float] = Field(default=None, ge=0.35, le=0.98)
    voice_threshold: Optional[float] = Field(default=None, ge=0.35, le=0.98)
    anti_spoof_enabled: Optional[bool] = None
    min_face_sharpness: Optional[float] = Field(default=None, ge=1.0, le=200.0)
    min_voice_duration_s: Optional[float] = Field(default=None, ge=0.2, le=5.0)
    two_factor_ttl_seconds: Optional[int] = Field(default=None, ge=15, le=300)
    max_failed_attempts: Optional[int] = Field(default=None, ge=2, le=20)
    lockout_seconds: Optional[int] = Field(default=None, ge=5, le=300)
    unlock_duration_seconds: Optional[int] = Field(default=None, ge=2, le=60)
    iot_webhook_url: Optional[str] = None


def _slugify_user_id(full_name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", full_name.lower()).strip("_")
    return slug[:32] or "user"


def create_app(
    db_path: Path = DB_PATH,
    key_path: Path = SECRET_KEY_PATH,
) -> FastAPI:
    """Application factory so tests and production share identical wiring."""
    repo = StorageRepository(db_path=db_path, key_path=key_path)
    settings = repo.get_settings()
    iot_hub = IoTHub(webhook_url=str(settings.get("iot_webhook_url", "")))
    actuator = SmartLockActuator(
        on_state_change=lambda state: iot_hub.publish("actuator_state", state)
    )
    audit = AuditLogger(repo)
    auth_service = AccessControlService(repo=repo, actuator=actuator, audit=audit, iot_hub=iot_hub)

    app = FastAPI(title=SYSTEM_CONFIG.app_name, version=SYSTEM_CONFIG.version)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.repo = repo
    app.state.actuator = actuator
    app.state.audit = audit
    app.state.iot_hub = iot_hub
    app.state.auth_service = auth_service

    def require_admin(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentification administrateur requise.",
            )
        token = authorization.split(" ", 1)[1].strip()
        session = repo.validate_admin_session(token)
        if session is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session administrateur invalide ou expiree.",
            )
        session["token"] = token
        return session

    # --- Public / Terminal Endpoints ---

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "app": SYSTEM_CONFIG.app_name,
            "version": SYSTEM_CONFIG.version,
            "actuator": actuator.get_state(),
            "iot": iot_hub.status(),
        }

    @app.get("/api/terminal/status")
    def terminal_status() -> Dict[str, Any]:
        metrics = repo.get_metrics()
        return {
            "actuator": actuator.get_state(),
            "ready_2fa_users": metrics["ready_2fa_users"],
            "anti_spoof_enabled": repo.get_settings().get("anti_spoof_enabled", True),
            "iot": iot_hub.status(),
        }

    @app.post("/api/auth/face")
    def auth_face(payload: FaceAuthRequest) -> Dict[str, Any]:
        return auth_service.authenticate_face_step1(
            image_b64=payload.image_b64,
            liveness_frame_b64=payload.liveness_frame_b64,
        )

    @app.post("/api/auth/voice")
    def auth_voice(payload: VoiceAuthRequest) -> Dict[str, Any]:
        return auth_service.authenticate_voice_step2(
            challenge_token=payload.challenge_token,
            audio_b64=payload.audio_b64,
        )

    @app.post("/api/terminal/lock")
    def manual_lock() -> Dict[str, Any]:
        state = actuator.lock(reason="Verrouillage manuel depuis le terminal")
        return {"actuator": state}

    # --- Admin Auth ---

    @app.post("/api/admin/login")
    def admin_login(payload: AdminLoginRequest) -> Dict[str, Any]:
        session = repo.authenticate_admin(payload.username.strip(), payload.password)
        if session is None:
            audit.record(
                "ADMIN_LOGIN",
                "password",
                "DENIED",
                f"Echec de connexion administrateur pour '{payload.username}'.",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Identifiant ou mot de passe administrateur incorrect.",
            )
        audit.record(
            "ADMIN_LOGIN",
            "password",
            "GRANTED",
            f"Connexion administrateur '{session['username']}'.",
        )
        return session

    @app.post("/api/admin/logout")
    def admin_logout(admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        repo.revoke_admin_session(admin["token"])
        return {"logged_out": True}

    @app.get("/api/admin/me")
    def admin_me(admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        return {
            "username": admin["username"],
            "display_name": admin["display_name"],
            "expires_at": admin["expires_at"],
        }

    # --- Admin User Management ---

    @app.get("/api/admin/users")
    def list_users(admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        return {"users": repo.list_users()}

    @app.get("/api/admin/users/{user_id}")
    def get_user_detail(user_id: str, admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        detail = repo.get_user_detail(user_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Utilisateur introuvable.")
        return {"user": detail}

    @app.post("/api/admin/users", status_code=201)
    def enroll_user(payload: EnrollUserRequest, admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        uid = (payload.user_id or "").strip() or _slugify_user_id(payload.full_name)
        uid = re.sub(r"[^a-zA-Z0-9_-]", "_", uid)
        try:
            user = auth_service.enroll_user(
                user_id=uid,
                full_name=payload.full_name.strip(),
                department=payload.department.strip() or "Standard",
                role_label=payload.role_label.strip() or "Utilisateur autorise",
                email=payload.email.strip(),
                notes=payload.notes.strip(),
                face_images_b64=payload.face_images_b64,
                voice_audios_b64=payload.voice_audios_b64,
                admin_username=admin["username"],
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"user": user}

    @app.patch("/api/admin/users/{user_id}/status")
    def update_user_status(
        user_id: str,
        payload: UserStatusRequest,
        admin: Dict[str, Any] = Depends(require_admin),
    ) -> Dict[str, Any]:
        user = repo.set_user_active(user_id, payload.is_active)
        if user is None:
            raise HTTPException(status_code=404, detail="Utilisateur introuvable.")
        audit.record(
            "ADMIN_USER_STATUS",
            "admin",
            "UPDATED",
            f"Statut {'active' if payload.is_active else 'desactive'} par '{admin['username']}'.",
            user_id=user_id,
            user_name=user["full_name"],
        )
        return {"user": user}

    @app.delete("/api/admin/users/{user_id}")
    def delete_user(user_id: str, admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        detail = repo.get_user_detail(user_id)
        if detail is None or not repo.delete_user(user_id):
            raise HTTPException(status_code=404, detail="Utilisateur introuvable.")
        log_entry = audit.record(
            "ADMIN_DELETE",
            "admin",
            "DELETED",
            f"Profil '{detail['full_name']}' supprime par '{admin['username']}'.",
            user_id=user_id,
            user_name=detail["full_name"],
            iot_dispatched=True,
        )
        iot_hub.publish("admin_action", log_entry)
        return {"deleted": True, "user_id": user_id}

    # --- Admin Logs, Config, Metrics, IoT Stream ---

    @app.get("/api/admin/logs")
    def get_logs(
        limit: int = 80,
        user_id: Optional[str] = None,
        result: Optional[str] = None,
        admin: Dict[str, Any] = Depends(require_admin),
    ) -> Dict[str, Any]:
        return {"logs": audit.recent(limit=min(limit, 300), user_id=user_id, result_filter=result)}

    @app.get("/api/admin/settings")
    def get_settings(admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        return {
            "settings": repo.get_settings(),
            "metrics": repo.get_metrics(),
            "iot": iot_hub.status(),
            "actuator": actuator.get_state(),
        }

    @app.put("/api/admin/settings")
    def update_settings(
        payload: SettingsUpdateRequest,
        admin: Dict[str, Any] = Depends(require_admin),
    ) -> Dict[str, Any]:
        updates = {k: v for k, v in payload.model_dump().items() if v is not None}
        if not updates:
            return {"settings": repo.get_settings()}
        new_settings = repo.update_settings(updates)
        if "iot_webhook_url" in updates:
            iot_hub.set_webhook_url(str(updates["iot_webhook_url"]))
        audit.record(
            "ADMIN_SETTINGS",
            "admin",
            "UPDATED",
            f"Parametres systeme mis a jour par '{admin['username']}'.",
        )
        return {"settings": new_settings}

    @app.post("/api/admin/actuator/lock")
    def admin_lock(admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        state = actuator.lock(reason=f"Verrouillage force par '{admin['username']}'")
        audit.record("ADMIN_LOCK", "actuator", "LOCKED", state["last_reason"])
        return {"actuator": state}

    @app.post("/api/admin/seed-demo")
    def admin_seed_demo(admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
        from scripts.seed_demo import make_synthetic_face_b64, make_synthetic_voice_b64

        profiles = [
            ("mohammed_harrous", "Mohammed Harrous", "Integration & Architecture", "Chef de projet", 11, 125.0, 0.92),
            ("oussama_hammouch", "Oussama Hammouch", "IA & Biometrie", "Ingenieur IA", 47, 158.0, 1.12),
            ("hafsa_bejhe", "Hafsa Bejhe", "Embedded & Hardware", "Ingenieure Embarque", 83, 220.0, 1.32),
        ]
        created = []
        for uid, name, dept, role, face_seed, f0, fshift in profiles:
            faces = [make_synthetic_face_b64(face_seed, v) for v in range(3)]
            voices = [make_synthetic_voice_b64(f0, fshift, v) for v in range(2)]
            user = auth_service.enroll_user(
                user_id=uid,
                full_name=name,
                department=dept,
                role_label=role,
                email=f"{uid}@iot-smartlock.local",
                notes="Profil de demonstration genere depuis le panneau admin.",
                face_images_b64=faces,
                voice_audios_b64=voices,
                admin_username=admin["username"],
            )
            created.append(user["id"])
        return {"seeded": created, "users": repo.list_users()}

    @app.get("/api/events/stream")
    async def events_stream() -> StreamingResponse:
        return StreamingResponse(iot_hub.subscribe(), media_type="text/event-stream")

    # --- Frontend Static Hosting ---

    if FRONTEND_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

        @app.get("/")
        def serve_index() -> FileResponse:
            return FileResponse(str(FRONTEND_DIR / "index.html"))

    return app


app = create_app()
