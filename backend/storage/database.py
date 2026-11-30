"""SQLite persistence layer for users, encrypted biometric templates, admin accounts, logs, and config."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from backend.storage.crypto import TemplateCipher, hash_password, verify_password
from infrastructure.configuration.settings import (
    DB_PATH,
    DEFAULT_THRESHOLDS,
    SECRET_KEY_PATH,
    SYSTEM_CONFIG,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class StorageRepository:
    """Thread-safe SQLite repository with encrypted biometric template support."""

    def __init__(
        self,
        db_path: Path = DB_PATH,
        key_path: Path = SECRET_KEY_PATH,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.cipher = TemplateCipher(Path(key_path))
        self._lock = threading.Lock()
        self._init_schema()
        self._ensure_defaults()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'Standard',
                    role_label TEXT NOT NULL DEFAULT 'Utilisateur autorise',
                    email TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS biometric_templates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT NOT NULL,
                    modality TEXT NOT NULL CHECK(modality IN ('face', 'voice')),
                    encrypted_vector TEXT NOT NULL,
                    vector_dim INTEGER NOT NULL,
                    sample_count INTEGER NOT NULL DEFAULT 1,
                    template_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(user_id, modality),
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS admins (
                    username TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_sessions (
                    token TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY(username) REFERENCES admins(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    user_id TEXT,
                    user_name TEXT,
                    modality TEXT NOT NULL,
                    result TEXT NOT NULL,
                    face_score REAL,
                    voice_score REAL,
                    latency_ms REAL,
                    reason TEXT NOT NULL,
                    iot_dispatched INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def _ensure_defaults(self) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT username FROM admins WHERE username = ?",
                (SYSTEM_CONFIG.default_admin_username,),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO admins (username, display_name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (
                        SYSTEM_CONFIG.default_admin_username,
                        "Administrateur Principal",
                        hash_password(SYSTEM_CONFIG.default_admin_password),
                        _utc_now(),
                    ),
                )

            defaults = {
                "face_threshold": DEFAULT_THRESHOLDS.face_threshold,
                "voice_threshold": DEFAULT_THRESHOLDS.voice_threshold,
                "anti_spoof_enabled": DEFAULT_THRESHOLDS.anti_spoof_enabled,
                "min_face_sharpness": DEFAULT_THRESHOLDS.min_face_sharpness,
                "min_voice_duration_s": DEFAULT_THRESHOLDS.min_voice_duration_s,
                "two_factor_ttl_seconds": DEFAULT_THRESHOLDS.two_factor_ttl_seconds,
                "max_failed_attempts": DEFAULT_THRESHOLDS.max_failed_attempts,
                "lockout_seconds": DEFAULT_THRESHOLDS.lockout_seconds,
                "unlock_duration_seconds": DEFAULT_THRESHOLDS.unlock_duration_seconds,
                "iot_webhook_url": SYSTEM_CONFIG.iot_webhook_url,
            }
            now = _utc_now()
            for key, val in defaults.items():
                existing = conn.execute(
                    "SELECT key FROM system_settings WHERE key = ?", (key,)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        "INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)",
                        (key, json.dumps(val), now),
                    )

    # --- Settings ---

    def get_settings(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
        return {row["key"]: json.loads(row["value"]) for row in rows}

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            for key, val in updates.items():
                conn.execute(
                    """
                    INSERT INTO system_settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (key, json.dumps(val), now),
                )
        return self.get_settings()

    # --- Admin Authentication ---

    def authenticate_admin(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            admin = conn.execute(
                "SELECT username, display_name, password_hash FROM admins WHERE username = ?",
                (username,),
            ).fetchone()
            if admin is None or not verify_password(password, admin["password_hash"]):
                return None

            token = secrets.token_urlsafe(32)
            now = datetime.now(timezone.utc)
            expires = now + timedelta(hours=12)
            conn.execute(
                "INSERT INTO admin_sessions (token, username, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (token, admin["username"], now.isoformat(), expires.isoformat()),
            )
            return {
                "token": token,
                "username": admin["username"],
                "display_name": admin["display_name"],
                "expires_at": expires.isoformat(),
            }

    def validate_admin_session(self, token: str) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT s.token, s.username, s.expires_at, a.display_name
                FROM admin_sessions s
                JOIN admins a ON a.username = s.username
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()
            if row is None:
                return None
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                conn.execute("DELETE FROM admin_sessions WHERE token = ?", (token,))
                return None
            return {
                "username": row["username"],
                "display_name": row["display_name"],
                "expires_at": row["expires_at"],
            }

    def revoke_admin_session(self, token: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM admin_sessions WHERE token = ?", (token,))

    # --- Users & Biometric Templates ---

    def create_or_update_user(
        self,
        user_id: str,
        full_name: str,
        department: str = "Standard",
        role_label: str = "Utilisateur autorise",
        email: str = "",
        notes: str = "",
        is_active: bool = True,
    ) -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE users
                    SET full_name = ?, department = ?, role_label = ?, email = ?, notes = ?, is_active = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (full_name, department, role_label, email, notes, int(is_active), now, user_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO users (id, full_name, department, role_label, email, notes, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, full_name, department, role_label, email, notes, int(is_active), now, now),
                )
        user = self.get_user_detail(user_id)
        assert user is not None
        return user

    def upsert_template(
        self,
        user_id: str,
        modality: str,
        embedding: List[float],
        sample_count: int = 1,
    ) -> Dict[str, Any]:
        encrypted = self.cipher.encrypt_vector(embedding)
        fp = self.cipher.fingerprint(encrypted)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO biometric_templates (user_id, modality, encrypted_vector, vector_dim, sample_count, template_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, modality) DO UPDATE SET
                    encrypted_vector = excluded.encrypted_vector,
                    vector_dim = excluded.vector_dim,
                    sample_count = excluded.sample_count,
                    template_hash = excluded.template_hash,
                    updated_at = excluded.updated_at
                """,
                (user_id, modality, encrypted, len(embedding), sample_count, fp, now, now),
            )
        return {
            "user_id": user_id,
            "modality": modality,
            "vector_dim": len(embedding),
            "sample_count": sample_count,
            "template_hash": fp,
            "encrypted_at_rest": True,
            "updated_at": now,
        }

    def list_users(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            users = conn.execute(
                "SELECT * FROM users ORDER BY created_at DESC"
            ).fetchall()
            templates = conn.execute(
                "SELECT user_id, modality, vector_dim, sample_count, template_hash, updated_at FROM biometric_templates"
            ).fetchall()
            stats = conn.execute(
                """
                SELECT user_id,
                       COUNT(*) AS total_attempts,
                       SUM(CASE WHEN result = 'GRANTED' THEN 1 ELSE 0 END) AS granted_count,
                       MAX(timestamp) AS last_attempt_at
                FROM access_logs
                WHERE user_id IS NOT NULL
                GROUP BY user_id
                """
            ).fetchall()

        tpl_by_user: Dict[str, Dict[str, Any]] = {}
        for t in templates:
            tpl_by_user.setdefault(t["user_id"], {})[t["modality"]] = {
                "vector_dim": t["vector_dim"],
                "sample_count": t["sample_count"],
                "template_hash": t["template_hash"],
                "updated_at": t["updated_at"],
                "encrypted_at_rest": True,
            }

        stats_by_user = {s["user_id"]: dict(s) for s in stats}
        result: List[Dict[str, Any]] = []
        for u in users:
            u_dict = dict(u)
            u_dict["is_active"] = bool(u_dict["is_active"])
            u_tpl = tpl_by_user.get(u["id"], {})
            u_dict["templates"] = u_tpl
            u_dict["has_face"] = "face" in u_tpl
            u_dict["has_voice"] = "voice" in u_tpl
            u_dict["ready_for_2fa"] = u_dict["has_face"] and u_dict["has_voice"] and u_dict["is_active"]
            u_stat = stats_by_user.get(u["id"], {})
            u_dict["stats"] = {
                "total_attempts": u_stat.get("total_attempts", 0),
                "granted_count": u_stat.get("granted_count", 0) or 0,
                "last_attempt_at": u_stat.get("last_attempt_at"),
            }
            result.append(u_dict)
        return result

    def get_user_detail(self, user_id: str) -> Optional[Dict[str, Any]]:
        users = [u for u in self.list_users() if u["id"] == user_id]
        if not users:
            return None
        user = users[0]
        user["recent_logs"] = self.list_logs(limit=25, user_id=user_id)
        return user

    def set_user_active(self, user_id: str, is_active: bool) -> Optional[Dict[str, Any]]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?",
                (int(is_active), now, user_id),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user_detail(user_id)

    def delete_user(self, user_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return cur.rowcount > 0

    def get_active_templates(self, modality: str) -> List[Dict[str, Any]]:
        """Decrypt active user embeddings for matching inside the biometric engine."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT u.id AS user_id, u.full_name, u.role_label, t.encrypted_vector, t.sample_count
                FROM biometric_templates t
                JOIN users u ON u.id = t.user_id
                WHERE t.modality = ? AND u.is_active = 1
                """,
                (modality,),
            ).fetchall()

        items: List[Dict[str, Any]] = []
        for row in rows:
            vector = self.cipher.decrypt_vector(row["encrypted_vector"])
            items.append(
                {
                    "user_id": row["user_id"],
                    "full_name": row["full_name"],
                    "role_label": row["role_label"],
                    "embedding": vector,
                    "sample_count": row["sample_count"],
                }
            )
        return items

    def get_user_template(self, user_id: str, modality: str) -> Optional[List[float]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT t.encrypted_vector
                FROM biometric_templates t
                JOIN users u ON u.id = t.user_id
                WHERE t.user_id = ? AND t.modality = ? AND u.is_active = 1
                """,
                (user_id, modality),
            ).fetchone()
        if row is None:
            return None
        return self.cipher.decrypt_vector(row["encrypted_vector"])

    # --- Logs & Metrics ---

    def add_log(
        self,
        event_type: str,
        modality: str,
        result: str,
        reason: str,
        user_id: Optional[str] = None,
        user_name: Optional[str] = None,
        face_score: Optional[float] = None,
        voice_score: Optional[float] = None,
        latency_ms: Optional[float] = None,
        iot_dispatched: bool = False,
    ) -> Dict[str, Any]:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO access_logs (
                    timestamp, event_type, user_id, user_name, modality, result,
                    face_score, voice_score, latency_ms, reason, iot_dispatched
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    event_type,
                    user_id,
                    user_name,
                    modality,
                    result,
                    face_score,
                    voice_score,
                    latency_ms,
                    reason,
                    int(iot_dispatched),
                ),
            )
            log_id = cur.lastrowid
        return {
            "id": log_id,
            "timestamp": now,
            "event_type": event_type,
            "user_id": user_id,
            "user_name": user_name,
            "modality": modality,
            "result": result,
            "face_score": face_score,
            "voice_score": voice_score,
            "latency_ms": latency_ms,
            "reason": reason,
            "iot_dispatched": iot_dispatched,
        }

    def list_logs(
        self,
        limit: int = 100,
        user_id: Optional[str] = None,
        result_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM access_logs WHERE 1=1"
        params: List[Any] = []
        if user_id:
            query += " AND user_id = ?"
            params.append(user_id)
        if result_filter:
            query += " AND result = ?"
            params.append(result_filter)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["iot_dispatched"] = bool(d["iot_dispatched"])
            out.append(d)
        return out

    def get_metrics(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            ready_count = conn.execute(
                """
                SELECT COUNT(*) FROM users u
                WHERE u.is_active = 1
                  AND EXISTS (SELECT 1 FROM biometric_templates t1 WHERE t1.user_id = u.id AND t1.modality = 'face')
                  AND EXISTS (SELECT 1 FROM biometric_templates t2 WHERE t2.user_id = u.id AND t2.modality = 'voice')
                """
            ).fetchone()[0]
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN result = 'GRANTED' THEN 1 ELSE 0 END) AS granted_events,
                    SUM(CASE WHEN result = 'DENIED' THEN 1 ELSE 0 END) AS denied_events,
                    SUM(CASE WHEN result = 'SPOOF_DETECTED' THEN 1 ELSE 0 END) AS spoof_events,
                    AVG(CASE WHEN latency_ms IS NOT NULL THEN latency_ms END) AS avg_latency_ms
                FROM access_logs
                WHERE event_type IN ('AUTH_COMPLETE', 'AUTH_FACE', 'AUTH_VOICE', 'ANTI_SPOOF')
                """
            ).fetchone()

        total = agg["total_events"] or 0
        granted = agg["granted_events"] or 0
        denied = agg["denied_events"] or 0
        spoof = agg["spoof_events"] or 0
        avg_lat = round(agg["avg_latency_ms"] or 0.0, 1)
        success_rate = round((granted / total) * 100.0, 1) if total > 0 else 0.0
        return {
            "total_users": user_count,
            "ready_2fa_users": ready_count,
            "total_auth_events": total,
            "granted_count": granted,
            "denied_count": denied,
            "spoof_blocked_count": spoof,
            "success_rate_pct": success_rate,
            "avg_latency_ms": avg_lat,
            "target_latency_ms": 2000.0,
        }
