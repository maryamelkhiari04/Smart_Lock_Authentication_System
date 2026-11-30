"""IoT communication hub: SSE live telemetry stream + optional HTTP webhook with offline resilience (F08, F10)."""

from __future__ import annotations

import asyncio
import json
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Deque, Dict, List, Optional

import requests


class IoTHub:
    """Broadcasts lock and security events to connected dashboards and optional remote IoT endpoints."""

    def __init__(self, webhook_url: str = "") -> None:
        self.webhook_url = webhook_url.strip()
        self._lock = threading.Lock()
        self._subscribers: List[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
        self._recent_events: Deque[Dict[str, Any]] = deque(maxlen=50)
        self._network_online: bool = True
        self._pending_queue: Deque[Dict[str, Any]] = deque(maxlen=100)

    def set_webhook_url(self, url: str) -> None:
        self.webhook_url = (url or "").strip()

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "iot_protocol": "HTTP REST + SSE (Local Edge)",
                "webhook_configured": bool(self.webhook_url),
                "network_online": self._network_online,
                "buffered_offline_events": len(self._pending_queue),
                "active_dashboard_clients": len(self._subscribers),
            }

    def publish(self, event_name: str, payload: Dict[str, Any]) -> bool:
        """Publish an event to local SSE dashboards and optionally forward over HTTP without blocking."""
        message = {
            "event": event_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        with self._lock:
            self._recent_events.append(message)
            subscribers = list(self._subscribers)

        for loop, queue in subscribers:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, message)
            except Exception:
                pass

        if self.webhook_url:
            threading.Thread(
                target=self._dispatch_webhook,
                args=(message,),
                daemon=True,
            ).start()
        return True

    def _dispatch_webhook(self, message: Dict[str, Any]) -> None:
        try:
            resp = requests.post(self.webhook_url, json=message, timeout=1.5)
            self._network_online = resp.ok
            if not resp.ok:
                with self._lock:
                    self._pending_queue.append(message)
        except Exception:
            # Degraded mode (F10): local authentication keeps working when network is down
            self._network_online = False
            with self._lock:
                self._pending_queue.append(message)

    def recent_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._recent_events)

    async def subscribe(self) -> AsyncIterator[str]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue(maxsize=64)
        entry = (loop, queue)
        with self._lock:
            self._subscribers.append(entry)
        try:
            yield f"event: connected\ndata: {json.dumps(self.status())}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield f"event: {msg['event']}\ndata: {json.dumps(msg)}\n\n"
                except asyncio.TimeoutError:
                    yield f"event: heartbeat\ndata: {json.dumps({'ts': datetime.now(timezone.utc).isoformat()})}\n\n"
        finally:
            with self._lock:
                if entry in self._subscribers:
                    self._subscribers.remove(entry)
