import { AdminDashboard } from "/static/Dashboard/admin.js";

// --- Shared Helpers ---

export async function apiRequest(url, options = {}, token = null) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const resp = await fetch(url, { ...options, headers });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || data.reason || `Erreur HTTP ${resp.status}`);
  }
  return data;
}

export function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error("Lecture du fichier impossible."));
    reader.readAsDataURL(file);
  });
}

export function captureVideoFrame(videoEl) {
  const canvas = document.createElement("canvas");
  canvas.width = videoEl.videoWidth || 480;
  canvas.height = videoEl.videoHeight || 360;
  const ctx = canvas.getContext("2d");
  ctx.drawImage(videoEl, 0, 0, canvas.width, canvas.height);
  return canvas.toDataURL("image/jpeg", 0.9);
}

const globalLedDot = document.getElementById("globalLedDot");
const globalLockText = document.getElementById("globalLockText");

function applyActuatorPill(act) {
  if (!act || !globalLedDot || !globalLockText) return;
  globalLedDot.className = "led-dot";
  if (!act.locked) {
    globalLedDot.classList.add("unlocked");
    const rem = act.remaining_unlock_seconds ? ` (${act.remaining_unlock_seconds}s)` : "";
    globalLockText.textContent = `Porte Déverrouillée${rem}`;
  } else if (act.led_color === "sceptre") {
    globalLedDot.classList.add("denied");
    globalLockText.textContent = "Accès Refusé · Verrouillée";
  } else if (act.led_color === "amber") {
    globalLedDot.classList.add("amber");
    globalLockText.textContent = "2FA : Voix Requise";
  } else {
    globalLockText.textContent = "Serrure Verrouillée";
  }
}

async function refreshHardwareStatus() {
  try {
    const data = await apiRequest("/api/terminal/status");
    applyActuatorPill(data.actuator);
  } catch {
    // ignore transient poll errors
  }
}

const adminDashboard = new AdminDashboard({
  onHardwareUpdate: refreshHardwareStatus,
});

// Initialize directly in Admin view
adminDashboard.onEnterView();
refreshHardwareStatus();

// Live IoT SSE Stream
const evtSource = new EventSource("/api/events/stream");
evtSource.addEventListener("actuator_state", (ev) => {
  try {
    const msg = JSON.parse(ev.data);
    applyActuatorPill(msg.payload);
  } catch {
    // ignore
  }
});
evtSource.addEventListener("access_granted", () => adminDashboard.refreshIfAuthenticated());
evtSource.addEventListener("access_event", () => adminDashboard.refreshIfAuthenticated());
evtSource.addEventListener("security_alert", () => adminDashboard.refreshIfAuthenticated());
evtSource.addEventListener("admin_action", () => {
  refreshHardwareStatus();
  adminDashboard.refreshIfAuthenticated();
});

setInterval(refreshHardwareStatus, 3000);
