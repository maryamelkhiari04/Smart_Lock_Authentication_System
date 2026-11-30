import { apiRequest, captureVideoFrame, fileToBase64 } from "/static/app.js";
import { recordWavSample } from "/static/audio_wav.js";

const SESSION_KEY = "aegislock_admin_token";

export class AdminDashboard {
  constructor({ onHardwareUpdate } = {}) {
    this.onHardwareUpdate = onHardwareUpdate;
    this.token = sessionStorage.getItem(SESSION_KEY) || null;
    this.users = [];
    this.selectedUserId = null;

    this.enrollFaces = [];
    this.enrollVoices = [];
    this.enrollCamStream = null;

    this.els = {
      loginSection: document.getElementById("adminLoginSection"),
      workspace: document.getElementById("adminWorkspace"),
      loginForm: document.getElementById("adminLoginForm"),
      usernameInput: document.getElementById("adminUsername"),
      passwordInput: document.getElementById("adminPassword"),
      loginError: document.getElementById("adminLoginError"),
      identityBadge: document.getElementById("adminIdentityBadge"),
      logoutBtn: document.getElementById("adminLogoutBtn"),
      seedDemoBtn: document.getElementById("seedDemoBtn"),
      forceLockBtn: document.getElementById("adminForceLockBtn"),

      kpiReady: document.getElementById("kpiReadyUsers"),
      kpiSuccess: document.getElementById("kpiSuccessRate"),
      kpiLatency: document.getElementById("kpiAvgLatency"),
      kpiSpoof: document.getElementById("kpiSpoofBlocked"),

      tabButtons: document.querySelectorAll(".tab-btn"),
      tabPanels: {
        users: document.getElementById("tabUsers"),
        enroll: document.getElementById("tabEnroll"),
        logs: document.getElementById("tabLogs"),
      },

      userSearch: document.getElementById("userSearchInput"),
      usersList: document.getElementById("usersListContainer"),
      userDetailEmpty: document.getElementById("userDetailEmpty"),
      userDetailContent: document.getElementById("userDetailContent"),

      enrollForm: document.getElementById("enrollUserForm"),
      enrollFullName: document.getElementById("enrollFullName"),
      enrollUserId: document.getElementById("enrollUserId"),
      enrollDepartment: document.getElementById("enrollDepartment"),
      enrollRole: document.getElementById("enrollRole"),
      enrollEmail: document.getElementById("enrollEmail"),
      enrollNotes: document.getElementById("enrollNotes"),
      enrollVideo: document.getElementById("enrollVideo"),
      enrollCamHint: document.getElementById("enrollCamHint"),
      enrollToggleCamBtn: document.getElementById("enrollToggleCamBtn"),
      enrollCaptureFaceBtn: document.getElementById("enrollCaptureFaceBtn"),
      enrollFaceFileInput: document.getElementById("enrollFaceFileInput"),
      enrollClearFacesBtn: document.getElementById("enrollClearFacesBtn"),
      enrollFaceCount: document.getElementById("enrollFaceCount"),
      enrollFaceThumbs: document.getElementById("enrollFaceThumbs"),
      enrollRecordVoiceBtn: document.getElementById("enrollRecordVoiceBtn"),
      enrollVoiceFileInput: document.getElementById("enrollVoiceFileInput"),
      enrollClearVoicesBtn: document.getElementById("enrollClearVoicesBtn"),
      enrollVoiceCount: document.getElementById("enrollVoiceCount"),
      enrollVoiceChips: document.getElementById("enrollVoiceChips"),
      enrollErrorBox: document.getElementById("enrollErrorBox"),
      enrollSuccessBox: document.getElementById("enrollSuccessBox"),

      logResultFilter: document.getElementById("logResultFilter"),
      refreshLogsBtn: document.getElementById("refreshLogsBtn"),
      logsTableBody: document.getElementById("logsTableBody"),
    };

    this.bindEvents();
  }

  bindEvents() {
    this.els.loginForm.addEventListener("submit", (e) => this.handleLogin(e));
    this.els.logoutBtn.addEventListener("click", () => this.handleLogout());
    this.els.seedDemoBtn.addEventListener("click", () => this.handleSeedDemo());
    this.els.forceLockBtn.addEventListener("click", () => this.handleForceLock());

    this.els.tabButtons.forEach((btn) => {
      btn.addEventListener("click", () => this.switchTab(btn.dataset.tab));
    });

    this.els.userSearch.addEventListener("input", () => this.renderUsersList());

    this.els.enrollToggleCamBtn.addEventListener("click", () => this.toggleEnrollCam());
    this.els.enrollCaptureFaceBtn.addEventListener("click", () => this.captureEnrollFace());
    this.els.enrollFaceFileInput.addEventListener("change", (e) => this.importEnrollFaces(e));
    this.els.enrollClearFacesBtn.addEventListener("click", () => {
      this.enrollFaces = [];
      this.renderEnrollBiometrics();
    });

    this.els.enrollRecordVoiceBtn.addEventListener("click", () => this.recordEnrollVoice());
    this.els.enrollVoiceFileInput.addEventListener("change", (e) => this.importEnrollVoices(e));
    this.els.enrollClearVoicesBtn.addEventListener("click", () => {
      this.enrollVoices = [];
      this.renderEnrollBiometrics();
    });

    this.els.enrollForm.addEventListener("submit", (e) => this.submitEnrollment(e));

    this.els.logResultFilter.addEventListener("change", () => this.loadLogs());
    this.els.refreshLogsBtn.addEventListener("click", () => this.loadLogs());
  }

  async onEnterView() {
    if (!this.token) {
      this.showLoginGate();
      return;
    }
    try {
      const me = await apiRequest("/api/admin/me", {}, this.token);
      this.els.identityBadge.textContent = `Connecté : ${me.username}`;
      this.showWorkspace();
      await this.loadAll();
    } catch {
      this.token = null;
      sessionStorage.removeItem(SESSION_KEY);
      this.showLoginGate();
    }
  }

  async refreshIfAuthenticated() {
    if (this.token && !this.els.workspace.classList.contains("hidden")) {
      await Promise.all([this.loadUsers(), this.loadLogs(), this.loadMetrics()]);
    }
  }

  showLoginGate() {
    this.els.loginSection.classList.remove("hidden");
    this.els.workspace.classList.add("hidden");
  }

  showWorkspace() {
    this.els.loginSection.classList.add("hidden");
    this.els.workspace.classList.remove("hidden");
  }

  switchTab(tabName) {
    this.els.tabButtons.forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    Object.entries(this.els.tabPanels).forEach(([key, el]) => {
      el.classList.toggle("hidden", key !== tabName);
      el.classList.toggle("active", key === tabName);
    });
    if (tabName === "logs") this.loadLogs();
  }

  async handleLogin(event) {
    event.preventDefault();
    this.els.loginError.classList.add("hidden");
    try {
      const session = await apiRequest("/api/admin/login", {
        method: "POST",
        body: JSON.stringify({
          username: this.els.usernameInput.value.trim(),
          password: this.els.passwordInput.value,
        }),
      });
      this.token = session.token;
      sessionStorage.setItem(SESSION_KEY, this.token);
      this.els.passwordInput.value = "";
      this.els.identityBadge.textContent = `Connecté : ${session.username}`;
      this.showWorkspace();
      await this.loadAll();
    } catch (err) {
      this.els.loginError.textContent = err.message;
      this.els.loginError.classList.remove("hidden");
    }
  }

  async handleLogout() {
    try {
      if (this.token) {
        await apiRequest("/api/admin/logout", { method: "POST" }, this.token);
      }
    } catch {
      // ignore
    }
    this.token = null;
    sessionStorage.removeItem(SESSION_KEY);
    this.stopEnrollCam();
    this.showLoginGate();
  }

  async loadAll() {
    await Promise.all([
      this.loadUsers(),
      this.loadLogs(),
      this.loadMetrics(),
    ]);
  }

  async loadUsers() {
    const data = await apiRequest("/api/admin/users", {}, this.token);
    this.users = data.users || [];
    this.renderUsersList();
    if (this.selectedUserId) {
      const stillExists = this.users.some((u) => u.id === this.selectedUserId);
      if (stillExists) {
        await this.selectUser(this.selectedUserId);
      } else {
        this.selectedUserId = null;
        this.els.userDetailEmpty.classList.remove("hidden");
        this.els.userDetailContent.classList.add("hidden");
      }
    }
  }

  renderUsersList() {
    const query = (this.els.userSearch.value || "").trim().toLowerCase();
    const filtered = this.users.filter((u) => {
      if (!query) return true;
      return (
        u.full_name.toLowerCase().includes(query) ||
        u.id.toLowerCase().includes(query) ||
        (u.department || "").toLowerCase().includes(query)
      );
    });

    if (filtered.length === 0) {
      this.els.usersList.innerHTML = `<p class="muted-text">Aucun utilisateur enregistré. Utilisez l’onglet « Ajouter un Utilisateur » ou « Charger profils démo ».</p>`;
      return;
    }

    this.els.usersList.innerHTML = "";
    for (const user of filtered) {
      const row = document.createElement("div");
      row.className = `user-row ${this.selectedUserId === user.id ? "selected" : ""}`;
      row.innerHTML = `
        <div class="user-row-main">
          <strong>${escapeHtml(user.full_name)}</strong>
          <span>${escapeHtml(user.id)} · ${escapeHtml(user.department)} · ${user.stats.total_attempts} tentative(s)</span>
        </div>
        <div class="badge-group">
          <span class="badge ${user.has_face ? "ok" : "warn"}">Visage ${user.has_face ? "✓" : "✗"}</span>
          <span class="badge ${user.has_voice ? "ok" : "warn"}">Voix ${user.has_voice ? "✓" : "✗"}</span>
          <span class="badge ${user.is_active ? "ok" : "warn"}">${user.is_active ? "Actif" : "Suspendu"}</span>
        </div>
      `;
      row.addEventListener("click", () => this.selectUser(user.id));
      this.els.usersList.appendChild(row);
    }
  }

  async selectUser(userId) {
    this.selectedUserId = userId;
    this.renderUsersList();
    const data = await apiRequest(`/api/admin/users/${encodeURIComponent(userId)}`, {}, this.token);
    const u = data.user;
    this.els.userDetailEmpty.classList.add("hidden");
    this.els.userDetailContent.classList.remove("hidden");

    const faceTpl = u.templates?.face;
    const voiceTpl = u.templates?.voice;
    const logsHtml = (u.recent_logs || []).length
      ? u.recent_logs
          .slice(0, 8)
          .map(
            (l) => `
          <div class="mini-log-item ${l.result === "DENIED" || l.result === "SPOOF_DETECTED" ? "denied" : ""}">
            <strong>${escapeHtml(l.result)}</strong> · ${formatDate(l.timestamp)}<br/>
            <span>${escapeHtml(l.reason)}</span>
          </div>`
          )
          .join("")
      : `<p class="muted-text">Aucune tentative enregistrée pour cet utilisateur.</p>`;

    this.els.userDetailContent.innerHTML = `
      <div class="panel-header">
        <div>
          <span class="panel-tag">${escapeHtml(u.role_label)}</span>
          <h2>${escapeHtml(u.full_name)}</h2>
        </div>
        <span class="badge ${u.ready_for_2fa ? "ok" : "warn"}">${u.ready_for_2fa ? "Prêt 2FA" : "Incomplet / Inactif"}</span>
      </div>

      <div class="detail-kv">
        <div><span>Identifiant</span><strong>${escapeHtml(u.id)}</strong></div>
        <div><span>Département</span><strong>${escapeHtml(u.department)}</strong></div>
        <div><span>Email</span><strong>${escapeHtml(u.email || "Non renseigné")}</strong></div>
        <div><span>Créé le</span><strong>${formatDate(u.created_at)}</strong></div>
        <div><span>Accès réussis / Total</span><strong>${u.stats.granted_count} / ${u.stats.total_attempts}</strong></div>
        <div><span>Dernière activité</span><strong>${u.stats.last_attempt_at ? formatDate(u.stats.last_attempt_at) : "Jamais"}</strong></div>
      </div>

      ${u.notes ? `<p class="muted-text" style="margin-top:10px;">Notes : ${escapeHtml(u.notes)}</p>` : ""}

      <div class="detail-section">
        <strong>Templates Biométriques Chiffrés (SQLite)</strong>
        <div class="tpl-card">
          <strong>Visage :</strong> ${faceTpl ? `Chiffré · ${faceTpl.vector_dim} dims · ${faceTpl.sample_count} capture(s) · Hash <code>${faceTpl.template_hash}</code>` : "Non enrôlé"}
        </div>
        <div class="tpl-card">
          <strong>Voix :</strong> ${voiceTpl ? `Chiffré · ${voiceTpl.vector_dim} dims · ${voiceTpl.sample_count} capture(s) · Hash <code>${voiceTpl.template_hash}</code>` : "Non enrôlé"}
        </div>
      </div>

      <div class="detail-section">
        <strong>Historique Récent</strong>
        <div class="mini-logs" style="margin-top:8px;">${logsHtml}</div>
      </div>

      <div class="detail-section panel-actions">
        <button type="button" class="btn btn-secondary btn-sm" id="detailToggleActiveBtn">
          ${u.is_active ? "Suspendre l’accès" : "Réactiver l’accès"}
        </button>
        <button type="button" class="btn btn-danger btn-sm" id="detailDeleteUserBtn">
          Supprimer le profil
        </button>
      </div>
    `;

    document.getElementById("detailToggleActiveBtn").addEventListener("click", async () => {
      await apiRequest(
        `/api/admin/users/${encodeURIComponent(u.id)}/status`,
        { method: "PATCH", body: JSON.stringify({ is_active: !u.is_active }) },
        this.token
      );
      await this.loadUsers();
      if (this.onHardwareUpdate) this.onHardwareUpdate();
    });

    document.getElementById("detailDeleteUserBtn").addEventListener("click", async () => {
      if (!confirm(`Supprimer définitivement le profil biométrique de ${u.full_name} ?`)) return;
      await apiRequest(`/api/admin/users/${encodeURIComponent(u.id)}`, { method: "DELETE" }, this.token);
      this.selectedUserId = null;
      await this.loadAll();
      if (this.onHardwareUpdate) this.onHardwareUpdate();
    });
  }

  // --- Enrollment ---

  async toggleEnrollCam() {
    if (this.enrollCamStream) {
      this.stopEnrollCam();
      return;
    }
    try {
      this.enrollCamStream = await navigator.mediaDevices.getUserMedia({
        video: { width: { ideal: 480 }, height: { ideal: 360 }, facingMode: "user" },
      });
      this.els.enrollVideo.srcObject = this.enrollCamStream;
      this.els.enrollCamHint.classList.add("hidden");
      this.els.enrollToggleCamBtn.textContent = "Fermer Caméra";
    } catch (err) {
      this.showEnrollError(`Caméra indisponible : ${err.message}`);
    }
  }

  stopEnrollCam() {
    if (this.enrollCamStream) {
      this.enrollCamStream.getTracks().forEach((t) => t.stop());
      this.enrollCamStream = null;
      this.els.enrollVideo.srcObject = null;
      this.els.enrollCamHint.classList.remove("hidden");
      this.els.enrollToggleCamBtn.textContent = "Ouvrir Caméra";
    }
  }

  async captureEnrollFace() {
    if (!this.enrollCamStream) {
      await this.toggleEnrollCam();
      if (!this.enrollCamStream) return;
      await new Promise((r) => setTimeout(r, 300));
    }
    if (this.enrollFaces.length >= 6) return;
    const frame = captureVideoFrame(this.els.enrollVideo);
    this.enrollFaces.push(frame);
    this.renderEnrollBiometrics();
  }

  async importEnrollFaces(event) {
    const files = Array.from(event.target.files || []);
    event.target.value = "";
    for (const file of files) {
      if (this.enrollFaces.length >= 6) break;
      const b64 = await fileToBase64(file);
      this.enrollFaces.push(b64);
    }
    this.renderEnrollBiometrics();
  }

  async recordEnrollVoice() {
    if (this.enrollVoices.length >= 5) return;
    this.els.enrollRecordVoiceBtn.disabled = true;
    this.els.enrollRecordVoiceBtn.textContent = "Enregistrement...";
    try {
      const { audioB64, durationSeconds } = await recordWavSample(2200);
      this.enrollVoices.push({ audioB64, label: `Micro #${this.enrollVoices.length + 1} (${durationSeconds}s)` });
      this.renderEnrollBiometrics();
    } catch (err) {
      this.showEnrollError(err.message);
    } finally {
      this.els.enrollRecordVoiceBtn.disabled = false;
      this.els.enrollRecordVoiceBtn.textContent = "Enregistrer Voix (2,2 s)";
    }
  }

  async importEnrollVoices(event) {
    const files = Array.from(event.target.files || []);
    event.target.value = "";
    for (const file of files) {
      if (this.enrollVoices.length >= 5) break;
      const b64 = await fileToBase64(file);
      this.enrollVoices.push({ audioB64: b64, label: file.name });
    }
    this.renderEnrollBiometrics();
  }

  renderEnrollBiometrics() {
    this.els.enrollFaceCount.textContent = String(this.enrollFaces.length);
    this.els.enrollFaceThumbs.innerHTML = this.enrollFaces
      .map((src, idx) => `<img src="${src}" alt="Capture ${idx + 1}" />`)
      .join("");

    this.els.enrollVoiceCount.textContent = String(this.enrollVoices.length);
    this.els.enrollVoiceChips.innerHTML = this.enrollVoices
      .map((v) => `<span class="voice-chip">${escapeHtml(v.label)}</span>`)
      .join("");
  }

  showEnrollError(msg) {
    this.els.enrollSuccessBox.classList.add("hidden");
    this.els.enrollErrorBox.textContent = msg;
    this.els.enrollErrorBox.classList.remove("hidden");
  }

  async submitEnrollment(event) {
    event.preventDefault();
    this.els.enrollErrorBox.classList.add("hidden");
    this.els.enrollSuccessBox.classList.add("hidden");

    if (this.enrollFaces.length === 0 || this.enrollVoices.length === 0) {
      this.showEnrollError("Veuillez fournir au moins 1 capture faciale ET 1 capture vocale pour la double authentification 2FA.");
      return;
    }

    try {
      const res = await apiRequest(
        "/api/admin/users",
        {
          method: "POST",
          body: JSON.stringify({
            full_name: this.els.enrollFullName.value.trim(),
            user_id: this.els.enrollUserId.value.trim() || null,
            department: this.els.enrollDepartment.value.trim(),
            role_label: this.els.enrollRole.value.trim(),
            email: this.els.enrollEmail.value.trim(),
            notes: this.els.enrollNotes.value.trim(),
            face_images_b64: this.enrollFaces,
            voice_audios_b64: this.enrollVoices.map((v) => v.audioB64),
          }),
        },
        this.token
      );

      this.els.enrollSuccessBox.textContent = `Utilisateur « ${res.user.full_name} » enrôlé dans SQLite avec templates 2FA chiffrés.`;
      this.els.enrollSuccessBox.classList.remove("hidden");
      this.els.enrollForm.reset();
      this.enrollFaces = [];
      this.enrollVoices = [];
      this.renderEnrollBiometrics();
      this.stopEnrollCam();
      await this.loadAll();
      this.selectedUserId = res.user.id;
      if (this.onHardwareUpdate) this.onHardwareUpdate();
    } catch (err) {
      this.showEnrollError(err.message);
    }
  }

  // --- Logs & KPIs ---

  async loadLogs() {
    const filter = this.els.logResultFilter.value;
    const qs = filter ? `?result=${encodeURIComponent(filter)}` : "";
    const data = await apiRequest(`/api/admin/logs${qs}`, {}, this.token);
    const logs = data.logs || [];

    if (logs.length === 0) {
      this.els.logsTableBody.innerHTML = `<tr><td colspan="8" class="muted-text">Aucun événement enregistré.</td></tr>`;
      return;
    }

    this.els.logsTableBody.innerHTML = logs
      .map((l) => {
        const fScore = l.face_score !== null && l.face_score !== undefined ? `${(l.face_score * 100).toFixed(0)}%` : "—";
        const vScore = l.voice_score !== null && l.voice_score !== undefined ? `${(l.voice_score * 100).toFixed(0)}%` : "—";
        const badgeCls = l.result === "GRANTED" || l.result === "ENROLLED" || l.result === "FACTOR1_OK" ? "ok" : "warn";
        return `
          <tr>
            <td>${formatDate(l.timestamp)}</td>
            <td><code>${escapeHtml(l.event_type)}</code></td>
            <td>${escapeHtml(l.user_name || l.user_id || "Inconnu")}</td>
            <td>${escapeHtml(l.modality)}</td>
            <td><code>${fScore} / ${vScore}</code></td>
            <td>${l.latency_ms !== null && l.latency_ms !== undefined ? `${l.latency_ms} ms` : "—"}</td>
            <td><span class="badge ${badgeCls}">${escapeHtml(l.result)}</span></td>
            <td>${escapeHtml(l.reason)}</td>
          </tr>
        `;
      })
      .join("");
  }

  async loadMetrics() {
    const data = await apiRequest("/api/admin/settings", {}, this.token);
    const m = data.metrics;
    this.els.kpiReady.textContent = `${m.ready_2fa_users} / ${m.total_users}`;
    this.els.kpiSuccess.textContent = `${m.success_rate_pct} %`;
    this.els.kpiLatency.textContent = `${m.avg_latency_ms} ms`;
    this.els.kpiSpoof.textContent = String(m.spoof_blocked_count);
  }

  async handleSeedDemo() {
    this.els.seedDemoBtn.disabled = true;
    this.els.seedDemoBtn.textContent = "Chargement...";
    try {
      await apiRequest("/api/admin/seed-demo", { method: "POST" }, this.token);
      await this.loadAll();
      if (this.onHardwareUpdate) this.onHardwareUpdate();
    } finally {
      this.els.seedDemoBtn.disabled = false;
      this.els.seedDemoBtn.textContent = "Charger profils démo";
    }
  }

  async handleForceLock() {
    await apiRequest("/api/admin/actuator/lock", { method: "POST" }, this.token);
    if (this.onHardwareUpdate) this.onHardwareUpdate();
    await this.loadLogs();
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDate(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString("fr-FR", {
      day: "2-digit",
      month: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}
