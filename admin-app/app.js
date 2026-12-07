(function () {
  'use strict';

  const STORAGE_KEY = 'dp_admin_vault_v1';
  const INACTIVITY_MS = 10 * 60 * 1000;

  const state = {
    unlockedVault: null, // { masterKeyHex, pcs: [{ id, name }] }
    currentPin: null,
    activeTab: 'otp',
    setupMode: 'create', // 'create' | 'import'
    authError: '',
    lastActivityAt: Date.now(),

    // OTP state
    otpPcInput: '',
    otpTtl: 2,
    otpAccess: 15,
    forceNewOtp: false,
    activeOtpByPc: {},
    lastSlotByPc: {},
    otpNotice: '',
    currentOtpView: null,

    // Setup / SOS state
    setupPcId: '',
    setupPcLabel: '',
    setupAddToList: true,
    setupKeyOut: '',
    setupErr: '',

    sosPcId: '',
    sosRef: '',
    sosCodeOut: '',
    sosErr: '',

    // Vault / Export state
    exportOut: '',
    vaultMsg: '',
    vaultErr: ''
  };

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatMMSS(totalSec) {
    const s = Math.max(0, Math.floor(totalSec));
    const m = String(Math.floor(s / 60)).padStart(2, '0');
    const r = String(s % 60).padStart(2, '0');
    return `${m}:${r}`;
  }

  function loadStoredEnvelope() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  }

  function saveVaultToStorage() {
    if (!state.unlockedVault || !state.currentPin) return;
    const envelope = DPCrypto.encryptObjectWithPin(state.unlockedVault, state.currentPin);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
  }

  function touchActivity() {
    state.lastActivityAt = Date.now();
  }

  function lockVault() {
    state.unlockedVault = null;
    state.currentPin = null;
    state.exportOut = '';
    state.vaultMsg = '';
    state.vaultErr = '';
    state.authError = '';
    render();
  }

  function copyText(text, btnId) {
    if (!text) return;
    const done = () => {
      const el = btnId ? document.getElementById(btnId) : null;
      if (el) {
        const orig = el.textContent;
        el.textContent = 'Copied ✓';
        setTimeout(() => { el.textContent = orig; }, 1400);
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, cb) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
    if (cb) cb();
  }

  // =========================================================================
  // Auth / First-Time Vault Setup & Unlock
  // =========================================================================
  function createNewVault() {
    const pin1 = (document.getElementById('newPin1')?.value || '').trim();
    const pin2 = (document.getElementById('newPin2')?.value || '').trim();
    if (pin1.length < 4 || pin1.length > 12) {
      state.authError = 'App PIN must be 4 to 12 characters/digits.';
      render();
      return;
    }
    if (pin1 !== pin2) {
      state.authError = 'PINs do not match.';
      render();
      return;
    }
    state.unlockedVault = {
      masterKeyHex: DPCrypto.generateMasterKeyHex(),
      pcs: []
    };
    state.currentPin = pin1;
    state.authError = '';
    saveVaultToStorage();
    touchActivity();
    render();
  }

  function importVaultBackup() {
    const rawBackup = (document.getElementById('importBackupText')?.value || '').trim();
    const transferPin = (document.getElementById('importTransferPin')?.value || '').trim();
    const newAppPin = (document.getElementById('importNewPin')?.value || '').trim();

    if (!rawBackup.startsWith('DPBACKUP1:')) {
      state.authError = 'Invalid backup string (must start with DPBACKUP1:).';
      render();
      return;
    }
    if (!transferPin || newAppPin.length < 4) {
      state.authError = 'Enter Transfer PIN and a new App PIN (min 4 chars).';
      render();
      return;
    }
    try {
      const b64 = rawBackup.slice('DPBACKUP1:'.length).trim();
      const envelope = JSON.parse(atob(b64));
      const payload = DPCrypto.decryptObjectWithPin(envelope, transferPin);
      if (!payload || !payload.masterKeyHex || payload.masterKeyHex.length !== 64) {
        throw new Error('Missing Master Key in backup.');
      }
      state.unlockedVault = {
        masterKeyHex: payload.masterKeyHex,
        pcs: Array.isArray(payload.pcs) ? payload.pcs : []
      };
      state.currentPin = newAppPin;
      state.authError = '';
      if (state.unlockedVault.pcs.length > 0) {
        state.otpPcInput = state.unlockedVault.pcs[0].id;
      }
      saveVaultToStorage();
      touchActivity();
      render();
    } catch (err) {
      state.authError = 'Import failed: ' + (err.message || 'Wrong Transfer PIN.');
      render();
    }
  }

  function handleBackupFileSelect(input) {
    const file = input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const box = document.getElementById('importBackupText');
      if (box) box.value = String(reader.result || '').trim();
    };
    reader.readAsText(file);
  }

  function unlockExistingVault() {
    const pin = (document.getElementById('unlockPinInput')?.value || '').trim();
    const envelope = loadStoredEnvelope();
    if (!envelope) {
      render();
      return;
    }
    try {
      const data = DPCrypto.decryptObjectWithPin(envelope, pin);
      state.unlockedVault = {
        masterKeyHex: data.masterKeyHex,
        pcs: Array.isArray(data.pcs) ? data.pcs : []
      };
      state.currentPin = pin;
      state.authError = '';
      if (!state.otpPcInput && state.unlockedVault.pcs.length > 0) {
        state.otpPcInput = state.unlockedVault.pcs[0].id;
      }
      touchActivity();
      render();
    } catch (_) {
      state.authError = 'Incorrect App PIN.';
      render();
    }
  }

  // =========================================================================
  // Core Actions (OTP, PCs, Setup Key, SOS, Vault Export)
  // =========================================================================
  function generateOtp() {
    touchActivity();
    const pcId = DPCrypto.normalizePcId(document.getElementById('otpPcInput')?.value || state.otpPcInput);
    if (!pcId) {
      state.otpNotice = 'Enter a valid PC Short ID (e.g. PC84A2).';
      render();
      return;
    }
    state.otpPcInput = pcId;
    state.otpTtl = Number(document.getElementById('otpTtlSelect')?.value || state.otpTtl);
    state.otpAccess = Number(document.getElementById('otpAccessSelect')?.value || state.otpAccess);
    const forceNew = Boolean(document.getElementById('forceNewOtpCheck')?.checked);

    const existing = state.activeOtpByPc[pcId];
    if (existing && existing.expiresAt > Date.now() && !forceNew) {
      existing.notice = 'Active OTP kept until expiry (check "Force New OTP" to override).';
      state.currentOtpView = existing;
      state.otpNotice = '';
      render();
      return;
    }

    const cfg = DPCrypto.OTP_CONFIGS.find((c) => c.ttl === state.otpTtl && c.access === state.otpAccess)
      || DPCrypto.OTP_CONFIGS[1];
    const nowSlot = Math.floor(Date.now() / 2000);
    const slot = Math.max(nowSlot, (state.lastSlotByPc[pcId] || 0) + 1);
    state.lastSlotByPc[pcId] = slot;

    const pcSecret = DPCrypto.derivePcSecret(state.unlockedVault.masterKeyHex, pcId);
    const otp = DPCrypto.generate8DigitOtp(pcSecret, pcId, slot, cfg.id);
    const created = {
      otp,
      pcId,
      ttl: cfg.ttl,
      access: cfg.access,
      expiresAt: Date.now() + cfg.ttl * 60 * 1000,
      notice: forceNew ? 'New OTP issued (replaced prior OTP).' : '',
      expiredCleared: false
    };
    state.activeOtpByPc[pcId] = created;
    state.currentOtpView = created;
    state.forceNewOtp = false;
    state.otpNotice = '';
    render();
  }

  function addOrUpdatePc() {
    touchActivity();
    const id = DPCrypto.normalizePcId(document.getElementById('addPcIdInput')?.value);
    const name = (document.getElementById('addPcNameInput')?.value || '').trim() || id;
    if (!id) return;
    const pcs = state.unlockedVault.pcs;
    const existing = pcs.find((p) => p.id === id);
    if (existing) {
      existing.name = name;
    } else {
      pcs.push({ id, name });
    }
    saveVaultToStorage();
    render();
  }

  function deletePc(id) {
    touchActivity();
    state.unlockedVault.pcs = state.unlockedVault.pcs.filter((p) => p.id !== id);
    saveVaultToStorage();
    render();
  }

  function selectPcForOtp(id) {
    touchActivity();
    state.otpPcInput = id;
    const active = state.activeOtpByPc[id];
    state.currentOtpView = (active && active.expiresAt > Date.now()) ? active : null;
    state.activeTab = 'otp';
    render();
  }

  function generateSetupKey() {
    touchActivity();
    const pcId = DPCrypto.normalizePcId(document.getElementById('setupPcIdInput')?.value);
    const label = (document.getElementById('setupPcLabelInput')?.value || '').trim() || pcId;
    const shouldAdd = Boolean(document.getElementById('setupAddListCheck')?.checked);
    if (!pcId) {
      state.setupErr = 'Enter a valid New PC ID (e.g. PC92K4).';
      render();
      return;
    }
    state.setupPcId = pcId;
    state.setupPcLabel = label;
    state.setupAddToList = shouldAdd;
    state.setupErr = '';
    state.setupKeyOut = DPCrypto.buildSetupPackage(state.unlockedVault.masterKeyHex, pcId);

    if (shouldAdd && !state.unlockedVault.pcs.some((p) => p.id === pcId)) {
      state.unlockedVault.pcs.push({ id: pcId, name: label });
      saveVaultToStorage();
    }
    render();
  }

  function generateSosCode() {
    touchActivity();
    const pcId = DPCrypto.normalizePcId(document.getElementById('sosPcIdInput')?.value);
    const ref = (document.getElementById('sosRefInput')?.value || '').replace(/\D/g, '');
    if (!pcId || !ref) {
      state.sosErr = 'Enter both PC ID and 4-digit Recovery Ref from PC.';
      render();
      return;
    }
    state.sosPcId = pcId;
    state.sosRef = ref;
    state.sosErr = '';
    const pcSecret = DPCrypto.derivePcSecret(state.unlockedVault.masterKeyHex, pcId);
    state.sosCodeOut = DPCrypto.generateRecoveryCode(pcSecret, pcId, ref);
    render();
  }

  function exportMasterBackup() {
    touchActivity();
    const appPin = (document.getElementById('expAppPin')?.value || '').trim();
    const transferPin = (document.getElementById('expTransferPin')?.value || '').trim();
    state.vaultMsg = '';
    state.vaultErr = '';

    if (appPin !== state.currentPin) {
      state.vaultErr = 'Current App PIN is incorrect.';
      render();
      return;
    }
    if (transferPin.length < 4) {
      state.vaultErr = 'Transfer PIN must be at least 4 characters.';
      render();
      return;
    }
    const envelope = DPCrypto.encryptObjectWithPin(state.unlockedVault, transferPin);
    state.exportOut = 'DPBACKUP1:' + btoa(JSON.stringify(envelope));
    state.vaultMsg = 'Encrypted backup generated. Share ONLY with your trusted 2nd Admin Phone + Transfer PIN.';
    render();
  }

  function downloadBackupFile() {
    if (!state.exportOut) return;
    const blob = new Blob([state.exportOut], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `drive-protector-backup-${new Date().toISOString().slice(0, 10)}.dpkey`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function changeAppPin() {
    touchActivity();
    const cur = (document.getElementById('chgCurPin')?.value || '').trim();
    const next1 = (document.getElementById('chgNewPin1')?.value || '').trim();
    const next2 = (document.getElementById('chgNewPin2')?.value || '').trim();
    state.vaultMsg = '';
    state.vaultErr = '';
    if (cur !== state.currentPin) {
      state.vaultErr = 'Current App PIN is incorrect.';
      render();
      return;
    }
    if (next1.length < 4 || next1 !== next2) {
      state.vaultErr = 'New PINs must match and be at least 4 characters.';
      render();
      return;
    }
    state.currentPin = next1;
    saveVaultToStorage();
    state.vaultMsg = 'App PIN updated & vault re-encrypted.';
    render();
  }

  function wipeVault() {
    if (!confirm('Erase encrypted Master Key & PC list from this phone? Make sure you have a backup first!')) return;
    localStorage.removeItem(STORAGE_KEY);
    state.unlockedVault = null;
    state.currentPin = null;
    state.activeOtpByPc = {};
    state.currentOtpView = null;
    state.exportOut = '';
    render();
  }

  // =========================================================================
  // Rendering
  // =========================================================================
  function render() {
    const root = document.getElementById('appRoot');
    const nav = document.getElementById('bottomNav');
    const lockBtn = document.getElementById('lockVaultBtn');
    const headerStatus = document.getElementById('vaultHeaderStatus');

    const stored = loadStoredEnvelope();

    // Case 1: Fresh phone — Setup / Import Vault
    if (!stored && !state.unlockedVault) {
      nav.classList.add('hidden');
      lockBtn.classList.add('hidden');
      headerStatus.textContent = 'First-Time Vault Setup';
      root.innerHTML = `
        <div class="card">
          <div class="grid-2">
            <button type="button" id="modeCreateBtn" class="btn ${state.setupMode === 'create' ? 'btn-primary' : ''}">New Admin Vault</button>
            <button type="button" id="modeImportBtn" class="btn ${state.setupMode === 'import' ? 'btn-primary' : ''}">2nd Phone Import</button>
          </div>

          ${state.setupMode === 'create' ? `
            <div class="card-title">Create Hidden Master Key Vault</div>
            <p class="muted">Generates a private 256-bit Master Key encrypted with your App PIN. It is never shown on screen or sent to PCs.</p>
            <div>
              <label class="field-label">Set App PIN (4–12 digits/chars)</label>
              <input id="newPin1" type="password" inputmode="numeric" placeholder="Enter PIN" />
            </div>
            <div>
              <label class="field-label">Confirm App PIN</label>
              <input id="newPin2" type="password" inputmode="numeric" placeholder="Re-enter PIN" />
            </div>
            ${state.authError ? `<div class="alert-error">${escapeHtml(state.authError)}</div>` : ''}
            <button type="button" id="createVaultBtn" class="btn btn-primary btn-full">Create Vault &amp; Start</button>
          ` : `
            <div class="card-title">Import Backup from Primary Phone</div>
            <p class="muted">Paste the encrypted backup text (or load a .dpkey file) and enter the Transfer PIN.</p>
            <div>
              <label class="field-label">Load .dpkey File (Optional)</label>
              <input id="importFile" type="file" accept=".dpkey,.txt" />
            </div>
            <div>
              <label class="field-label">Encrypted Backup Text (DPBACKUP1:...)</label>
              <textarea id="importBackupText" rows="3" class="mono" placeholder="DPBACKUP1:..."></textarea>
            </div>
            <div class="grid-2">
              <div>
                <label class="field-label">Transfer PIN</label>
                <input id="importTransferPin" type="password" placeholder="Transfer PIN" />
              </div>
              <div>
                <label class="field-label">New App PIN</label>
                <input id="importNewPin" type="password" inputmode="numeric" placeholder="App PIN" />
              </div>
            </div>
            ${state.authError ? `<div class="alert-error">${escapeHtml(state.authError)}</div>` : ''}
            <button type="button" id="importVaultBtn" class="btn btn-primary btn-full">Decrypt &amp; Import Vault</button>
          `}
        </div>
      `;

      document.getElementById('modeCreateBtn').onclick = () => { state.setupMode = 'create'; state.authError = ''; render(); };
      document.getElementById('modeImportBtn').onclick = () => { state.setupMode = 'import'; state.authError = ''; render(); };
      if (state.setupMode === 'create') {
        document.getElementById('createVaultBtn').onclick = createNewVault;
      } else {
        document.getElementById('importFile').onchange = (e) => handleBackupFileSelect(e.target);
        document.getElementById('importVaultBtn').onclick = importVaultBackup;
      }
      return;
    }

    // Case 2: Locked Vault
    if (stored && !state.unlockedVault) {
      nav.classList.add('hidden');
      lockBtn.classList.add('hidden');
      headerStatus.textContent = 'Vault Locked';
      root.innerHTML = `
        <div class="card">
          <div class="card-title">Unlock Admin Vault</div>
          <p class="muted">Enter your App PIN to unlock the Master Key and generate 8-digit PC OTPs.</p>
          <div>
            <label class="field-label">App PIN</label>
            <input id="unlockPinInput" type="password" inputmode="numeric" placeholder="Enter App PIN" />
          </div>
          ${state.authError ? `<div class="alert-error">${escapeHtml(state.authError)}</div>` : ''}
          <button type="button" id="unlockVaultBtn" class="btn btn-primary btn-full">Unlock Vault</button>
        </div>
      `;
      document.getElementById('unlockVaultBtn').onclick = unlockExistingVault;
      document.getElementById('unlockPinInput').onkeydown = (e) => { if (e.key === 'Enter') unlockExistingVault(); };
      return;
    }

    // Case 3: Unlocked App
    nav.classList.remove('hidden');
    lockBtn.classList.remove('hidden');
    headerStatus.textContent = `${state.unlockedVault.pcs.length} PC(s) • Vault Unlocked`;

    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === state.activeTab);
    });

    if (state.activeTab === 'otp') {
      const currentPc = DPCrypto.normalizePcId(state.otpPcInput);
      const activeForPc = state.activeOtpByPc[currentPc];
      if (activeForPc && activeForPc.expiresAt <= Date.now()) {
        delete state.activeOtpByPc[currentPc];
        if (state.currentOtpView && state.currentOtpView.pcId === currentPc) {
          state.currentOtpView = { expiredCleared: true, pcId: currentPc };
        }
      }
      const view = state.currentOtpView;
      const secLeft = (view && !view.expiredCleared) ? Math.max(0, Math.floor((view.expiresAt - Date.now()) / 1000)) : 0;

      const pcOptions = state.unlockedVault.pcs.map((p) =>
        `<option value="${escapeHtml(p.id)}">${escapeHtml(p.id)} — ${escapeHtml(p.name)}</option>`
      ).join('');

      root.innerHTML = `
        <div class="card">
          ${state.unlockedVault.pcs.length > 0 ? `
            <div>
              <label class="field-label">Quick Select Saved PC</label>
              <select id="otpSavedPcSelect">
                <option value="">-- Choose saved PC --</option>
                ${pcOptions}
              </select>
            </div>
          ` : ''}

          <div>
            <label class="field-label">PC Short ID</label>
            <input id="otpPcInput" type="text" class="mono upper" value="${escapeHtml(state.otpPcInput)}" placeholder="e.g. PC84A2" />
          </div>

          <div class="grid-2">
            <div>
              <label class="field-label">OTP Valid For</label>
              <select id="otpTtlSelect">
                <option value="2" ${state.otpTtl === 2 ? 'selected' : ''}>2 Minutes</option>
                <option value="5" ${state.otpTtl === 5 ? 'selected' : ''}>5 Minutes</option>
              </select>
            </div>
            <div>
              <label class="field-label">Panel Session</label>
              <select id="otpAccessSelect">
                <option value="10" ${state.otpAccess === 10 ? 'selected' : ''}>10 Minutes</option>
                <option value="15" ${state.otpAccess === 15 ? 'selected' : ''}>15 Minutes</option>
              </select>
            </div>
          </div>

          <label class="check-row">
            <input id="forceNewOtpCheck" type="checkbox" ${state.forceNewOtp ? 'checked' : ''} />
            <span>Force New OTP before expiry (Admin override)</span>
          </label>

          ${state.otpNotice ? `<div class="alert-error">${escapeHtml(state.otpNotice)}</div>` : ''}

          <button type="button" id="genOtpBtn" class="btn btn-primary btn-full">Generate 8-Digit OTP</button>
        </div>

        ${(view && !view.expiredCleared && secLeft > 0) ? `
          <div class="card">
            <div class="otp-display">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <span class="muted">For <strong class="mono" style="color:var(--text)">${escapeHtml(view.pcId)}</strong></span>
                <span id="otpLiveTimer" class="badge badge-warning mono">Valid ${formatMMSS(secLeft)}</span>
              </div>
              <div class="otp-digits mono">${escapeHtml(view.otp)}</div>
              <div class="muted">Unlocks PC Control Panel for ${view.access} min • Single-use</div>
              ${view.notice ? `<div class="muted" style="color:#fbbf24;">${escapeHtml(view.notice)}</div>` : ''}
            </div>
            <button type="button" id="copyOtpBtn" class="btn btn-full">Copy 8-Digit OTP</button>
          </div>
        ` : (view && view.expiredCleared ? `
          <div class="empty-box">
            <div class="alert-error">OTP Expired &amp; Cleared (${escapeHtml(view.pcId)})</div>
            <div style="margin-top:4px;">Expired OTP is no longer displayed or usable.</div>
          </div>
        ` : `
          <div class="empty-box">
            Enter a PC Short ID and tap <strong>Generate 8-Digit OTP</strong>.
          </div>
        `)}
      `;

      const sel = document.getElementById('otpSavedPcSelect');
      if (sel) {
        sel.value = state.unlockedVault.pcs.some((p) => p.id === currentPc) ? currentPc : '';
        sel.onchange = () => {
          if (!sel.value) return;
          state.otpPcInput = sel.value;
          const active = state.activeOtpByPc[sel.value];
          state.currentOtpView = (active && active.expiresAt > Date.now()) ? active : null;
          render();
        };
      }
      document.getElementById('otpPcInput').oninput = (e) => {
        state.otpPcInput = e.target.value.toUpperCase();
      };
      document.getElementById('forceNewOtpCheck').onchange = (e) => {
        state.forceNewOtp = e.target.checked;
      };
      document.getElementById('genOtpBtn').onclick = generateOtp;
      const copyBtn = document.getElementById('copyOtpBtn');
      if (copyBtn) copyBtn.onclick = () => copyText(view.otp, 'copyOtpBtn');
    } else if (state.activeTab === 'pcs') {
      const listHtml = state.unlockedVault.pcs.length === 0
        ? `<div class="empty-box">No PCs saved yet. Add a PC below or create one via Setup / SOS tab.</div>`
        : state.unlockedVault.pcs.map((p) => `
            <div class="pc-row">
              <div>
                <div class="mono" style="font-weight:700;">${escapeHtml(p.id)}</div>
                <div class="muted">${escapeHtml(p.name)}</div>
              </div>
              <div style="display:flex;gap:6px;">
                <button type="button" class="btn btn-primary btn-sm" data-usepc="${escapeHtml(p.id)}">OTP →</button>
                <button type="button" class="btn btn-danger btn-sm" data-delpc="${escapeHtml(p.id)}">✕</button>
              </div>
            </div>
          `).join('');

      root.innerHTML = `
        <div class="card">
          <div class="card-title">Saved Windows PCs</div>
          ${listHtml}
        </div>
        <div class="card">
          <div class="card-title">Add / Rename PC</div>
          <div class="grid-2">
            <div>
              <label class="field-label">PC Short ID</label>
              <input id="addPcIdInput" type="text" class="mono upper" placeholder="PC84A2" />
            </div>
            <div>
              <label class="field-label">Label</label>
              <input id="addPcNameInput" type="text" placeholder="Office-PC-1" />
            </div>
          </div>
          <button type="button" id="savePcBtn" class="btn btn-primary btn-full">Save PC</button>
        </div>
      `;

      document.getElementById('savePcBtn').onclick = addOrUpdatePc;
      document.querySelectorAll('[data-usepc]').forEach((b) => {
        b.onclick = () => selectPcForOtp(b.dataset.usepc);
      });
      document.querySelectorAll('[data-delpc]').forEach((b) => {
        b.onclick = () => deletePc(b.dataset.delpc);
      });
    } else if (state.activeTab === 'sos') {
      root.innerHTML = `
        <div class="card">
          <div class="card-title">1. New PC Setup Key (1-Time Install)</div>
          <p class="muted">Enter the New PC Short ID shown in the Windows Setup Wizard to generate its derived pairing key.</p>
          <div class="grid-2">
            <div>
              <label class="field-label">New PC ID</label>
              <input id="setupPcIdInput" type="text" class="mono upper" value="${escapeHtml(state.setupPcId)}" placeholder="PC92K4" />
            </div>
            <div>
              <label class="field-label">Label</label>
              <input id="setupPcLabelInput" type="text" value="${escapeHtml(state.setupPcLabel)}" placeholder="Shop-PC-3" />
            </div>
          </div>
          <label class="check-row">
            <input id="setupAddListCheck" type="checkbox" ${state.setupAddToList ? 'checked' : ''} />
            <span>Also save this PC to My PCs list</span>
          </label>
          ${state.setupErr ? `<div class="alert-error">${escapeHtml(state.setupErr)}</div>` : ''}
          <button type="button" id="genSetupBtn" class="btn btn-primary btn-full">Generate Setup Key</button>
          ${state.setupKeyOut ? `
            <div class="otp-display">
              <div class="muted">Paste into <strong class="mono">${escapeHtml(state.setupPcId)}</strong> Setup Wizard:</div>
              <div class="mono" style="font-size:13px;font-weight:700;word-break:break-all;">${escapeHtml(state.setupKeyOut)}</div>
              <button type="button" id="copySetupBtn" class="btn btn-sm">Copy Setup Key</button>
            </div>
          ` : ''}
        </div>

        <div class="card">
          <div class="card-title">2. Emergency Recovery / Uninstall (SOS)</div>
          <p class="muted">Clock-independent code for broken PC clocks, permanent Show All, or authorizing uninstall.</p>
          <div class="grid-2">
            <div>
              <label class="field-label">PC ID</label>
              <input id="sosPcIdInput" type="text" class="mono upper" value="${escapeHtml(state.sosPcId)}" placeholder="PC84A2" />
            </div>
            <div>
              <label class="field-label">4-Digit Ref</label>
              <input id="sosRefInput" type="text" inputmode="numeric" maxlength="4" class="mono" value="${escapeHtml(state.sosRef)}" placeholder="7319" />
            </div>
          </div>
          ${state.sosErr ? `<div class="alert-error">${escapeHtml(state.sosErr)}</div>` : ''}
          <button type="button" id="genSosBtn" class="btn btn-full">Generate Recovery Code</button>
          ${state.sosCodeOut ? `
            <div class="otp-display">
              <div class="muted">SOS Code for <strong class="mono">${escapeHtml(state.sosPcId)}</strong> (Ref ${escapeHtml(state.sosRef)})</div>
              <div class="otp-digits mono">${escapeHtml(state.sosCodeOut)}</div>
              <button type="button" id="copySosBtn" class="btn btn-sm">Copy Recovery Code</button>
            </div>
          ` : ''}
        </div>
      `;

      document.getElementById('genSetupBtn').onclick = generateSetupKey;
      document.getElementById('genSosBtn').onclick = generateSosCode;
      const cs = document.getElementById('copySetupBtn');
      if (cs) cs.onclick = () => copyText(state.setupKeyOut, 'copySetupBtn');
      const csos = document.getElementById('copySosBtn');
      if (csos) csos.onclick = () => copyText(state.sosCodeOut, 'copySosBtn');
    } else {
      root.innerHTML = `
        <div class="card">
          <div class="card-title">Export Encrypted Backup (Multi-Phone Sync)</div>
          <p class="muted">Master Key stays hidden and encrypted. Enter your App PIN and set a Transfer PIN to share with a 2nd trusted Admin Phone.</p>
          <div class="grid-2">
            <div>
              <label class="field-label">Current App PIN</label>
              <input id="expAppPin" type="password" inputmode="numeric" placeholder="App PIN" />
            </div>
            <div>
              <label class="field-label">Transfer PIN</label>
              <input id="expTransferPin" type="password" placeholder="Min 4 chars" />
            </div>
          </div>
          <button type="button" id="exportVaultBtn" class="btn btn-primary btn-full">Generate Encrypted Backup</button>
          ${state.exportOut ? `
            <div class="otp-display" style="text-align:left;">
              <div class="muted">Encrypted Backup String (needs Transfer PIN to import):</div>
              <textarea readonly rows="3" class="mono" style="font-size:12px;">${escapeHtml(state.exportOut)}</textarea>
              <div class="grid-2">
                <button type="button" id="copyBackupBtn" class="btn btn-sm">Copy Backup Text</button>
                <button type="button" id="dlBackupBtn" class="btn btn-sm">Download .dpkey</button>
              </div>
            </div>
          ` : ''}
        </div>

        <div class="card">
          <div class="card-title">Change App PIN</div>
          <div>
            <label class="field-label">Current PIN</label>
            <input id="chgCurPin" type="password" inputmode="numeric" />
          </div>
          <div class="grid-2">
            <div>
              <label class="field-label">New PIN</label>
              <input id="chgNewPin1" type="password" inputmode="numeric" />
            </div>
            <div>
              <label class="field-label">Confirm New PIN</label>
              <input id="chgNewPin2" type="password" inputmode="numeric" />
            </div>
          </div>
          <button type="button" id="chgPinBtn" class="btn btn-full">Update App PIN</button>
        </div>

        ${state.vaultMsg ? `<div class="alert-success">${escapeHtml(state.vaultMsg)}</div>` : ''}
        ${state.vaultErr ? `<div class="alert-error">${escapeHtml(state.vaultErr)}</div>` : ''}

        <div class="card">
          <button type="button" id="wipeVaultBtn" class="btn btn-danger btn-full">Wipe Vault from This Phone</button>
        </div>
      `;

      document.getElementById('exportVaultBtn').onclick = exportMasterBackup;
      document.getElementById('chgPinBtn').onclick = changeAppPin;
      document.getElementById('wipeVaultBtn').onclick = wipeVault;
      const cb = document.getElementById('copyBackupBtn');
      if (cb) cb.onclick = () => copyText(state.exportOut, 'copyBackupBtn');
      const dl = document.getElementById('dlBackupBtn');
      if (dl) dl.onclick = downloadBackupFile;
    }
  }

  // Event Wiring & Live Countdown
  document.getElementById('lockVaultBtn').onclick = lockVault;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.onclick = () => {
      touchActivity();
      state.activeTab = btn.dataset.tab;
      render();
    };
  });

  setInterval(() => {
    if (state.unlockedVault && Date.now() - state.lastActivityAt > INACTIVITY_MS) {
      lockVault();
      return;
    }
    if (state.unlockedVault && state.activeTab === 'otp' && state.currentOtpView && !state.currentOtpView.expiredCleared) {
      const s = Math.max(0, Math.floor((state.currentOtpView.expiresAt - Date.now()) / 1000));
      if (s === 0) {
        delete state.activeOtpByPc[state.currentOtpView.pcId];
        state.currentOtpView = { expiredCleared: true, pcId: state.currentOtpView.pcId };
        render();
      } else {
        const el = document.getElementById('otpLiveTimer');
        if (el) el.textContent = `Valid ${formatMMSS(s)}`;
      }
    }
  }, 1000);

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    });
  }

  render();
})();
