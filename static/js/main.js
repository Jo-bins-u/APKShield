/* APKShield — main.js */

// ── Flash auto-dismiss ──────────────────────────────────────
document.querySelectorAll('.flash-close').forEach(btn => {
  btn.addEventListener('click', () => {
    const el = btn.closest('.flash');
    el.style.opacity = '0'; el.style.transform = 'translateY(-8px)';
    setTimeout(() => el.remove(), 200);
  });
});
setTimeout(() => {
  document.querySelectorAll('.flash').forEach(f => {
    f.style.transition = 'opacity 0.5s'; f.style.opacity = '0';
    setTimeout(() => f.remove(), 500);
  });
}, 5000);

// ── MobSF status check ──────────────────────────────────────
let mobsfAvailable = false;
async function checkMobSF() {
  try {
    const res  = await fetch('/api/mobsf-status');
    const data = await res.json();
    mobsfAvailable = !!data.available;
    const indicator = document.getElementById('mobsfIndicator');
    const label     = document.getElementById('dualLabel');
    if (indicator) {
      indicator.textContent = mobsfAvailable ? '🟢 MobSF Online' : '🔴 MobSF Offline';
      indicator.style.color = mobsfAvailable ? 'var(--success)' : 'var(--muted)';
    }
    if (label) label.style.opacity = mobsfAvailable ? '1' : '0.4';
  } catch(e) {}
}
checkMobSF();

// ── File upload ─────────────────────────────────────────────
const uploadArea    = document.getElementById('uploadArea');
const fileInput     = document.getElementById('fileInput');
const scanBtn       = document.getElementById('scanBtn');
const selectedFileEl= document.getElementById('selectedFile');
const errorBoxEl    = document.getElementById('errorBox');
const resultsEl     = document.getElementById('results');

if (uploadArea) {
  uploadArea.addEventListener('click', () => fileInput && fileInput.click());
  uploadArea.addEventListener('dragover', e => { e.preventDefault(); uploadArea.classList.add('dragover'); });
  uploadArea.addEventListener('dragleave', () => uploadArea.classList.remove('dragover'));
  uploadArea.addEventListener('drop', e => {
    e.preventDefault(); uploadArea.classList.remove('dragover');
    const f = e.dataTransfer.files[0]; if (f) handleFile(f);
  });
}
if (fileInput) fileInput.addEventListener('change', () => { if (fileInput.files[0]) handleFile(fileInput.files[0]); });

function handleFile(file) {
  if (!file.name.toLowerCase().endsWith('.apk')) { showError('Please select a .apk file.'); return; }
  if (file.size > 100 * 1024 * 1024) { showError('File too large — max 100 MB.'); return; }
  hideError();
  if (selectedFileEl) {
    const nameEl = selectedFileEl.querySelector('#fileName');
    if (nameEl) nameEl.textContent = file.name + ' (' + (file.size/1048576).toFixed(2) + ' MB)';
    selectedFileEl.classList.add('show');
  }
  if (scanBtn) { scanBtn.classList.add('ready'); scanBtn._file = file; }
}

// ── Scan ────────────────────────────────────────────────────
if (scanBtn) {
  scanBtn.addEventListener('click', async () => {
    const file = scanBtn._file;
    if (!file) { showError('Please select an APK file first.'); return; }
    hideError();
    if (resultsEl) resultsEl.classList.remove('show');

    const modeToggle = document.getElementById('modeToggle');
    const mode = (modeToggle && modeToggle.checked && mobsfAvailable) ? 'dual' : 'model_only';

    showLoading(true, mode);

    try {
      const formData = new FormData();
      formData.append('apk', file);
      formData.append('mode', mode);

      const res  = await fetch('/scan', { method: 'POST', body: formData });
      const data = await res.json();
      showLoading(false);

      if (data.error) { showError(data.error); return; }
      renderResults(data);
    } catch (err) {
      showLoading(false);
      showError('Network error — make sure the APKShield server is running.');
      console.error(err);
    }
  });
}

// ── Render scan results ─────────────────────────────────────
function renderResults(data) {
  if (!resultsEl) return;

  // Safely pull values with fallbacks
  const model      = data.model      || {};
  const mobsf      = data.mobsf      || null;
  const cmp        = data.comparison || null;

  const verdict    = model.verdict    || 'UNKNOWN';
  const riskScore  = (model.risk_score != null) ? model.risk_score : '—';
  const findings   = Array.isArray(model.findings) ? model.findings : [];
  const perms      = model.permissions || {};
  const combos     = Array.isArray(perms.combos) ? perms.combos : [];

  const vc    = verdictClass(verdict);
  const color = verdictColor(vc);

  // ── Verdict card ────────────────────────────────────────
  let html = `
    <div class="verdict-card verdict-${vc}">
      <div class="verdict-badge">${verdictIcon(vc)} VERDICT</div>
      <div class="verdict-body">
        <div class="verdict-text">
          <h2 style="color:${color};margin:0 0 10px;">${verdict}</h2>
          <p class="verdict-rec">${verdictRec(vc)}</p>
          ${data.scan_mode === 'dual' ? '<span class="badge badge-info" style="margin-top:12px;display:inline-flex;">⚡ Dual Engine</span>' : ''}
        </div>
        <div style="display:flex;gap:20px;align-items:center;flex-wrap:wrap;">
          <div style="text-align:center;">
            <div class="score-ring" style="--ring-color:${color}">
              <span class="score-num">${riskScore}</span>
              <span class="score-lbl">RISK</span>
            </div>
            <div style="font-family:var(--mono);font-size:0.62rem;color:var(--muted);margin-top:6px;">APKShield Model</div>
          </div>
          ${mobsf && mobsf.available && mobsf.risk_score != null ? `
          <div style="text-align:center;">
            <div class="score-ring" style="--ring-color:${verdictColor(verdictClass(mobsf.verdict || ''))}">
              <span class="score-num">${mobsf.risk_score}</span>
              <span class="score-lbl">RISK</span>
            </div>
            <div style="font-family:var(--mono);font-size:0.62rem;color:var(--muted);margin-top:6px;">MobSF Engine</div>
          </div>` : ''}
        </div>
      </div>
    </div>`;

  // ── Info grid ───────────────────────────────────────────
  html += `
    <div class="result-grid">
      <div class="result-info-card"><span class="info-label">APP NAME</span><span class="info-value">${data.app_name || '—'}</span></div>
      <div class="result-info-card"><span class="info-label">PACKAGE</span><span class="info-value mono" style="font-size:0.85rem;">${data.package_name || '—'}</span></div>
      <div class="result-info-card"><span class="info-label">FILE SIZE</span><span class="info-value">${data.file_size || '—'}</span></div>
      <div class="result-info-card"><span class="info-label">SHA-256</span><span class="info-value mono" style="font-size:0.7rem;">${data.sha256 ? data.sha256.slice(0,32) + '…' : '—'}</span></div>
      <div class="result-info-card"><span class="info-label">PERMISSIONS</span><span class="info-value">${perms.dangerous || 0} dangerous / ${perms.total || 0} total</span></div>
      <div class="result-info-card"><span class="info-label">SCAN ID</span><span class="info-value mono">#${data.scan_id || '—'}</span></div>
    </div>`;

  // ── Findings ────────────────────────────────────────────
  if (findings.length > 0) {
    html += `
      <div class="findings-block">
        <span class="section-label">🔎 ANALYSIS FINDINGS</span>
        <div class="findings-list" style="margin-top:12px;">
          ${findings.map(f => `<div class="finding-row">${f}</div>`).join('')}
        </div>
      </div>`;
  }

  // ── Dangerous combo alerts ──────────────────────────────
  if (combos.length > 0) {
    html += `
      <div class="findings-block" style="border-color:rgba(255,61,90,0.35);background:rgba(255,61,90,0.05);">
        <span class="section-label" style="color:var(--danger);">🚨 DANGEROUS PERMISSION COMBINATIONS</span>
        <div class="findings-list" style="margin-top:12px;">
          ${combos.map(c => `<div class="finding-row" style="border-color:rgba(255,61,90,0.2);background:rgba(255,61,90,0.07);">${c}</div>`).join('')}
        </div>
      </div>`;
  }

  // ── Comparison panel ────────────────────────────────────
  if (cmp) {
    const agr = cmp.agreement_level || 'UNKNOWN';
    const agrColors = { HIGH:'var(--success)', GOOD:'var(--accent)', MODERATE:'var(--warning)', LOW:'var(--danger)' };
    const ac = agrColors[agr] || 'var(--muted)';
    html += `
      <div class="findings-block" style="border-color:rgba(0,212,255,0.2);">
        <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-bottom:16px;">
          <div>
            <span class="section-label" style="color:${ac};margin-bottom:4px;">⚖ ENGINE COMPARISON — ${agr} AGREEMENT</span>
            <div style="color:var(--text2);font-size:0.88rem;margin-top:4px;">${cmp.comparison_note || ''}</div>
          </div>
          <div style="text-align:center;">
            <div style="font-family:var(--mono);font-size:1.8rem;color:${ac};">${cmp.agreement_pct || 0}%</div>
            <div style="font-size:0.72rem;color:var(--muted);">agreement</div>
          </div>
        </div>
        <div style="display:flex;gap:14px;flex-wrap:wrap;">
          <div style="flex:1;min-width:130px;padding:14px;background:var(--surface2);border-radius:8px;">
            <div style="font-family:var(--mono);font-size:0.62rem;color:var(--muted);margin-bottom:6px;">🤖 APKSHIELD MODEL</div>
            <div style="font-family:var(--mono);font-size:1.5rem;">${cmp.model_risk_score ?? '—'}</div>
            <div style="font-size:0.78rem;color:var(--muted);">${cmp.model_verdict || '—'}</div>
          </div>
          <div style="flex:1;min-width:130px;padding:14px;background:var(--surface2);border-radius:8px;">
            <div style="font-family:var(--mono);font-size:0.62rem;color:var(--muted);margin-bottom:6px;">🔬 MOBSF ENGINE</div>
            <div style="font-family:var(--mono);font-size:1.5rem;">${cmp.mobsf_risk_score ?? '—'}</div>
            <div style="font-size:0.78rem;color:var(--muted);">${cmp.mobsf_verdict || '—'} (security: ${cmp.mobsf_security_score ?? '—'}/100)</div>
          </div>
          <div style="flex:1;min-width:130px;padding:14px;background:var(--surface2);border-radius:8px;">
            <div style="font-family:var(--mono);font-size:0.62rem;color:var(--muted);margin-bottom:6px;">SCORE DELTA</div>
            <div style="font-family:var(--mono);font-size:1.5rem;">±${cmp.score_delta ?? '—'}</div>
            <div><span class="badge ${cmp.verdict_match ? 'badge-success' : 'badge-danger'}">${cmp.verdict_match ? '✔ Verdicts Match' : '✖ Verdicts Differ'}</span></div>
          </div>
        </div>
      </div>`;
  }

  // ── Action buttons ──────────────────────────────────────
  html += `
    <div class="result-actions">
      <a href="/scan-details/${data.scan_id}" class="btn btn-primary">📄 Full Details</a>
      <a href="/my-scans" class="btn btn-outline">📋 My Scans</a>
      <a href="/dashboard" class="btn btn-outline">📊 Dashboard</a>
      <button class="btn btn-outline" onclick="resetScan()">🔄 Scan Another</button>
    </div>`;

  resultsEl.innerHTML = `<div class="container" style="padding-top:40px;">${html}</div>`;
  resultsEl.classList.add('show');
  setTimeout(() => resultsEl.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
}

// ── Reset ────────────────────────────────────────────────────
function resetScan() {
  if (resultsEl)     { resultsEl.classList.remove('show'); resultsEl.innerHTML = ''; }
  if (selectedFileEl)  selectedFileEl.classList.remove('show');
  if (scanBtn)       { scanBtn.classList.remove('ready'); scanBtn._file = null; }
  if (fileInput)       fileInput.value = '';
  hideError();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

// ── Verdict helpers ──────────────────────────────────────────
function verdictClass(v) {
  if (!v) return 'safe';
  v = v.toUpperCase();
  if (v.includes('MALICIOUS') || v.includes('FAKE')) return 'danger';
  if (v.includes('SUSPICIOUS')) return 'warning';
  if (v.includes('RISKY'))      return 'caution';
  return 'safe';
}
function verdictColor(vc) {
  return { danger:'var(--danger)', warning:'var(--warning)', caution:'#ff7043', safe:'var(--success)' }[vc] || 'var(--success)';
}
function verdictIcon(vc) {
  return { danger:'🚨', warning:'⚠️', caution:'🔶', safe:'✅' }[vc] || '✅';
}
function verdictRec(vc) {
  return {
    danger:  'Do not install. Strong indicators of malware or tampering detected.',
    warning: 'Exercise caution. Multiple suspicious behaviors detected.',
    caution: 'Minor risks detected. Review permissions before installing.',
    safe:    'No significant threats found. APK appears clean.',
  }[vc] || '';
}

// ── Loading overlay ──────────────────────────────────────────
function showLoading(state, mode) {
  const overlay = document.getElementById('scanLoadingOverlay');
  if (!overlay) return;
  if (state) {
    overlay.style.display = 'flex';
    const sub = overlay.querySelector('.loading-sub');
    if (sub) sub.textContent = mode === 'dual' ? 'Running model + MobSF engines…' : 'Running static analysis engine…';
  } else {
    overlay.style.display = 'none';
  }
}
function showError(msg) { if (errorBoxEl) { errorBoxEl.textContent = msg; errorBoxEl.classList.add('show'); } }
function hideError()    { if (errorBoxEl) errorBoxEl.classList.remove('show'); }

// ── Mobile nav ───────────────────────────────────────────────
const menuToggle = document.getElementById('menuToggle');
const navMenu    = document.getElementById('navMenu');
if (menuToggle && navMenu) {
  menuToggle.addEventListener('click', () => {
    navMenu.classList.toggle('open');
    menuToggle.classList.toggle('open');
  });
}

// ── Tab switching (scan details) ─────────────────────────────
function switchTab(tabId) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  const panel = document.getElementById(tabId);
  const btn   = document.querySelector(`[data-tab="${tabId}"]`);
  if (panel) panel.classList.add('active');
  if (btn)   btn.classList.add('active');
}

// ── Admin delete confirm ─────────────────────────────────────
function confirmDelete(formId) {
  if (confirm('Are you sure? This action cannot be undone.')) {
    document.getElementById(formId).submit();
  }
}

// ── MobSF dual mode toggle ───────────────────────────────────
let dualModeOn = false;
function toggleMode() {
  if (!mobsfAvailable) return;
  dualModeOn = !dualModeOn;
  const toggle = document.getElementById('modeToggle');
  const track  = document.getElementById('toggleTrack');
  const thumb  = document.getElementById('toggleThumb');
  if (toggle) toggle.checked = dualModeOn;
  if (track)  track.style.background  = dualModeOn ? 'var(--accent)' : 'var(--border2)';
  if (thumb)  thumb.style.transform   = dualModeOn ? 'translateX(20px)' : 'translateX(0)';
}
