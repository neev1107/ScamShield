/**
 * ScamShield — ai-bridge.js
 * ---------------------------------------------------------------------------
 * Connects the existing local engine (script.js) to the Gemini backend.
 *
 * PRIVACY CONTRACT:
 *   - PRIVATE MODE (default): zero network calls. This file does nothing.
 *   - AI MODE: only after explicit consent, and only the message text
 *     plus a summary of local findings is POSTed to OUR server, which
 *     forwards it to Google Gemini. The user is told this every time.
 *   - If the backend is down, key-less, or the model misbehaves, the
 *     local verdict stands and a notice is shown. Never a blank screen.
 * ---------------------------------------------------------------------------
 */
'use strict';

(function () {
  const MODE_KEY = 'scamshield-mode';        // 'private' | 'ai'
  const CONSENT_KEY = 'scamshield-ai-consent';

  let mode = 'private';
  let consented = false;
  let aiOnline = false;      // backend reachable AND key configured
  let healthChecked = false;

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  /* ================= 1. Mode & consent ================= */

  function loadState() {
    try {
      mode = sessionStorage.getItem(MODE_KEY) === 'ai' ? 'ai' : 'private';
      consented = sessionStorage.getItem(CONSENT_KEY) === '1';
    } catch { /* private browsing — defaults */ }
  }

  function saveState() {
    try {
      sessionStorage.setItem(MODE_KEY, mode);
      if (consented) sessionStorage.setItem(CONSENT_KEY, '1');
    } catch { /* ignore */ }
  }

  function setHeaderStatus() {
    const el = $('headerStatusText');
    if (!el) return;
    if (mode === 'ai' && aiOnline) {
      el.textContent = 'Hybrid mode — messages are sent to Google Gemini when you analyze';
      el.parentElement.classList.add('status-ai');
    } else {
      el.textContent = 'Local detection engine — no data leaves your browser';
      el.parentElement.classList.remove('status-ai');
    }
  }

  function renderToggle() {
    const privateBtn = $('modePrivate');
    const aiBtn = $('modeAI');
    if (!privateBtn || !aiBtn) return;
    privateBtn.classList.toggle('active', mode === 'private');
    aiBtn.classList.toggle('active', mode === 'ai');
    aiBtn.disabled = !aiOnline;
    aiBtn.title = aiOnline
      ? 'Send the message to Google Gemini for contextual AI analysis'
      : 'AI mode unavailable — server offline or no API key configured. Local analysis still works.';
  }

  function requestConsent() {
    const overlay = $('consentOverlay');
    if (!overlay) { mode = 'private'; renderToggle(); return; }
    overlay.hidden = false;
  }

  function consentDecision(enable) {
    const overlay = $('consentOverlay');
    if (overlay) overlay.hidden = true;
    if (enable) {
      consented = true;
      mode = 'ai';
    } else {
      mode = 'private';
    }
    saveState();
    renderToggle();
    setHeaderStatus();
  }

  function switchMode(target) {
    if (target === 'ai') {
      if (!aiOnline) return; // button is disabled anyway
      if (!consented) { requestConsent(); return; }
      mode = 'ai';
    } else {
      mode = 'private';
    }
    saveState();
    renderToggle();
    setHeaderStatus();
    // Clear any previous AI result when switching modes.
    const panel = $('aiResultContent');
    if (panel) { panel.hidden = true; panel.innerHTML = ''; }
  }

  /* ================= 2. Health check ================= */

  async function checkHealth() {
    try {
      const res = await fetch('/api/health', { method: 'GET' });
      const data = await res.json();
      aiOnline = Boolean(data && data.aiEnabled);
    } catch {
      aiOnline = false; // server not running (file:// or offline)
    }
    healthChecked = true;
    renderToggle();
    setHeaderStatus();
  }

  /* ================= 3. AI analysis call ================= */

  function buildLocalSummary(localResult) {
    return {
      score: localResult.score,
      category: localResult.category,
      families: [], // not needed by the prompt; kept for forward-compat
      urlTraits: (localResult.urls || [])
        .filter(u => u.suspicious)
        .slice(0, 6)
        .map(u => (u.traits || []).join('; ').slice(0, 120)),
    };
  }

  async function analyze(text, localResult, channel) {
    const panel = $('aiResultContent');
    if (!panel || mode !== 'ai') return;

    panel.hidden = false;
    panel.innerHTML =
      '<div class="ai-loading"><div class="spinner spinner-dark"></div> Gemini contextual analysis running…</div>';

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 25000);

    try {
      const res = await fetch('/api/ai-analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text: text,
          channel: channel,
          localSummary: buildLocalSummary(localResult),
        }),
        signal: controller.signal,
      });
      clearTimeout(timeout);

      const data = await res.json();

      if (!res.ok || !data.ok) {
        renderFailure(data && data.error);
        return;
      }

      renderResult(localResult, data.ai);
    } catch (err) {
      clearTimeout(timeout);
      renderFailure(null);
    }
  }

  function renderFailure(message) {
    const panel = $('aiResultContent');
    if (!panel) return;
    panel.hidden = false;
    panel.innerHTML =
      '<div class="ai-notice">⚠️ ' + esc(message || 'AI analysis is unavailable right now.') +
      ' The local rule-based analysis above is unaffected.</div>';
  }

  /* ================= 4. Rendering the AI result ================= */

  const CATEGORY_LABELS = {
    upi_fraud: 'UPI payment fraud', kyc_fraud: 'Fake KYC demand',
    aadhaar_pan: 'Aadhaar / PAN impersonation', electricity: 'Electricity disconnection scam',
    digital_arrest: 'Digital arrest / fake police', courier_fee: 'Fake courier fee',
    bank_phishing: 'Bank phishing', prize_lottery: 'Prize / lottery bait',
    delivery_fraud: 'Delivery fee fraud', impersonation: 'Impersonation',
    investment_scam: 'Investment scam', romance_scam: 'Romance scam',
    job_scam: 'Job scam', phishing_link: 'Phishing link',
    not_a_scam: 'Not a scam', other: 'Uncategorized',
  };

  function renderResult(localResult, ai) {
    const rec = window.ScamShieldReconcile
      ? window.ScamShieldReconcile.reconcile(localResult, ai)
      : null;
    if (!rec) return renderFailure('Reconciliation unavailable');

    const parts = [];

    // Hybrid verdict banner.
    parts.push(`
      <div class="hybrid-banner hybrid-${rec.final.category}">
        <div>
          <div class="hybrid-label">HYBRID VERDICT (rules + AI)</div>
          <div class="hybrid-title">
            ${rec.final.category === 'high' ? '🚨' : rec.final.category === 'medium' ? '⚠️' : '✅'}
            ${rec.final.category === 'high' ? 'High risk' : rec.final.category === 'medium' ? 'Medium risk' : 'Low risk'}
            — score ${rec.final.score}/100
          </div>
        </div>
        ${rec.aiRaised ? '<span class="hybrid-badge">AI raised this verdict</span>' : ''}
        ${rec.urlEvidenceOverride ? '<span class="hybrid-badge">Local URL evidence confirmed</span>' : ''}
      </div>`);

    // Disagreement (transparent, never hidden).
    if (rec.disagreement) {
      parts.push(`
        <div class="ai-disagreement">
          <strong>⚖️ Engines disagree</strong>
          <p>Rule engine: <b>${rec.disagreement.localCategory}</b> · AI engine: <b>${rec.disagreement.aiCategory}</b>. ${esc(rec.disagreement.note)}</p>
        </div>`);
    }

    // AI findings.
    const tactics = (ai.manipulationTactics || []).map(t =>
      `<span class="tactic-chip">${esc(t)}</span>`).join('');
    const langs = (ai.languagesDetected || []).map(l =>
      `<span class="lang-chip">🌐 ${esc(l)}</span>`).join('');

    parts.push(`
      <div class="ai-findings">
        <div class="ai-head">
          <span class="ai-cat-chip">${esc(CATEGORY_LABELS[ai.category] || ai.category)}</span>
          <span class="ai-conf">AI: ${esc(ai.isScam)} · confidence ${esc(ai.confidence)} · score ${ai.riskScore}/100</span>
        </div>
        ${tactics || langs ? `<div class="ai-chips">${tactics}${langs}</div>` : ''}
        <p class="ai-explanation">${esc(ai.explanation)}</p>
        ${ai.evidence && ai.evidence.length ? `
          <div class="signals-title">🔍 AI evidence (quotes verified against the message)</div>
          ${ai.evidence.map(ev => `
            <div class="ai-evidence">
              <div class="ai-claim">${esc(ev.claim)}</div>
              ${ev.quote ? `<div class="ai-quote">"${esc(ev.quote)}"</div>` : ''}
            </div>`).join('')}` : ''}
        ${ai.recommendations && ai.recommendations.length ? `
          <div class="recommendation">
            <strong>💡 AI safety actions</strong>
            <ul class="action-list">${ai.recommendations.map(r => `<li>${esc(r)}</li>`).join('')}</ul>
          </div>` : ''}
      </div>`);

    // Disclosure.
    parts.push(`
      <div class="result-disclaimer">
        ✨ AI-Assisted mode: the message text and local findings were sent to Google Gemini
        via the ScamShield server for this analysis. Nothing is stored. Switch to 🔒 Private
        mode to keep all analysis in your browser.
      </div>`);

    const panel = $('aiResultContent');
    panel.hidden = false;
    panel.innerHTML = parts.join('');
  }

  /* ================= 5. Wire up on load ================= */

  function init() {
    loadState();
    setHeaderStatus();

    const privateBtn = $('modePrivate');
    const aiBtn = $('modeAI');
    if (privateBtn) privateBtn.addEventListener('click', () => switchMode('private'));
    if (aiBtn) aiBtn.addEventListener('click', () => switchMode('ai'));

    const consentYes = $('consentYes');
    const consentNo = $('consentNo');
    if (consentYes) consentYes.addEventListener('click', () => consentDecision(true));
    if (consentNo) consentNo.addEventListener('click', () => consentDecision(false));

    // If a session was left in AI mode, restore the UI (consent already given).
    renderToggle();
    checkHealth();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  // Public hook consumed by script.js's runAnalysis().
  window.__scamshieldAI = {
    isEnabled: () => mode === 'ai' && aiOnline,
    analyze,
  };
})();
