/**
 * ScamShield — script.js
 * Local, rule-based scam/phishing heuristic engine.
 * No external API calls; everything runs in the browser.
 */

'use strict';

/* ============================================================
   1. SAMPLE MESSAGES
   ============================================================ */
const SAMPLES = {
  bank: `Dear Customer, your account has been suspended due to unusual activity.
Verify your identity IMMEDIATELY or your account will be permanently closed within 24 hours.
Click here to restore access: http://192.168.1.44/secure-login-verify
Enter your card number, PIN and OTP to confirm your identity.
Failure to verify will result in legal action.`,

  prize: `CONGRATULATIONS! You have been selected as our LUCKY WINNER 🎉
You've won £5,000 in the National Lottery Weekly Draw!
To claim your prize, reply with your full name, home address, bank account details and a £50 processing fee.
Offer expires in 2 HOURS. Act NOW! Reply CLAIM to 88123.`,

  delivery: `Parcel notification: Your DHL package (ref#DHL-9820221) could not be delivered.
Reschedule your delivery by paying a £2.99 customs fee:
bit.ly/dhl-redelivery-secure-uk
Failure to pay within 48hrs will result in the package being returned.`,

  safe: `Hey! Just checking if you're still coming to dinner on Saturday?
Let me know if you need directions to the restaurant — I can send you a Google Maps link.
Looking forward to seeing you! 😊`,
};

/* ============================================================
   2. DETECTION RULES
   Each rule returns { triggered: boolean, evidence?: string }
   Rules are weighted by severity:
     high   → +30 points
     medium → +15 points
     low    → +8  points
     info   → +3  points
   ============================================================ */
const RULES = [
  /* ---- URGENCY & PRESSURE ---- */
  {
    id: 'urgency_time',
    name: 'Artificial time pressure',
    desc: 'Uses countdown language to panic the recipient.',
    severity: 'high',
    icon: '⏰',
    test(text) {
      const m = text.match(
        /\b(\d+\s*hours?|24\s*hrs?|48\s*hrs?|expire[sd]?|act\s+now|immediately|urgent|right\s+away|within\s+\d+)\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'urgency_threat',
    name: 'Threat of negative consequences',
    desc: 'Threatens account closure, legal action or fine.',
    severity: 'high',
    icon: '⚖️',
    test(text) {
      const m = text.match(
        /\b(legal\s+action|permanently\s+clos|suspended|blocked|terminated|arrested|prosecut|fined|penalty|consequences)\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },

  /* ---- FINANCIAL BAIT ---- */
  {
    id: 'financial_credentials',
    name: 'Requests financial credentials',
    desc: 'Asks for card number, PIN, CVV, sort code or bank details.',
    severity: 'high',
    icon: '💳',
    test(text) {
      const m = text.match(
        /\b(card\s+number|pin\s*code|cvv|sort\s+code|account\s+number|bank\s+details|account\s+details|routing\s+number)\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'financial_fee',
    name: 'Upfront fee or payment demanded',
    desc: 'Requests a payment to claim a prize or release a parcel.',
    severity: 'high',
    icon: '💰',
    test(text) {
      const m = text.match(
        /\b(processing\s+fee|customs\s+fee|release\s+fee|handling\s+fee|small\s+fee|pay\s+£|pay\s+\$|fee\s+of\s+[£$€])\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'financial_prize',
    name: 'Unsolicited prize or lottery win',
    desc: 'Claims the recipient has won money or a gift they did not enter.',
    severity: 'medium',
    icon: '🎁',
    test(text) {
      const m = text.match(
        /\b(you('ve)?\s+won|winner|lucky\s+draw|lottery|jackpot|cash\s+prize|gift\s+card|selected\s+(as|for)\s+(our|the)\s+(lucky|winner))\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },

  /* ---- SUSPICIOUS LINKS ---- */
  {
    id: 'link_ip_address',
    name: 'URL contains a raw IP address',
    desc: 'Legitimate services never use bare IP addresses in links.',
    severity: 'high',
    icon: '🌐',
    test(text) {
      const m = text.match(
        /https?:\/\/(\d{1,3}\.){3}\d{1,3}/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'link_shortener',
    name: 'URL shortener or redirect link',
    desc: 'Short links hide the real destination of a URL.',
    severity: 'medium',
    icon: '🔗',
    test(text) {
      const m = text.match(
        /\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|ow\.ly|is\.gd|buff\.ly|bl\.ink|short\.io)\/\S+/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'link_suspicious_tld',
    name: 'Suspicious or unusual domain suffix',
    desc: 'Uses a TLD or subdomain pattern common in phishing pages.',
    severity: 'medium',
    icon: '🕸️',
    test(text) {
      const m = text.match(
        /https?:\/\/[^\s]*(secure[-.]login|verify[-.]account|update[-.]info|confirm[-.]identity|account[-.]restore|customer[-.]portal|banking[-.]secure)/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },

  /* ---- IMPERSONATION ---- */
  {
    id: 'impersonate_bank',
    name: 'Impersonates a bank or financial institution',
    desc: 'Mentions a real bank name alongside a suspicious action.',
    severity: 'medium',
    icon: '🏦',
    test(text) {
      // Detect bank name + action verb in same message
      const hasBank = /\b(barclays|hsbc|lloyds|natwest|halifax|santander|monzo|starling|chase|citibank|wells\s*fargo|bank\s+of\s+america|paypal|revolut)\b/i.test(text);
      const hasAction = /\b(verify|confirm|update|click|login|suspended|blocked|access)\b/i.test(text);
      const m = text.match(/(barclays|hsbc|lloyds|natwest|halifax|santander|monzo|starling|chase|citibank|wells\s*fargo|bank\s+of\s+america|paypal|revolut)/i);
      return { triggered: hasBank && hasAction, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'impersonate_delivery',
    name: 'Impersonates a courier or delivery service',
    desc: 'Pretends to be DHL, FedEx, Royal Mail or similar.',
    severity: 'medium',
    icon: '📦',
    test(text) {
      const m = text.match(/\b(dhl|fedex|ups|royal\s+mail|hermes|evri|parcelforce|amazon\s+delivery|yodel)\b/i);
      const hasAction = /\b(fee|pay|click|reschedule|customs|failed|could\s+not|deliver)\b/i.test(text);
      return { triggered: !!m && hasAction, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'impersonate_gov',
    name: 'Impersonates a government or official body',
    desc: 'Uses government agency names to appear authoritative.',
    severity: 'high',
    icon: '🏛️',
    test(text) {
      const m = text.match(
        /\b(hmrc|irs|gov\.uk|gov\.com|nhs|dvla|tv\s+licen[sc]|inland\s+revenue|social\s+security|medicare|police|court\s+notice)\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },

  /* ---- CREDENTIAL HARVESTING ---- */
  {
    id: 'credential_password',
    name: 'Asks for a password or OTP',
    desc: 'Requests a one-time passcode, password or security code.',
    severity: 'high',
    icon: '🔑',
    test(text) {
      const m = text.match(
        /\b(password|passcode|one[-\s]time\s*(password|code)|otp|security\s+code|verification\s+code)\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'credential_personal',
    name: 'Asks for personal identity information',
    desc: 'Requests national ID, date of birth, full address or SSN.',
    severity: 'medium',
    icon: '🪪',
    test(text) {
      const m = text.match(
        /\b(date\s+of\s+birth|d\.?o\.?b|national\s+(id|insurance)|ssn|social\s+security|home\s+address|full\s+name\s+and\s+address|passport\s+number)\b/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },

  /* ---- LANGUAGE PATTERNS ---- */
  {
    id: 'lang_caps',
    name: 'Excessive use of capital letters',
    desc: 'Unusual capitalisation is a hallmark of scam messages.',
    severity: 'low',
    icon: '🔠',
    test(text) {
      // Count ratio of uppercase letters (excluding spaces/punctuation)
      const letters = text.replace(/[^a-zA-Z]/g, '');
      if (letters.length < 10) return { triggered: false };
      const upper = text.replace(/[^A-Z]/g, '').length;
      const ratio = upper / letters.length;
      return { triggered: ratio > 0.25, evidence: `${Math.round(ratio * 100)}% uppercase letters` };
    },
  },
  {
    id: 'lang_reply_premium',
    name: 'Premium-rate reply instruction',
    desc: 'Asks you to reply to a short code or premium number.',
    severity: 'medium',
    icon: '📲',
    test(text) {
      const m = text.match(/\b(reply\s+(YES|CLAIM|STOP|ACCEPT|WIN)|text\s+(YES|CLAIM)|call\s+(0900|09\d{8}))\b/i);
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'lang_too_good',
    name: 'Implausible reward claim',
    desc: 'Promises large sums of money or unrealistic rewards.',
    severity: 'low',
    icon: '🤑',
    test(text) {
      const m = text.match(
        /[£$€]\s*[\d,]{4,}|(\d{3,})\s*(pounds?|dollars?|euros?)/i
      );
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
  {
    id: 'lang_greeting_generic',
    name: 'Generic impersonal greeting',
    desc: 'Addresses recipient as "Dear Customer" rather than by name.',
    severity: 'low',
    icon: '👤',
    test(text) {
      const m = text.match(/\b(dear\s+(customer|user|client|sir|madam|account\s+holder))\b/i);
      return { triggered: !!m, evidence: m ? m[0] : undefined };
    },
  },
];

/* ============================================================
   3. SCORING ENGINE
   ============================================================ */
const WEIGHTS = { high: 30, medium: 15, low: 8, info: 3 };
const MAX_SCORE = 100;

function analyzeMessage(text) {
  const triggered = [];
  const clean = text.trim();

  for (const rule of RULES) {
    const result = rule.test(clean);
    if (result.triggered) {
      triggered.push({ ...rule, evidence: result.evidence });
    }
  }

  // Raw score (can exceed 100)
  const raw = triggered.reduce((sum, r) => sum + (WEIGHTS[r.severity] || 0), 0);
  const score = Math.min(Math.round(raw), MAX_SCORE);

  let level;
  if (score >= 50)      level = 'danger';
  else if (score >= 20) level = 'caution';
  else                  level = 'safe';

  return { score, level, signals: triggered };
}

/* ============================================================
   4. CHANNEL AUTO-DETECT
   ============================================================ */
function detectChannel(text) {
  if (/\b(subject:|from:|to:|cc:|bcc:|reply-to:)/i.test(text)) return 'email';
  if (/\b(whatsapp|wa\.me)\b/i.test(text)) return 'whatsapp';
  // SMS tends to be short
  if (text.length < 320) return 'sms';
  return 'email';
}

/* ============================================================
   5. SESSION STATS
   ============================================================ */
const stats = { total: 0, safe: 0, caution: 0, danger: 0 };

function bumpStats(level) {
  stats.total++;
  stats[level]++;
  document.getElementById('statTotal').textContent   = stats.total;
  document.getElementById('statSafe').textContent    = stats.safe;
  document.getElementById('statCaution').textContent = stats.caution;
  document.getElementById('statDanger').textContent  = stats.danger;
}

/* ============================================================
   6. RENDER RESULTS
   ============================================================ */
const LEVEL_META = {
  safe: {
    icon: '✅',
    title: 'Likely safe',
    label: 'No significant threat',
    barColor: '#22c55e',
    recommendation: 'No scam patterns were detected. Still, be cautious with links from unknown senders and never share passwords by text.',
  },
  caution: {
    icon: '⚠️',
    title: 'Suspicious',
    label: 'Review carefully',
    barColor: '#eab308',
    recommendation: 'This message shows warning signs. Do not click any links or reply with personal information. Contact the sender through an official channel to verify.',
  },
  danger: {
    icon: '🚨',
    title: 'High risk — likely scam',
    label: 'Do not engage',
    barColor: '#ef4444',
    recommendation: 'Multiple scam indicators detected. Do NOT click links, reply, call back or provide any information. Report this message to your carrier (forward to 7726) and delete it.',
  },
};

function buildResultHTML(score, level, signals, channel) {
  const meta = LEVEL_META[level];
  const channelLabel = channel === 'auto' ? 'auto-detect' : channel;

  // --- Risk banner ---
  const banner = `
    <div class="risk-banner risk-${level}">
      <div class="risk-icon">${meta.icon}</div>
      <div class="risk-info">
        <div class="risk-label">${meta.label}</div>
        <div class="risk-title">${meta.title}</div>
      </div>
      <div class="risk-score-wrap">
        <div class="risk-score">${score}</div>
        <div class="risk-score-label">risk score / 100</div>
      </div>
    </div>`;

  // --- Score bar ---
  const barHTML = `
    <div class="score-bar-wrap">
      <div class="score-bar-label">
        <span>Risk score</span>
        <span>${score} / 100</span>
      </div>
      <div class="score-bar-track">
        <div class="score-bar-fill" style="width: ${score}%; background: ${meta.barColor};"></div>
      </div>
    </div>`;

  // --- Signals ---
  let signalsHTML = '';
  if (signals.length > 0) {
    const items = signals.map(s => `
      <div class="signal-item severity-${s.severity}">
        <div class="signal-icon">${s.icon}</div>
        <div class="signal-body">
          <div class="signal-name">${s.name}</div>
          <div class="signal-desc">${s.desc}${s.evidence ? ` <em style="opacity:.7">(matched: "${escapeHTML(s.evidence)}")</em>` : ''}</div>
        </div>
        <div class="signal-badge severity-${s.severity}">${s.severity}</div>
      </div>`).join('');
    signalsHTML = `
      <div>
        <div class="signals-title">🚩 Threat signals detected (${signals.length})</div>
        <div class="signals-list">${items}</div>
      </div>`;
  } else {
    const checks = [
      'No urgency or pressure language found',
      'No financial credential requests detected',
      'No suspicious links or domains found',
      'No impersonation patterns detected',
      'Message tone appears normal',
    ];
    const items = checks.map(c => `<div class="safe-item">${escapeHTML(c)}</div>`).join('');
    signalsHTML = `
      <div>
        <div class="signals-title">✅ Safety checks passed</div>
        <div class="safe-signals">${items}</div>
      </div>`;
  }

  // --- Recommendation ---
  const recHTML = `
    <div class="recommendation">
      <strong>💡 Recommendation</strong>
      ${escapeHTML(meta.recommendation)}
    </div>`;

  return banner + barHTML + signalsHTML + recHTML;
}

function escapeHTML(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/* ============================================================
   7. UI WIRING
   ============================================================ */
const messageInput     = document.getElementById('messageInput');
const channelSelect    = document.getElementById('channelSelect');
const analyzeBtn       = document.getElementById('analyzeBtn');
const clearBtn         = document.getElementById('clearBtn');
const emptyState       = document.getElementById('emptyState');
const resultContent    = document.getElementById('resultContent');
const resultChannelBadge = document.getElementById('resultChannelBadge');

// Sample buttons
document.getElementById('sampleButtons').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-sample]');
  if (!btn) return;
  const key = btn.dataset.sample;
  if (SAMPLES[key]) {
    messageInput.value = SAMPLES[key];
    messageInput.focus();
  }
});

// Analyze
analyzeBtn.addEventListener('click', runAnalysis);

// Allow Ctrl+Enter to trigger analysis
messageInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runAnalysis();
});

// Clear
clearBtn.addEventListener('click', () => {
  messageInput.value = '';
  channelSelect.value = 'auto';
  showEmpty();
  messageInput.focus();
});

function showEmpty() {
  emptyState.hidden = false;
  resultContent.hidden = true;
  resultChannelBadge.hidden = true;
}

function runAnalysis() {
  const text = messageInput.value.trim();
  if (!text) {
    messageInput.focus();
    messageInput.style.borderColor = 'var(--red)';
    setTimeout(() => { messageInput.style.borderColor = ''; }, 1500);
    return;
  }

  // Brief "scanning" animation
  analyzeBtn.disabled = true;
  analyzeBtn.innerHTML = '<div class="spinner"></div> Scanning…';

  setTimeout(() => {
    // Determine channel
    let channel = channelSelect.value;
    if (channel === 'auto') channel = detectChannel(text);

    // Run heuristics
    const { score, level, signals } = analyzeMessage(text);

    // Update stats
    bumpStats(level);

    // Render
    resultContent.innerHTML = buildResultHTML(score, level, signals, channel);

    emptyState.hidden = true;
    resultContent.hidden = false;

    // Channel badge
    const channelLabels = { sms: '📱 SMS', whatsapp: '💬 WhatsApp', email: '📧 Email', auto: '🔍 Auto' };
    resultChannelBadge.textContent = channelLabels[channel] || channel;
    resultChannelBadge.hidden = false;

    // Reset button
    analyzeBtn.disabled = false;
    analyzeBtn.innerHTML = '🔍 Analyze Message';

    // Scroll results into view on mobile
    if (window.innerWidth < 700) {
      document.getElementById('resultsPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, 420); // small artificial delay makes it feel more considered
}
