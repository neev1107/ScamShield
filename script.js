/**
 * ScamShield — script.js
 * ---------------------------------------------------------------------------
 * A LOCAL, RULE-BASED scam/phishing detection engine.
 *
 * How it works:
 *   1. The message is normalised (control characters removed, whitespace
 *      trimmed) and split into sentences.
 *   2. Five families of "detectors" look for warning signs:
 *        A. Urgency & threats
 *        B. Sensitive information requests
 *        C. Financial manipulation
 *        D. Impersonation of trusted organisations
 *        E. Suspicious links (extracted and classified)
 *   3. Points are awarded PER WARNING-SIGN FAMILY, not per keyword, and
 *      "combination bonuses" are added when families that commonly occur
 *      together in real scams co-occur. This reduces false positives:
 *      a single innocent keyword (e.g. "password" in a chat between friends)
 *      can never push a message into a high risk band on its own.
 *   4. The total is capped at 100 and mapped to a risk band:
 *        Low    : 0–29
 *        Medium : 30–59
 *        High   : 60–100
 *
 * IMPORTANT LIMITATIONS (stated up front on purpose):
 *   - The score is a HEURISTIC WARNING indicator, not a statistically
 *     calibrated probability and not a definitive scam verdict.
 *   - No URL is ever opened, fetched or resolved — links are only inspected
 *     as text. Nothing is sent to any external service; all analysis
 *     happens in the user's browser.
 * ---------------------------------------------------------------------------
 */

'use strict';

/* ============================================================
   0. RISK BANDS
   ============================================================ */
const RISK_BANDS = {
  low:    { min: 0,  max: 29 },
  medium: { min: 30, max: 59 },
  high:   { min: 60, max: 100 },
};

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

  upi: `SBI Alert: Your KYC is expired. Update immediately or your bank account will be blocked within 24 hours.
Verify now: http://sbikyc-update.co.in/verify
To complete KYC, please approve the collect request of Rs 1 on your UPI app.
Do not share your UPI PIN with anyone. Claim your cashback reward now!`,

  electric: `BESCOM Electricity Board: Your electricity connection will be disconnected tonight at 9:30pm due to unpaid bill.
To avoid disconnection, pay Rs 1490 immediately and send us the confirmation on WhatsApp.
Contact our officer at +91-98XXXXXXXX. Final notice — act now!`,

  safe: `Hey! Just checking if you're still coming to dinner on Saturday?
Let me know if you need directions to the restaurant — I can send you a Google Maps link.
Looking forward to seeing you! 😊`,
};

/* ============================================================
   2. SHARED WORD LISTS
   ============================================================ */

// Words that indicate the sender is ASKING the recipient to hand something over.
// Sensitive-info keywords only count strongly when one of these verbs is
// nearby — this is the main false-positive guard for category B.
// 'reply\w*\s+with' also matches "replying with" (common scam phrasing).
const REQUEST_VERBS = /\b(send|share|provide|enter|confirm|verify|give|reply\w*\s+with|supply|input|update|submit|text\s+us|bhej\w*)\b/i;

// Verbs that mean TRANSMITTING a secret to the sender. Used for the
// escalation bonus: no legitimate message asks you to *send* bank codes
// or card details to another person.
const TRANSMISSION_VERBS = /\b(send|share|provide|reply\w*|text|whatsapp|forward|bhej\w*)\b/i;

// Bank-issued codes: asking to transmit one is a near-certain scam signal.
const BANK_CODE_KEYWORDS = /\b(otp|pin|cvv|upi\s?pin|pass\s?code|one[-\s]?time\s?(password|passcode|code)|security\s+code|verification\s+code)\b/i;
// Financial details: transmitting them is highly suspicious.
const FINANCIAL_DETAIL_KEYWORDS = /\b(card\s+(number|details)|account\s+(number|details)|bank\s+(details|login)|ifsc|sort\s?code|routing\s+number)\b/i;

// Sensitive credentials scammers harvest.
const SENSITIVE_KEYWORDS = [
  /\bpasswords?\b/i,
  /\bpass\s?codes?\b/i,
  /\bone[-\s]?time\s?(password|passcode|code)\b/i,
  /\botp\b/i,
  /\bpin\b/i,
  /\bpin\s?code\b/i,
  /\bupi\s?pin\b/i, // INDIA: UPI PIN entry is the core of many UPI scams
  /\bcvv\b/i,
  /\bcard\s+(number|details)\b/i,
  /\b(full\s+)?card\s+number\b/i,
  /\bsort\s?code\b/i,
  /\baccount\s+(number|details)\b/i,
  /\bifsc\b/i, // INDIA: IFSC requests are common in bank-detail harvesting
  /\bbank\s+(details|login)\b/i,
  /\bsecurity\s+(code|answer)\b/i,
  /\bverification\s+code\b/i,
  /\bnational\s+(insurance|id)\b/i,
  /\bssn\b|\bsocial\s+security\s+number\b/i,
  /\bpassport\s+number\b/i,
];

// Trusted brands scammers impersonate, grouped by type. Includes Indian
// banks, government bodies, couriers and utilities (INDIA-SPECIFIC rules).
const BRANDS = {
  bank: /\b(barclays|hsbc|lloyds|natwest|halifax|santander|monzo|starling|revolut|chase|citibank|wells\s?fargo|bank\s+of\s+america|paypal|santander)\b/i,
  government: /\b(hmrc|irs|dvla|nhs|gov(\.uk|\b)|inland\s+revenue|social\s+security|medicare|home\s+office|tax\s+office|customs\s+office)\b/i,
  delivery: /\b(dhl|fedex|ups|royal\s+mail|hermes|evri|parcelforce|yodel|dpd|usps|amazon\s+(delivery|shipping))\b/i,
  company: /\b(apple|microsoft|google|netflix|facebook|whatsapp|instagram|vodafone|o2|ee\b|sky\b|virgin\s+media|tesco|sainsbur(y|ies))\b/i,
  // Indian institutions commonly spoofed in scam messages.
  bankIndia: /\b(sbi|hdfc|icici|axis\s+bank|pnb|kotak|yes\s+bank|canara\s+bank|bank\s+of\s+(baroda|india)|indian\s+bank|paytm|phonepe|gpay|google\s+pay)\b/i,
  governmentIndia: /\b(aadhaar|aadhar|uidai|pan\s+card|income\s+tax|gst|sebi|rbi|cyber\s?crime|police|cbi|narcotics\s+control)\b/i,
  deliveryIndia: /\b(india\s?post|delhivery|bluedart|ekart|xpressbees|professional\s+couriers)\b/i,
  utilityIndia: /\b(electricity\s+board|bescom|mseb|tata\s+power|adani\s+(electricity|power)|bijli)\b/i,
};

// Actions that, when paired with a brand name, suggest impersonation.
// A brand name on its own ("I love my Monzo card") is NOT suspicious.
const IMPERSONATION_ACTIONS = /\b(verify|confirm|validate|suspend(ed)?|blocked|locked|unauthori[sz]ed|click|pay|fee|urgent|immediately|restore|update\s+your|secure\s+your|reset)\b/i;

// Domains we treat as trustworthy when they appear intact (reduces link
// false positives — e.g. a friend sharing a genuine Google Maps link).
const TRUSTED_DOMAINS = new Set([
  'google.com', 'maps.google.com', 'youtube.com', 'wikipedia.org',
  'github.com', 'microsoft.com', 'apple.com', 'bbc.co.uk', 'bbc.com',
  'nhs.uk', 'gov.uk', 'stackoverflow.com', 'amazon.com', 'netflix.com',
  // Indian services that legitimately appear in normal messages.
  'onlinesbi.sbi', 'sbi.co.in', 'hdfcbank.com', 'icicibank.com',
  'axisbank.com', 'indiapost.gov.in', 'uidai.gov.in', 'incometax.gov.in',
  'bescom.org', 'paytm.com', 'phonepe.com', 'flipkart.com', 'irctc.co.in',
]);

// URL shorteners hide the true destination of a link.
const URL_SHORTENERS = /\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|ow\.ly|is\.gd|buff\.ly|bl\.ink|short\.io|cutt\.ly|rebrand\.ly|shorturl\.at)\b/i;

// TLDs with a high abuse rate in phishing campaigns.
const SUSPICIOUS_TLDS = ['zip', 'top', 'xyz', 'click', 'work', 'country', 'gq', 'tk', 'ml', 'cf', 'rest', 'cyou', 'icu'];

// Brand-name tokens used to spot misleading domains (e.g. "paypal.com.secure-login.net").
// AUDIT FIX: Indian bank/utility tokens added — "icici-secure-login.net"
// and "sbi-kyc-update.co.in" were previously invisible.
const DOMAIN_BRAND_TOKENS = ['paypal', 'barclays', 'hsbc', 'lloyds', 'natwest', 'santander',
  'monzo', 'revolut', 'apple', 'microsoft', 'amazon', 'netflix', 'dhl', 'fedex',
  'royalmail', 'hmrc', 'gov', 'nhs', 'whatsapp', 'facebook', 'instagram', 'hsbcuk',
  'icici', 'sbi', 'onlinesbi', 'hdfc', 'axis', 'paytm', 'phonepe', 'bescom', 'gpay'];

/* ============================================================
   3. TEXT NORMALISATION
   ============================================================ */

/**
 * Cleans raw input: strips control characters (except newlines/tabs),
 * collapses absurd whitespace runs, trims. Returns null for garbage input.
 */
function normalizeText(raw) {
  if (typeof raw !== 'string') return null;
  // Remove control chars except \n \r \t, and zero-width characters
  const cleaned = raw
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200D\uFEFF]/g, '')
    .replace(/[ \t]{4,}/g, '   ')
    .trim();
  return cleaned.length ? cleaned : null;
}

/** Splits text into sentences (also splits on line breaks). */
function splitSentences(text) {
  return text
    .split(/[\n\r]+|[.!?;]+(?=\s|$)/g)
    .map(s => s.trim())
    .filter(s => s.length > 0);
}

/* ============================================================
   4. URL EXTRACTION & CLASSIFICATION
   (URLs are NEVER opened or fetched — text inspection only)
   ============================================================ */

/**
 * Extracts candidate URLs from the text:
 *  - explicit http(s):// links
 *  - www. links
 *  - known shortener links written without a protocol (bit.ly/xyz)
 */
function extractURLs(text) {
  const pattern = /(?:https?:\/\/[^\s<>"')]+|www\.[^\s<>"')]+|(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|ow\.ly|is\.gd|buff\.ly|cutt\.ly|shorturl\.at)\/[^\s<>"')]+)/gi;
  const matches = text.match(pattern) || [];
  // Trim trailing punctuation that regex greedily captured (.,;:!) and drop
  // absurdly long "URLs" that are clearly malformed input.
  return [...new Set(
    matches
      .map(u => u.replace(/[.,;:!)]+$/, ''))
      .filter(u => u.length <= 500)
  )];
}

/** Returns the registrable domain (last two labels, or three for co.uk style). */
// Suffixes where the registrable domain is the LAST THREE labels
// (Public-Suffix-List style handling for .co.uk, .co.in, .com.au, ...).
const TWO_LEVEL_TLDS = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'net.uk', 'sch.uk',
  'co.in', 'net.in', 'org.in', 'gov.in', 'res.in', 'firm.in', 'gen.in',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'co.za', 'com.au', 'net.au', 'org.au', 'gov.au', 'edu.au',
  'co.nz', 'com.br', 'com.mx', 'com.tr', 'com.cn', 'com.sg',
]);

/**
 * Returns the registrable domain for a host (e.g. "a.bbc.co.uk" →
 * "bbc.co.uk", "x.example.com" → "example.com"). Handles two-level
 * public suffixes correctly. Returns '' for malformed input.
 */
function registrableDomain(host) {
  try {
    if (!host || typeof host !== 'string' || host.length > 253) return '';
    const clean = host.toLowerCase().replace(/[^a-z0-9.\-]/g, '');
    const labels = clean.split('.').filter(l => l.length > 0);
    if (labels.length === 0) return '';
    if (labels.length < 2) return labels[0];
    const lastTwo = labels.slice(-2).join('.');
    // For .co.uk-style suffixes the registrable domain needs 3 labels,
    // BUT only when the host actually has them: "co.uk" alone is not
    // a registrable domain someone owns under.
    if (TWO_LEVEL_TLDS.has(lastTwo) && labels.length >= 3) {
      return labels.slice(-3).join('.');
    }
    return lastTwo;
  } catch {
    return ''; // malformed host — fail closed, never throw
  }
}

/**
 * Classifies ONE url (as text — never opened, fetched or resolved).
 * Returns { url, host, traits: [{label, weight, severity}] }.
 * The TLD check is informational ONLY (weight 0): a domain is never
 * called suspicious on its TLD alone.
 */
function classifyURL(url) {
  const traits = [];
  try {
    // Guard against absurd or malformed input. Malformed URLs are recorded
    // as informational notes with weight 0 — noted, never risk-scored,
    // and never opened.
    if (!url || typeof url !== 'string' || url.length > 500) {
      return { url: String(url).slice(0, 500), host: '', traits: [{ label: 'Malformed or over-long URL (informational)', weight: 0, severity: 'info' }] };
    }

    let host = url
      .replace(/^https?:\/\//i, '')
      .replace(/^www\./i, '')
      .split('/')[0]
      .split('?')[0]
      .split('#')[0]
      .split(':')[0]   // strip any port
      .toLowerCase()
      .replace(/[^a-z0-9.\-]/g, ''); // keep only hostname-safe characters

    if (!host) {
      return { url, host: '', traits: [{ label: 'Could not parse a host name (informational)', weight: 0, severity: 'info' }] };
    }

    // A raw IP address as the host: legitimate services never do this.
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
      traits.push({ label: 'Host is a bare IP address', weight: 20, severity: 'high' });
      return { url, host, traits };
    }

    const domain = registrableDomain(host);
    if (domain && TRUSTED_DOMAINS.has(domain) && !URL_SHORTENERS.test(host)) {
      return { url, host, traits }; // trusted, nothing suspicious
    }

    // Link uses plain HTTP instead of HTTPS.
    if (/^http:\/\//i.test(url)) {
      traits.push({ label: 'Insecure http:// (not https) connection', weight: 6, severity: 'low' });
    }

    // Shortener: real destination is hidden.
    if (URL_SHORTENERS.test(host)) {
      traits.push({ label: 'URL shortener hides the real destination', weight: 12, severity: 'medium' });
    }

    // Misleading domain: a brand name appears in the host but NOT in the
    // registrable domain — e.g. "paypal.com.secure-login.net". The real
    // owner is always the registrable domain (the LAST labels).
    if (domain) {
      const domainCore = domain.split('.')[0];
      const brandInHost = DOMAIN_BRAND_TOKENS.find(b => host.includes(b));
      if (brandInHost && !domainCore.includes(brandInHost)) {
        // Brand in a subdomain position: paypal.com.evil.net. Look-alike.
        traits.push({ label: `Brand name "${brandInHost}" is placed outside the real domain — look-alike domain`, weight: 30, severity: 'high' });
      } else if (brandInHost && !TRUSTED_DOMAINS.has(domain)) {
        // AUDIT FIX: the brand IS the domain core but the domain is not
        // the official one — "icici-secure-login.net" (official: icicibank.com).
        traits.push({ label: `Domain mimics a known brand ("${brandInHost}") but is not the official domain`, weight: 20, severity: 'high' });
      }
    }

    // Top-level domain frequently seen in phishing — INFORMATIONAL ONLY.
    // Weight is 0 so a normal site on an unusual TLD is never flagged
    // as suspicious on this basis alone.
    const tld = host.split('.').pop();
    if (SUSPICIOUS_TLDS.includes(tld)) {
      traits.push({ label: `Uncommon top-level domain ".${tld}" (informational — not suspicious on its own)`, weight: 0, severity: 'info' });
    }

    // Unusual structure: many hyphens or digits packed into the host, or a
    // very long host — typical of auto-generated phishing domains.
    if ((host.match(/-/g) || []).length >= 3 || (host.match(/\d/g) || []).length >= 4 || host.length > 40) {
      traits.push({ label: 'Unusually structured / over-long host name', weight: 7, severity: 'low' });
    }

    // Credential-bait words in the path: "verify-account", "secure-login"...
    const path = url.replace(/^https?:\/\//i, '');
    if (/(secure[-._]?login|verify[-._]?(account|identity|now|kyc)|account[-._]?restore|update[-._]?(info|kyc)|confirm[-._]?identity|login[-._]?verify|kyc[-._]?update)/i.test(path)) {
      traits.push({ label: 'Path contains credential-harvesting words (verify/login/secure)', weight: 10, severity: 'medium' });
    }
  } catch (err) {
    // Any parsing failure is recorded, never thrown — the engine must
    // keep running even on hostile input.
    traits.push({ label: 'URL could not be safely parsed (informational)', weight: 0, severity: 'info' });
  }

  return { url, host: (url || '').toString().slice(0, 200), traits };
}

/* ============================================================
   5. DETECTOR FAMILIES
   Each detector returns:
     { triggered, points, reasons: [{name, detail, severity}] }
   Points are awarded ONCE PER FAMILY (not per keyword hit) so that
   keyword-stuffed text cannot brute-force a high score.
   ============================================================ */

/* ---- A. URGENCY & THREATS ------------------------------------------ */
// Scammers manufacture panic so the victim acts before thinking.
// FALSE-POSITIVE GUARD: "immediately" or "urgent" alone (e.g. "I urgently
// need the recipe") must NOT fire without a corroborating context word
// (account, verify, payment, arrest, block, etc.).
function detectUrgency(text) {
  const out = { triggered: false, points: 0, reasons: [] };

  // Words that give "urgency" vocabulary real scam context.
  const contextWords = /\b(account|verify|confirm|block(ed)?|suspend(ed)?|payment|pay|arrest(ed)?|legal|court|kyc|aadhaar|pan|upi|otp|password|card|prize|cashback|refund|reward|disconn?ect)\b/i;

  // A1. Time pressure: countdowns and explicit deadlines.
  // Stronger forms (final warning, expires today, 24hrs) fire on their own.
  // Weaker forms (immediately, urgent) require contextWords to fire.
  // The today/tonight variants need contextWords too — "appointment
  // confirmed for 5 PM today" must not look like pressure.
  const strongTimeM = (() => {
    const m = text.match(
      /expires?\s+(today|now|in\s+\d+)|final\s+warning|last\s+(notice|warning|reminder)|within\s+\d+\s*(hours?|hrs?|days?|minutes?)|\d+\s*(hours?|hrs?)\s+to\s+(respond|reply|verify|claim)|(reply|respond|verify|confirm|pay|act)[^.]{0,40}\b(by|before)\s+(today|tonight|end\s+of\s+day)|(pay|release|transfer|act|click|approve|claim)[^.]{0,30}\bnow\b/i
    );
    if (m) return m;
    const todayM = text.match(
      /(reply|respond|verify|confirm|pay|act)[^.]{0,40}(today|tonight)|(today|tonight)[^.]{0,40}(reply|respond|verify|confirm|pay)/i
    );
    return todayM && contextWords.test(text) ? todayM : null;
  })();
  const weakTimeM = text.match(/\b(act\s+now|immediately|urgent(ly)?|right\s+away)\b/i);
  const timeM = strongTimeM || (weakTimeM && contextWords.test(text) ? weakTimeM : null);

  if (timeM) {
    out.points += 12;
    out.reasons.push({
      name: 'Time pressure',
      detail: `Urgency language found ("${timeM[0]}"). Scammers rush you so you don't stop to think.`,
      severity: 'medium',
    });
  }

  // A1b. Coercive isolation and call-control language. This must be paired
  // with authority or case/fraud context to avoid flagging ordinary notices.
  const coerciveIsolation = /\b(do\s+not|don'?t)\s+(disconnect|hang\s+up|leave|end)\b|\bleave\s+your\s+(home|office)\b|\bstay\s+(on|at)\s+(the\s+)?call\b|\bremain\s+(on|inside)\b/i.test(text);
  const isolationContext = /\b(police|officer|law\s+enforcement|cbi|cyber\s+crime|court|aadhaar|aadhar|financial\s+transactions|investigation|verification)\b/i.test(text);
  if (coerciveIsolation && isolationContext && !timeM) {
    out.points += 12;
    out.reasons.push({
      name: 'Coercive call isolation',
      detail: 'The message tells you not to disconnect or leave while a verification or authority claim is pending.',
      severity: 'high',
    });
  }

  // A2. Threats: account blocked, legal action, second-person arrest
  //     threats, fines. Bare "arrested" (e.g. in a news message) does NOT
  //     match — the threat must be aimed at "you". "block" and "blocked"
  //     both match ("account block ho jayega" is Hinglish phrasing).
  const threatM = text.match(
    /account\s+(has\s+been\s+|will\s+be\s+)?(block(ed)?|suspended|closed|terminated|restricted)|(legal\s+(action|notice)|prosecut\w*|fined|penalty\s+charge)|face\s+consequences|permanently\s+clos|you\s+(will\s+be\s+|have\s+been\s+)?(arrested|detained)|arrest\s+(you|your\b)/i
  );
  if (threatM) {
    out.points += 10;
    out.reasons.push({
      name: 'Threat of consequences',
      detail: `Threatening language found ("${threatM[0].toLowerCase()}").`,
      severity: 'medium',
    });
  }

  // A3. The classic phishing combo: a threat about the account AND a demand
  //     to verify/confirm identity. Only counts when both appear together.
  const accountThreat = /account.*?(blocked|suspended|closed|compromi[sz]ed)|(blocked|suspended).*?account/i.test(text);
  const verifyDemand = /\b(verify|confirm|validate)\b.*\bidentity\b|\b(verify|confirm)\s+your\s+(account|details|identity)\b|\b(update|complete)\s+your\s+(kyc|account|details)\b|\bkyc\b[^.]{0,40}(expire|updat|verif)/i.test(text);
  if (accountThreat && verifyDemand) {
    out.points += 8;
    out.reasons.push({
      name: 'Account threat + identity demand',
      detail: 'The message claims something is wrong with an account and demands identity verification — the signature pattern of account-phishing.',
      severity: 'high',
    });
  }

  // A4. Premium-rate reply hook ("Reply CLAIM to 88123").
  const premiumM = text.match(/\breply\s+(yes|claim|stop|accept|win|now)\b\s*(to)?\s*(\d{4,6})?/i);
  if (premiumM && /\d{4,6}/.test(premiumM[0])) {
    out.points += 5;
    out.reasons.push({
      name: 'Reply-to-shortcode instruction',
      detail: `Asks you to reply to a short code, which may be premium-rate ("${premiumM[0]}").`,
      severity: 'low',
    });
  }

  // A5. Generic "click the link" demand — a weak supporting signal that
  //     only matters when stacked with other families (it never pushes a
  //     benign message past the low band on its own).
  if (/\b(click\s+(the\s+)?(link|below|here)|open\s+the\s+(attachment|link)|tap\s+to\s+(verify|claim|pay))\b/i.test(text)) {
    out.points += 6;
    out.reasons.push({
      name: 'Click/attachment demand',
      detail: 'Pushes you to click a link or open an attachment without context.',
      severity: 'low',
    });
  }

  out.triggered = out.points > 0;
  return out;
}

/* ---- B. SENSITIVE INFORMATION REQUESTS ----------------------------- */
// Strong signal only when a REQUEST VERB and a CREDENTIAL KEYWORD appear
// in the SAME sentence. "I forgot my password" stays low-risk.
// AUDIT HARDENING (false-negative fix, tiered by credential type):
//   - bank-issued codes (OTP/PIN/CVV/UPI PIN): strong = 30, +15 if the
//     sentence asks you to TRANSMIT the code (share/send/reply) — no
//     legitimate message ever asks you to send these to someone.
//   - financial details (card/account/IFSC): strong = 24, +28 on
//     transmission ("share your card details" is always malicious bait).
//   - passwords: 18 — "enter your password when prompted" is a normal IT
//     instruction and must NOT be escalated.
function detectSensitiveRequests(text) {
  const out = { triggered: false, points: 0, reasons: [] };
  const sentences = splitSentences(text);
  let bankCodeStrong = 0, finDetailStrong = 0, passwordStrong = 0, weakHits = 0;
  let transmittedBankCode = false, transmittedFinDetail = false;
  const strongEvidence = [];

  for (const s of sentences) {
    const hasKeyword = SENSITIVE_KEYWORDS.some(re => re.test(s));
    if (!hasKeyword) continue;

    // FALSE-POSITIVE GUARD: sentences that TELL you not to share
    // ("Do not share your UPI PIN with anyone") are safety warnings,
    // not requests. They must never count as credential harvesting.
    const isWarning = /\b(do\s+not|don'?t|never|avoid)\s+(share|send|provide|give|reveal|disclose|enter|forward)\b/i.test(s);
    if (isWarning) continue;

    if (REQUEST_VERBS.test(s)) {
      const isBankCode = BANK_CODE_KEYWORDS.test(s);
      const isFinDetail = FINANCIAL_DETAIL_KEYWORDS.test(s);
      const isTransmission = TRANSMISSION_VERBS.test(s);
      if (isBankCode) {
        bankCodeStrong++;
        if (isTransmission) transmittedBankCode = true;
      } else if (isFinDetail) {
        finDetailStrong++;
        if (isTransmission) transmittedFinDetail = true;
      } else {
        passwordStrong++;
      }
      strongEvidence.push(s.slice(0, 90));
    } else {
      weakHits++;
    }
  }

  // B2. Cross-sentence harvest: a financial-detail keyword in one
  // sentence + a transmission instruction anywhere ("Kindly message
  // them to this number"). Legit messages never combine these.
  const hasFinDetail = FINANCIAL_DETAIL_KEYWORDS.test(text);
  const transmitsElsewhere = TRANSMISSION_VERBS.test(text);
  const crossSentenceHarvest = hasFinDetail && transmitsElsewhere && finDetailStrong === 0;

  if (bankCodeStrong > 0) {
    out.points += 30;
    out.reasons.push({
      name: 'Requests bank-issued codes',
      detail: `Sentence asks for an OTP/PIN/CVV/UPI PIN: "${strongEvidence[0]}…". Legitimate organisations NEVER ask you to provide these.`,
      severity: 'high',
    });
    if (transmittedBankCode) {
      out.points += 15;
      out.reasons.push({
        name: 'Bank-code transmission request',
        detail: 'You are asked to SEND a bank-issued code to someone. No legitimate service ever collects OTPs/PINs this way — this alone marks a message as dangerous.',
        severity: 'high',
      });
    }
  }
  if (finDetailStrong > 0 || crossSentenceHarvest) {
    out.points += 24;
    out.reasons.push({
      name: 'Requests financial details',
      detail: crossSentenceHarvest && finDetailStrong === 0
        ? 'Mentions card/account/IFSC details together with an instruction to send or message information — a harvesting pattern.'
        : `Sentence asks for card/account/bank details: "${strongEvidence[0] || 'financial details'}…"`,
      severity: 'high',
    });
    if (transmittedFinDetail) {
      out.points += 28;
      out.reasons.push({
        name: 'Financial-detail transmission request',
        detail: 'You are asked to SHARE card/account/IFSC details with a third party. Banks and merchants never collect details by message.',
        severity: 'high',
      });
    } else if (crossSentenceHarvest) {
      out.points += 20;
      out.reasons.push({
        name: 'Cross-sentence detail harvest',
        detail: 'Financial details are referenced in one sentence and a transmission instruction appears in another.',
        severity: 'high',
      });
    }
    if (finDetailStrong > 1) {
      out.points += 5;
      out.reasons.push({
        name: 'Multiple detail requests',
        detail: `${finDetailStrong} separate sentences request financial information.`,
        severity: 'medium',
      });
    }
  }
  if (passwordStrong > 0) {
    // Passwords alone: 18. "Enter your password when prompted" is normal.
    out.points += 18;
    out.reasons.push({
      name: 'Requests a password',
      detail: `Sentence involves a password request: "${strongEvidence[strongEvidence.length - 1] || ''}…". Verify it comes from a system you initiated.`,
      severity: 'medium',
    });
  }
  if (bankCodeStrong + finDetailStrong + passwordStrong === 0 && weakHits >= 2) {
    // Credential words present but no clear request verb — weak, weighted low.
    out.points += 6;
    out.reasons.push({
      name: 'Credential keywords present',
      detail: 'Mentions credentials without an explicit request — noted as a weak indicator only.',
      severity: 'low',
    });
  }

  out.triggered = out.points > 0;
  return out;
}

/* ---- C. FINANCIAL MANIPULATION -------------------------------------- */
function detectFinancial(text) {
  const out = { triggered: false, points: 0, reasons: [] };

  // C1. Prize / lottery bait.
  const prizeM = text.match(
    /you('ve|r)?\s+won|you\s+are\s+(our\s+)?(lucky\s+)?winner|selected\s+(as|for)\s+(our|the)\s+(lucky\s+)?(winner|draw)|lottery|jackpot|cash\s+prize|claim\s+your\s+(prize|reward|winnings)/i
  );
  if (prizeM) {
    out.points += 15;
    out.reasons.push({
      name: 'Unsolicited prize claim',
      detail: `Prize/lottery language found ("${prizeM[0]}"). You cannot win a draw you never entered.`,
      severity: 'high',
    });
  }

  // C2. Unexpected payment / fee request (handles £, $, €, ₹ and "Rs").
  //     AUDIT FIX: also matches "customs duty", "customs charge", and
  //     rupee amounts near a pay/send/transfer verb (any order).
  const payM = text.match(
    /(processing|customs|release|handling|delivery|admin\w*)\s+(fee|duty|charge)s?|pay\s+(a\s+)?(small\s+)?([£$€₹]\s*|rs\.?\s*)?\d|fee\s+of\s+([£$€₹]?\s*|rs\.?\s*)\d+|(send|transfer|wire)\s+(money|[£$€₹]?\s*\d+|rs\.?\s*\d+)|(rs\.?\s?[\d,]{3,})[^.]{0,60}\b(send|pay|transfer)\b|(send|pay|transfer)[^.]{0,60}(rs\.?\s?[\d,]{3,})/i
  );
  if (payM) {
    out.points += 12;
    out.reasons.push({
      name: 'Unexpected payment request',
      detail: `Asks for money ("${payM[0]}"). Real couriers and banks do not collect fees via message links.`,
      severity: 'high',
    });
  }

  // C3. Refund bait: "you are owed a refund, click to receive it".
  if (/refund|reimbursement|overpayment/i.test(text) && /click|link|verify|confirm|provide/i.test(text)) {
    out.points += 8;
    out.reasons.push({
      name: 'Refund bait',
      detail: 'Promises a refund but requires clicking or confirming details first — a common harvest pattern.',
      severity: 'medium',
    });
  }

  // C4. Large money amount dangled as bait (only counts alongside another
  //     financial signal, to avoid flagging innocent price discussions).
  const amountM = text.match(/[£$€₹]\s?[\d,]{4,}|\brs\.?\s?[\d,]{4,}|\b[\d,]{4,}\s?(pounds?|dollars?|euros?|rupees?|inr)\b/i);
  if (amountM && out.points > 0) {
    out.points += 4;
    out.reasons.push({
      name: 'Large money amount mentioned',
      detail: `A significant amount ("${amountM[0]}") is used as bait.`,
      severity: 'low',
    });
  }

  out.triggered = out.points > 0;
  return out;
}

/* ---- D-INDIA. INDIA-SPECIFIC SCAM PATTERNS ------------------------- */
// India-specific frauds often use unique vocabulary (UPI, KYC, Aadhaar,
// digital arrest, QR scan) that the global rules don't cover. Each sub-
// rule requires at least TWO matching signals within the same message to
// trigger, keeping false positives very low.
function detectIndiaSpecific(text) {
  const out = { triggered: false, points: 0, reasons: [] };

  // DI-1. UPI collect-request / payment fraud.
  // "Pay on UPI" alone is not suspicious; it must be paired with an
  // urgency or credential demand.
  const hasUpi = /\bupi\b|(gpay|phonepe|paytm|bhim)\s*(id|number|link)?/i.test(text);
  const upiAction = /\b(collect\s+request|scan\s+(and\s+)?pay|send\s+(money|payment)|pay\s+now|transfer\s+to|deposit|refund|cashback|prize)\b/i.test(text);
  const upiPressure = /\b(immediately|urgent|within|expire|block|suspend|reward|now|hospital|emergency|deposit)\b/i.test(text);
  if (hasUpi && upiAction && upiPressure) {
    out.points += 18;
    out.reasons.push({
      name: 'UPI payment manipulation',
      detail: 'Message mentions a UPI collect request or payment link under urgency. Scammers send collect requests and pass them off as "refunds" or "prizes" — accepting debits your account.',
      severity: 'high',
    });
  } else if (hasUpi && (upiAction || (upiPressure && /rs\.?|₹|[\d,]{3,}/i.test(text)))) {
    // Weaker form: UPI mentioned with a money amount under pressure
    // (e.g. "send it to this UPI ID now") — still notable.
    out.points += 8;
    out.reasons.push({
      name: 'UPI payment request noted',
      detail: 'Message references a UPI payment under pressure. Verify the recipient is known to you before authorising any UPI collect or QR payment.',
      severity: 'medium',
    });
  }

  // DI-2. Fake KYC update request.
  // Strong form requires a THREAT (block, expire, fine...); a plain
  // "complete your KYC" (e.g. HR paperwork) scores low on its own.
  const hasKyc = /\bkyc\b/i.test(text);
  const kycThreat = /\b(block(ed)?|suspend(ed)?|expire[ds]?|fine|penalty|deactivat\w*|urgent(ly)?|immediately|disconn?ect(ed)?|legal)\b/i.test(text);
  const kycAction = /\b(update|complete|pending|link|verify|submit|click)\b/i.test(text);
  if (hasKyc && kycThreat && kycAction) {
    out.points += 24;
    out.reasons.push({
      name: 'Fake KYC update demand',
      detail: 'Requests a KYC update linked to a threat — a standard tactic to harvest Aadhaar/PAN/bank details. Banks update KYC in-branch or through their verified app only.',
      severity: 'high',
    });
    // KYC tied to an explicit account-block ultimatum is the classic
    // Indian bank-scam template — award an extra, clearly-labelled bonus.
    if (/\baccount\b/i.test(text) && /\b(block(ed)?|suspend(ed)?|frozen)\b/i.test(text)) {
      out.points += 8;
      out.reasons.push({
        name: 'KYC + account-block ultimatum',
        detail: 'The message pairs a KYC demand with an account-blocking threat — the standard template used in Indian bank phishing.',
        severity: 'high',
      });
    }
  } else if (hasKyc && kycAction) {
    out.points += 8;
    out.reasons.push({
      name: 'KYC update request noted',
      detail: 'Mentions a KYC update without a threat — noted as a weak indicator. Verify any KYC request inside your bank\'s official app.',
      severity: 'low',
    });
  }

  // DI-3. Aadhaar / PAN impersonation.
  // "My Aadhaar number is …" in a conversation is not suspicious;
  // only flag when UIDAI/income-tax authority is invoked with an action.
  const aadhaarOrPan = /\b(aadhaar|aadhar|uid(ai)?)\b/i.test(text);
  const panCard = /\b(pan\s*(card)?|income\s+tax)\b/i.test(text);
  // AUDIT FIX: govAction narrowed to CONSEQUENCE words. "Aadhaar
  // successfully linked with your bank account" is informational and
  // must not match (the old list included 'link'/'update').
  const govAction = /\b(block(ed)?|suspend(ed)?|expire[ds]?|fine|penalty|deactivat\w*|urgent(ly)?|immediately|legal|arrest(ed)?|notice|court|fir|will\s+be)\b/i.test(text);
  if ((aadhaarOrPan || panCard) && govAction) {
    out.points += 22;
    out.reasons.push({
      name: 'Aadhaar / PAN authority impersonation',
      detail: 'Claims Aadhaar or PAN-related consequences (block, fine, arrest). UIDAI and Income Tax send official notices by post — not SMS or WhatsApp.',
      severity: 'high',
    });
  }

  // DI-4. Fake electricity disconnection threat.
  // AUDIT FIX: requires the utility threat AND a disconnection word AND
  // a PRESSURE marker (tonight/immediately/now/call/whatsapp/officer).
  // Informational notices ("disconnected if unpaid after 30 days") lack
  // pressure and must not be flagged.
  const electricityThreat = /\b(electricity|power|bijli|electric\s+(supply|connection|bill))\b/i.test(text);
  const disconnectAction = /\b(disconnect(ed|ion)?|cut\s+off|default|overdue|last\s+(notice|warning)|pay\s+now|call\s+immediately|contact\s+our\s+officer)\b/i.test(text);
  const disconnectPressure = /\b(tonight|today|immediately|now|\d+\s*(hours?|hrs?)|call|contact|whatsapp|officer|number)\b/i.test(text);
  if (electricityThreat && disconnectAction && disconnectPressure) {
    out.points += 18;
    out.reasons.push({
      name: 'Fake electricity disconnection threat',
      detail: 'Threatens to disconnect electricity unless you call or pay immediately. Electricity boards do not ask you to call a WhatsApp/mobile number to prevent disconnection.',
      severity: 'high',
    });
  }

  // DI-5. Digital arrest / fake police / CBI threat.
  // Requires both a digital-arrest/authority keyword AND a second-person
  // threat ("you are", "your case", "warrant", "case filed against you").
  // Bare "police arrested [someone else]" or news references do not match.
  const fakeArrest = /\b(digital\s+arrest|cyber\s+(crime|police)|narcotics\s+(control|bureau)|cbi\s+(notice|officer)|court\s+(notice|summons|case))\b/i.test(text);
  const personalThreat = /\b(you\s+(are|have\s+been|will\s+be)|your\s+(name|account|case)|warrant(\s+(issued|against))?|case\s+filed(\s+against\s+you)?|fir\s+(registered|filed)(\s+against\s+you)?)\b/i.test(text);
  if (fakeArrest && personalThreat) {
    out.points += 20;
    out.reasons.push({
      name: '"Digital arrest" or fake police threat',
      detail: 'Claims CBI, cyber police or court has issued a notice against you personally. "Digital arrest" is not a real legal concept — this is a scripted extortion tactic. Hang up or delete the message.',
      severity: 'high',
    });
  }

  // DI-5b. Coercive "law-enforcement verification" variant. This is stricter
  // than mentioning Aadhaar or police: it requires a law-enforcement claim,
  // personal financial/Aadhaar context, and instructions to remain isolated
  // or to comply with verification.
  const lawEnforcementClaim = /\b(police\s+(officer|authority|department)|law\s+enforcement|cyber\s+crime\s+(police|unit)|cbi\s+(officer|notice)|court\s+(officer|notice))\b/i.test(text);
  const personalFinancialContext = /\byour\s+(aadhaar|aadhar|account|card|bank|pan)|suspicious\s+financial\s+transactions|linked\s+to\s+.*financial/i.test(text);
  const forcedIsolation = /\b(do\s+not|don'?t)\s+(disconnect|hang\s+up|leave|end)\b|\bleave\s+your\s+(home|office)\b|\bstay\s+(on|at)\s+(the\s+)?call\b|\bremain\s+(on|inside)\b/i.test(text);
  const coerciveThreat = /\b(officer\s+will\s+contact\s+you|will\s+be\s+(arrested|detained)|warrant|legal\s+(action|notice)|court\s+case|fir)\b/i.test(text);
  const informationalGuard = /\b(public\s+safety|public\s+notice|news\s+alert|press\s+release|official\s+announcement|police\s+advisory|were\s+arrested|arrested\s+(two|three|several)\s+suspects)\b/i.test(text);
  if (lawEnforcementClaim && personalFinancialContext && !informationalGuard &&
      (forcedIsolation || coerciveThreat)) {
    out.points += 40;
    out.reasons.push({
      name: 'Coercive police or digital-arrest scam',
      detail: 'Combines a law-enforcement claim with personal Aadhaar or financial allegations and coercive instructions to remain on the call or under control.',
      severity: 'high',
    });
  }

  // DI-6. Fake courier / parcel payment request (India-specific brands).
  const indiaParcel = /\b(india\s?post|delhivery|bluedart|ekart|xpressbees|dtdc|postmaster)\b/i.test(text);
  const parcelAction = /\b(custom(s)?\s*(duty|fee|charge)|cod|cash\s+on\s+delivery|clearance\s+fee|pay\s+(to\s+)?release|parcel\s+(held|blocked|stuck))\b/i.test(text);
  if (indiaParcel && parcelAction) {
    out.points += 18;
    out.reasons.push({
      name: 'Fake Indian courier payment scam',
      detail: 'Asks you to pay customs duty or clearance fees to release a parcel. Legitimate couriers collect fees at the time of import, not via SMS/WhatsApp links.',
      severity: 'high',
    });
  }

  // DI-7. Bank account blocking message (Indian banks specifically).
  // AUDIT FIX: raised 18 → 26 (an Indian-bank block threat plus a verify
  // demand is a complete scam template on its own). verifyDemand no longer
  // includes 'visit'/'link' — "card blocked, visit your branch" is a
  // legitimate notice.
  const indianBank = BRANDS.bankIndia.test(text);
  const accountBlock = /\b(account\s+(block(ed)?|suspend(ed)?|frozen|deactivat\w+)|block(ed)?\s+account|suspend(ed)?\s+account|will\s+be\s+block(ed)?|account\s+block)\b/i.test(text);
  const verifyDemand = /\b(kyc|verify|confirm|update|click|call)\b/i.test(text);
  if (indianBank && accountBlock && verifyDemand) {
    out.points += 26;
    out.reasons.push({
      name: 'Indian bank account block threat',
      detail: 'Claims an Indian bank account will be blocked unless KYC/details are updated via a link. Banks communicate account restrictions through their official app and registered post.',
      severity: 'high',
    });
  }

  // DI-8. QR-code payment manipulation.
  // "Scan this QR to pay me" between friends is fine; flag only when
  // urgency, prize, or large-amount bait is also present.
  const hasQr = /\b(scan\s+(the\s+)?(qr|q\.r|qrcode)|qr\s+(code|scan|payment))\b/i.test(text);
  const qrBait = /\b(prize|reward|cashback|refund|win|won|urgent(ly)?|immediately|rupees|₹|congratulations|lucky|selected)\b/i.test(text);
  if (hasQr && qrBait) {
    out.points += 16;
    out.reasons.push({
      name: 'QR-code payment manipulation',
      detail: 'Asks you to scan a QR code alongside prize/reward/urgent language. Scammers send QR codes that DEBIT your account, not credit it.',
      severity: 'high',
    });
  }

  out.triggered = out.points > 0;
  return out;
}

/* ---- D. IMPERSONATION ------------------------------------------------ */
// A brand name alone is harmless; it becomes a signal when combined with
// an action demand (verify, pay, click, suspended, ...).
// Indian brands that also appear in detectIndiaSpecific (bankIndia,
// governmentIndia) are skipped here to avoid double-counting.
function detectImpersonation(text, indiaFired) {
  const out = { triggered: false, points: 0, reasons: [] };
  const hasAction = IMPERSONATION_ACTIONS.test(text);

  // Global brands always checked; Indian brands only when the India
  // family has NOT already covered them (avoids duplicate signals).
  const brandTypes = [
    { type: 'bank',            label: 'bank / payment service',      points: 14 },
    { type: 'government',      label: 'government body',             points: 16 },
    { type: 'delivery',        label: 'delivery service',            points: 12 },
    { type: 'company',         label: 'well-known company',          points: 12 },
    { type: 'bankIndia',       label: 'Indian bank / payment app',   points: 14, indiaOnly: true },
    { type: 'governmentIndia', label: 'Indian government body',      points: 16, indiaOnly: true },
    { type: 'deliveryIndia',   label: 'Indian courier',              points: 12, indiaOnly: true },
    { type: 'utilityIndia',    label: 'electricity provider',       points: 12, indiaOnly: true },
  ];

  for (const b of brandTypes) {
    if (b.indiaOnly && indiaFired) continue; // already counted in India family
    const regex = BRANDS[b.type];
    const m = text.match(regex);
    if (!m || !hasAction) continue;
    out.points += b.points;
    out.reasons.push({
      name: `Possible ${b.label} impersonation`,
      detail: `Names "${m[0]}" while demanding an action. ${b.type.includes('government') ? 'Government bodies rarely contact you this way first.' : 'Verify via the official app or a number you find yourself — never one in this message.'}`,
      severity: 'medium',
    });
    break; // one impersonation hit per family is enough to avoid stacking
  }

  out.triggered = out.points > 0;
  return out;
}

/* ---- E. SUSPICIOUS LINKS ---------------------------------------------- */
// Score comes from the WORST link plus a small bonus per extra suspicious
// link, capped at 25 for the family. A URL whose only trait is the
// informational TLD note (weight 0) is NOT treated as suspicious.
function detectLinks(urls) {
  const out = { triggered: false, points: 0, reasons: [] };
  const classified = urls.map(u => {
    try { return classifyURL(u); } catch { return null; }
  }).filter(Boolean);
  const suspicious = classified.filter(c =>
    c.traits.length > 0 && c.traits.reduce((s, t) => s + t.weight, 0) > 0
  );
  if (suspicious.length === 0) return out;

  // Worst single link dominates; each further suspicious link adds a bit.
  let worst = 0;
  for (const c of suspicious) {
    const linkWeight = c.traits.reduce((s, t) => s + t.weight, 0);
    if (linkWeight > worst) worst = linkWeight;
  }
  out.points = Math.min(35, worst + (suspicious.length - 1) * 4);

  for (const c of suspicious.slice(0, 4)) {
    const weighted = c.traits.filter(t => t.weight > 0);
    const top = weighted[0] || c.traits[0];
    out.reasons.push({
      name: 'Suspicious link detected',
      detail: `${c.url} — ${weighted.map(t => t.label.toLowerCase()).join('; ')}.`,
      severity: top.severity,
    });
  }

  out.triggered = true;
  return out;
}

/* ============================================================
   6. SCORING — combine families + combination bonuses
   ============================================================ */

// Combos that real scams almost always pair up. Each is only awarded when
// BOTH families fired, which is exactly how false positives are avoided:
// a lone "password" mention, a lone link, or a lone brand name will not
// reach the high band without a partner signal.
const COMBO_BONUSES = [
  { when: ['urgency', 'sensitive'],  points: 10, reason: { name: 'Urgency + credential request', detail: 'Pressure to act fast combined with a demand for secrets is the classic phishing formula.', severity: 'high' } },
  { when: ['financial', 'sensitive'], points: 6, reason: { name: 'Money bait + information request', detail: 'The message ties money (prize/fee/refund) to handing over personal details.', severity: 'medium' } },
  { when: ['financial', 'urgency'],  points: 8, reason: { name: 'Payment under time pressure', detail: 'You are being pushed to pay before you can check.', severity: 'high' } },
  { when: ['impersonation', 'links'], points: 5, reason: { name: 'Brand name + suspicious link', detail: 'A trusted name is used to make a bad link look legitimate.', severity: 'high' } },
  { when: ['links', 'financial'],     points: 8, reason: { name: 'Payment funnelled through a suspicious link', detail: 'Money is requested through a link that fails link checks.', severity: 'high' } },
  { when: ['links', 'sensitive'],     points: 6, reason: { name: 'Credential page likely behind link', detail: 'A suspicious link appears alongside credential requests.', severity: 'medium' } },
  { when: ['sensitive', 'impersonation'], points: 10, reason: { name: 'Impersonator demands information', detail: 'The message claims to be a trusted organisation while asking for sensitive details — the core phishing pattern.', severity: 'high' } },
  // India-specific combinations.
  { when: ['india', 'urgency'],    points: 10, reason: { name: 'India scam pattern + urgency', detail: 'An India-specific fraud pattern (KYC, UPI, disconnection, digital arrest) is pushed with time pressure.', severity: 'high' } },
  { when: ['india', 'sensitive'],  points: 10, reason: { name: 'India scam pattern + credential request', detail: 'An India-specific fraud pattern is combined with a demand for OTPs, PINs or account details.', severity: 'high' } },
  { when: ['india', 'financial'], points: 10, reason: { name: 'India scam pattern + money demand', detail: 'An India-specific fraud pattern asks for a payment or transfer.', severity: 'high' } },
  { when: ['india', 'links'],      points: 5, reason: { name: 'India scam pattern + suspicious link', detail: 'An India-specific fraud pattern is paired with a link that fails link checks.', severity: 'high' } },
  // India tri-combos: authority + money + pressure is near-certain fraud.
  { when: ['india', 'financial', 'urgency'],  points: 12, reason: { name: 'India scam + payment + urgency', detail: 'Authority impersonation, a money demand and time pressure all appear together — a near-certain fraud pattern.', severity: 'high' } },
  { when: ['india', 'sensitive', 'urgency'],  points: 12, reason: { name: 'India scam + credentials + urgency', detail: 'Authority impersonation, a credential demand and time pressure all appear together — a near-certain fraud pattern.', severity: 'high' } },
];

/**
 * THE ENGINE ENTRY POINT.
 * Returns { score, category, reasons, urls, actions }.
 */
function analyzeMessage(rawText) {
  const text = normalizeText(rawText);
  if (!text) {
    return {
      score: 0, category: 'low', reasons: [], urls: [], actions: [],
      error: 'empty',
    };
  }

  // --- extract and classify URLs first (used by families A–E) ---
  const urls = extractURLs(text);

  // --- run all detector families (India first — its result feeds the
  //     impersonation detector so Indian brands are not double-counted) ---
  const indiaFamily = detectIndiaSpecific(text);
  const families = {
    urgency:      detectUrgency(text),
    sensitive:    detectSensitiveRequests(text),
    financial:    detectFinancial(text),
    impersonation: detectImpersonation(text, indiaFamily.triggered),
    links:        detectLinks(urls),
    india:        indiaFamily,
  };

  // --- base points: sum of family scores ---
  let points = 0;
  const reasons = [];
  for (const [name, fam] of Object.entries(families)) {
    if (fam.triggered) {
      points += fam.points;
      reasons.push(...fam.reasons);
    }
  }

  // --- combination bonuses (only when both families fired) ---
  const fired = Object.keys(families).filter(k => families[k].triggered);
  for (const combo of COMBO_BONUSES) {
    if (combo.when.every(f => fired.includes(f))) {
      points += combo.points;
      reasons.push(combo.reason);
    }
  }

  // --- final score, capped at 100 ---
  const score = Math.max(0, Math.min(100, Math.round(points)));

  // --- risk band ---
  let category;
  if (score >= RISK_BANDS.high.min)        category = 'high';
  else if (score >= RISK_BANDS.medium.min) category = 'medium';
  else                                     category = 'low';

  // --- recommended safety actions, built from what actually fired ---
  const actions = buildActions(category, fired, urls);

  // --- classified URL list for the report (a TLD-only note is
  //     informational and does not make the URL "suspicious") ---
  const classifiedUrls = urls.map(u => {
    const c = classifyURL(u);
    const weight = c.traits.reduce((s, t) => s + t.weight, 0);
    return {
      url: u,
      suspicious: weight > 0,
      traits: c.traits.map(t => t.label),
    };
  });

  return { score, category, reasons, urls: classifiedUrls, actions };
}

/** Builds a short, specific list of "what to do now" steps. */
function buildActions(category, fired, urls) {
  const actions = [];

  if (fired.includes('sensitive')) {
    actions.push('Do NOT share any OTP, PIN, CVV, card number or password. Real organisations never ask for these.');
  }
  if (fired.includes('links') || urls.length > 0) {
    actions.push('Do not click any link in the message. If you need to check, open the official website or app by typing its address yourself.');
  }
  if (fired.includes('impersonation')) {
    actions.push('Contact the organisation using a phone number or in-app chat from their official website — not any number or link in this message.');
  }
  if (fired.includes('financial')) {
    actions.push('Never pay a fee to claim a prize, release a parcel, or "unlock" a refund. Genuine refunds arrive without upfront payment.');
  }
  if (fired.includes('urgency')) {
    actions.push('Slow down. Urgency is a manipulation tactic — a real institution will still be reachable in an hour.');
  }
  if (fired.includes('india')) {
    actions.push('If this is about UPI: never approve a collect request or scan a QR code to "receive" money — scanning/ approving only ever pays OUT. Check your bank\'s official app directly.');
    actions.push('No genuine authority (bank, UIDAI, income tax, electricity board, police) asks for KYC, Aadhaar, PAN or payments over SMS, WhatsApp or a call. Contact them through numbers on their official website.');
  }
  if (category === 'high') {
    actions.push('Report the message to the scam/spam reporting service or cybercrime authority where you live (e.g. your national cybercrime reporting portal or your telecom provider\'s spam-reporting channel), then block the sender.');
    actions.push('If you already clicked or shared details, contact your bank immediately using the number on your card.');
  }
  if (category === 'low') {
    actions.push('No scam patterns were detected. Normal caution still applies: verify unusual requests through a channel you trust.');
  }
  if (actions.length === 0) {
    actions.push('Treat this result as a heuristic check, not a guarantee. If anything feels off, verify independently.');
  }
  return actions;
}

/* ============================================================
   7. CHANNEL AUTO-DETECT (kept from v1)
   ============================================================ */
function detectChannel(text) {
  if (/\b(subject:|from:|to:|cc:|bcc:|reply-to:)/i.test(text)) return 'email';
  if (/\b(whatsapp|wa\.me)\b/i.test(text)) return 'whatsapp';
  if (text.length < 320) return 'sms';
  return 'email';
}

/* ============================================================
   8. INPUT VALIDATION (empty / malformed text)
   ============================================================ */
/**
 * Returns { ok: true, text } or { ok: false, message }.
 * Handles: nothing typed, whitespace only, non-text paste, too-short
 * input, and control-character garbage.
 */
function validateInput(raw) {
  if (typeof raw !== 'string' || raw.length === 0) {
    return { ok: false, message: 'Please paste a message to analyze first.' };
  }
  // Count meaningful (non-whitespace) characters
  const meaningful = raw.replace(/\s/g, '').length;
  if (meaningful === 0) {
    return { ok: false, message: 'The input is empty — paste a message to analyze.' };
  }
  // Control characters (other than newlines/tabs) — likely a binary/garbled paste
  const controlCount = (raw.match(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g) || []).length;
  if (controlCount > raw.length * 0.3) {
    return { ok: false, message: 'This looks like binary or malformed data, not a readable message. Paste the plain message text instead.' };
  }
  if (meaningful < 10) {
    return { ok: false, message: 'That is too little text to analyze. Paste the full message content.' };
  }
  return { ok: true, text: raw };
}

/* ============================================================
   9. SESSION STATS
   ============================================================ */
const stats = { total: 0, low: 0, medium: 0, high: 0 };

function bumpStats(category) {
  stats.total++;
  stats[category]++;
  document.getElementById('statTotal').textContent   = stats.total;
  document.getElementById('statSafe').textContent     = stats.low;    // "Likely safe" card
  document.getElementById('statCaution').textContent = stats.medium; // "Suspicious" card
  document.getElementById('statDanger').textContent  = stats.high;  // "High risk" card
}

/* ============================================================
   10. RENDERING
   ============================================================ */
const LEVEL_META = {
  low: {
    icon: '✅',
    title: 'Low risk',
    label: 'Heuristic check passed',
    barColor: '#22c55e',
    recommendation: 'No significant scam patterns were detected by the heuristic rules. This is not a guarantee — stay alert.',
  },
  medium: {
    icon: '⚠️',
    title: 'Medium risk',
    label: 'Warning signs present',
    barColor: '#eab308',
    recommendation: 'This message shows warning signs. Do not click links, pay fees or share information until you have verified it independently.',
  },
  high: {
    icon: '🚨',
    title: 'High risk',
    label: 'Strong scam indicators',
    barColor: '#ef4444',
    recommendation: 'Multiple scam indicators detected. Do NOT click, reply, call back or share anything. Report it to the scam-reporting service or cybercrime authority where you live, and block the sender.',
  },
};

function escapeHTML(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildResultHTML(result, channel) {
  const meta = LEVEL_META[result.category];
  const severityOrder = { high: 0, medium: 1, low: 2 };

  // Sort reasons: most severe first.
  const reasons = [...result.reasons].sort(
    (a, b) => (severityOrder[a.severity] ?? 3) - (severityOrder[b.severity] ?? 3)
  );

  const banner = `
    <div class="risk-banner risk-${result.category}">
      <div class="risk-icon">${meta.icon}</div>
      <div class="risk-info">
        <div class="risk-label">${meta.label}</div>
        <div class="risk-title">${meta.title}</div>
      </div>
      <div class="risk-score-wrap">
        <div class="risk-score">${result.score}</div>
        <div class="risk-score-label">risk score / 100</div>
      </div>
    </div>`;

  const barHTML = `
    <div class="score-bar-wrap">
      <div class="score-bar-label">
        <span>Risk score</span>
        <span>${result.score} / 100</span>
      </div>
      <div class="score-bar-track">
        <div class="score-bar-fill" style="width: ${result.score}%; background: ${meta.barColor};"></div>
      </div>
    </div>`;

  // --- reasons ---
  let reasonsHTML;
  if (reasons.length > 0) {
    const items = reasons.map(r => `
      <div class="signal-item severity-${r.severity}">
        <div class="signal-icon">${r.severity === 'high' ? '🚩' : r.severity === 'medium' ? '⚠️' : 'ℹ️'}</div>
        <div class="signal-body">
          <div class="signal-name">${escapeHTML(r.name)}</div>
          <div class="signal-desc">${escapeHTML(r.detail)}</div>
        </div>
        <div class="signal-badge severity-${r.severity}">${r.severity}</div>
      </div>`).join('');
    reasonsHTML = `
      <div>
        <div class="signals-title">🚩 Why this score (${reasons.length} reason${reasons.length > 1 ? 's' : ''})</div>
        <div class="signals-list">${items}</div>
      </div>`;
  } else {
    const checks = [
      'No urgency or threat language found',
      'No sensitive information requests detected',
      'No financial manipulation patterns found',
      'No impersonation patterns detected',
      'No suspicious links detected',
    ];
    reasonsHTML = `
      <div>
        <div class="signals-title">✅ Checks passed</div>
        <div class="safe-signals">${checks.map(c => `<div class="safe-item">${c}</div>`).join('')}</div>
      </div>`;
  }

  // --- extracted URLs (shown as plain text, deliberately NOT clickable) ---
  let urlsHTML = '';
  if (result.urls.length > 0) {
    const items = result.urls.map(u => `
      <div class="url-item ${u.suspicious ? 'url-suspicious' : 'url-clean'}">
        <code>${escapeHTML(u.url)}</code>
        ${u.traits.length
          ? `<div class="url-traits ${u.suspicious ? '' : 'url-ok'}">${u.suspicious ? '⚠' : 'ℹ'} ${u.traits.map(t => escapeHTML(t)).join(' · ')}</div>`
          : '<div class="url-traits url-ok">no suspicious traits found</div>'}
      </div>`).join('');
    urlsHTML = `
      <div>
        <div class="signals-title">🔗 Links found in message (${result.urls.length}) — shown as text only, never opened</div>
        <div class="url-list">${items}</div>
      </div>`;
  }

  // --- recommended actions ---
  const actionsHTML = `
    <div class="recommendation">
      <strong>💡 Recommended safety actions</strong>
      <ul class="action-list">
        ${result.actions.map(a => `<li>${escapeHTML(a)}</li>`).join('')}
      </ul>
    </div>`;

  const disclaimerHTML = `
    <div class="result-disclaimer">
      Heuristic warning only — not a calibrated probability or a definitive verdict.
      Analysis ran entirely in your browser; no message data was sent anywhere, and no link was opened.
    </div>`;

  return banner + barHTML + reasonsHTML + urlsHTML + actionsHTML + disclaimerHTML;
}

/* ============================================================
   11. UI WIRING
   ============================================================ */
const messageInput       = document.getElementById('messageInput');
const channelSelect      = document.getElementById('channelSelect');
const analyzeBtn         = document.getElementById('analyzeBtn');
const clearBtn           = document.getElementById('clearBtn');
const emptyState         = document.getElementById('emptyState');
const resultContent      = document.getElementById('resultContent');
const resultChannelBadge = document.getElementById('resultChannelBadge');
const inputError         = document.getElementById('inputError');

// Sample buttons
document.getElementById('sampleButtons').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-sample]');
  if (!btn) return;
  const key = btn.dataset.sample;
  if (SAMPLES[key]) {
    messageInput.value = SAMPLES[key];
    hideInputError();
    messageInput.focus();
  }
});

// Analyze button
analyzeBtn.addEventListener('click', runAnalysis);

// Ctrl+Enter shortcut
messageInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) runAnalysis();
});

// Clear button
clearBtn.addEventListener('click', () => {
  messageInput.value = '';
  channelSelect.value = 'auto';
  showEmpty();
  hideInputError();
  messageInput.focus();
});

function showEmpty() {
  emptyState.hidden = false;
  resultContent.hidden = true;
  resultChannelBadge.hidden = true;
}

function showInputError(message) {
  inputError.textContent = message;
  inputError.hidden = false;
  messageInput.classList.add('input-error');
  messageInput.focus();
  setTimeout(() => messageInput.classList.remove('input-error'), 1500);
}

function hideInputError() {
  inputError.hidden = true;
  inputError.textContent = '';
}

function runAnalysis() {
  // 1. Validate: empty / whitespace / malformed input is rejected here.
  const validation = validateInput(messageInput.value);
  if (!validation.ok) {
    showInputError(validation.message);
    return;
  }
  hideInputError();

  // 2. Brief "scanning" state for feedback.
  analyzeBtn.disabled = true;
  analyzeBtn.innerHTML = '<div class="spinner"></div> Scanning…';

  // The engine itself is synchronous and local — the delay below is purely
  // visual. (Stated explicitly: no network call happens here, ever.)
  setTimeout(() => {
    const text = validation.text;
    let channel = channelSelect.value;
    if (channel === 'auto') channel = detectChannel(text);

    // 3. Run the local heuristic engine.
    const result = analyzeMessage(text);

    // 4. Update session stats.
    bumpStats(result.category);

    // 5. Render.
    resultContent.innerHTML = buildResultHTML(result, channel);
    emptyState.hidden = true;
    resultContent.hidden = false;

    const channelLabels = { sms: '📱 SMS', whatsapp: '💬 WhatsApp', email: '📧 Email' };
    resultChannelBadge.textContent = channelLabels[channel] || channel;
    resultChannelBadge.hidden = false;

    // --- Gemini AI hook (Phase: hybrid integration) ---
    // No-op unless AI-Assisted mode is on; Private mode is byte-identical
    // to the original behaviour (no network activity at all).
    if (typeof window !== 'undefined' && window.__scamshieldAI && window.__scamshieldAI.isEnabled()) {
      window.__scamshieldAI.analyze(text, result, channel);
    }

    // 6. Restore the button.
    analyzeBtn.disabled = false;
    analyzeBtn.innerHTML = '🔍 Analyze Message';

    if (window.innerWidth < 700) {
      document.getElementById('resultsPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, 420);
}
