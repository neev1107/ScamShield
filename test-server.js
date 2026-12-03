/**
 * Server-side unit tests for the Gemini response validator and
 * rate limiter (no API key, no network required).
 * Run: node test-server.js
 */
'use strict';

const { validateAIResponse, buildPrompt, makeTag } = require('./server/gemini');
const { createRateLimiter } = require('./server/rate-limit');

let pass = 0, fail = 0;
const ok = (cond, name) => {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name); }
};

const TEXT = 'Dear customer, your KYC is pending. Update now or your account will be blocked within 24 hours.';

// 1. Valid response passes.
const good = validateAIResponse({
  isScam: 'yes', category: 'kyc_fraud', riskScore: 85, confidence: 'high',
  languagesDetected: ['english'],
  manipulationTactics: ['urgency', 'authority'],
  evidence: [{ claim: 'KYC threat', quote: 'your KYC is pending' }],
  explanation: 'Classic KYC phishing template with account-block threat.',
  recommendations: ['Do not click any link.', 'Contact your bank via the official app.'],
}, TEXT);
ok(good && good.isScam === 'yes' && good.riskScore === 85, 'valid response accepted');
ok(good.evidence.length === 1, 'genuine quote survives substring check');

// 2. Fabricated quote is dropped.
const fab = validateAIResponse({
  isScam: 'yes', category: 'upi_fraud', riskScore: 90, confidence: 'high',
  evidence: [{ claim: 'made up', quote: 'quote that is not in the message at all' }],
  explanation: 'x', recommendations: [],
}, TEXT);
ok(fab && fab.evidence.length === 0, 'fabricated quote dropped');

// 3. Bad enum / missing fields / non-object → rejected (null).
ok(validateAIResponse({ isScam: 'MAYBE', category: 'kyc_fraud', riskScore: 50, confidence: 'high' }, TEXT) === null, 'invalid isScam rejected');
ok(validateAIResponse({ isScam: 'yes', category: 'nonsense', riskScore: 50, confidence: 'high' }, TEXT) === null, 'unknown category rejected');
ok(validateAIResponse({ isScam: 'yes', category: 'kyc_fraud', riskScore: 'very', confidence: 'high' }, TEXT) === null, 'non-numeric score rejected');
ok(validateAIResponse({ isScam: 'yes', category: 'kyc_fraud', riskScore: 150, confidence: 'high' }, TEXT) !== null &&
   validateAIResponse({ isScam: 'yes', category: 'kyc_fraud', riskScore: 150, confidence: 'high' }, TEXT).riskScore === 100, 'oversized score clamped to 100');
ok(validateAIResponse(null, TEXT) === null, 'null rejected');
ok(validateAIResponse([1, 2], TEXT) === null, 'array rejected');

// 4. Prompt-injection hardening: delimiters are randomized.
const tagA = makeTag(), tagB = makeTag();
ok(tagA !== tagB, 'delimiter tag randomized per call');
const p = buildPrompt(TEXT, { score: 40, category: 'medium', families: ['urgency'], urlTraits: [] }, 'sms');
ok(p.includes('<<<USERMSG-') && p.includes('<<<END-'), 'message wrapped in delimiters');
ok(p.includes('UNTRUSTED EVIDENCE') === false, 'system instruction not in user prompt');

// 5. Rate limiter: max per window then blocks.
const rl = createRateLimiter({ windowMs: 500, max: 3 });
const results = [rl.allow('ip1').ok, rl.allow('ip1').ok, rl.allow('ip1').ok, rl.allow('ip1').ok];
ok(results.every(Boolean) === false, 'limiter blocks after max');

// 6. Clamping of oversized user strings.
const big = validateAIResponse({
  isScam: 'no', category: 'not_a_scam', riskScore: 10, confidence: 'low',
  explanation: 'x'.repeat(5000), recommendations: ['r'.repeat(1000)],
}, TEXT);
ok(big && big.explanation.length === 500 && big.recommendations[0].length === 200, 'oversized strings clamped');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
