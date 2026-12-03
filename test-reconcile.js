/**
 * Unit tests for the local/AI reconciliation rules.
 * Run: node test-reconcile.js
 */
'use strict';

const { reconcile } = require('./reconcile');

let pass = 0, fail = 0;
const ok = (cond, name) => {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name); }
};

const L = (score, category, urls) => ({ score, category, urls: urls || [] });
const A = (riskScore, isScam, confidence) => ({ riskScore, isScam, confidence, category: 'kyc_fraud' });

// CASE 1a: AI raises (low → high).
let r = reconcile(L(0, 'low'), A(85, 'yes', 'high'));
ok(r.final.category === 'high' && r.aiRaised && !r.disagreement, 'AI raises low → high');

// CASE 1b: AI agrees (high → high), score takes the max.
r = reconcile(L(84, 'high', [{ url: 'http://1.2.3.4/x', suspicious: true }]), A(80, 'yes', 'high'));
ok(r.final.category === 'high' && r.final.score === 84 && !r.disagreement, 'AI agrees high, local score kept (max)');

// CASE 2a: AI lower, low confidence → local floor + disagreement.
r = reconcile(L(70, 'high'), A(20, 'no', 'low'));
ok(r.final.category === 'high' && r.disagreement && !r.aiRaised, 'AI more lenient → local floor holds');

// CASE 2b: AI lower with HIGH confidence on a medium local verdict.
r = reconcile(L(40, 'medium'), A(10, 'no', 'high'));
ok(r.final.category === 'medium' && r.disagreement && r.disagreement.note.includes('verify independently'), 'high-confidence AI disagreement surfaces note');

// CASE 3: AI says safe but local found a hard suspicious URL.
r = reconcile(L(66, 'high', [{ url: 'http://paypal.com.secure-login.xyz/a', suspicious: true }]), A(5, 'no', 'high'));
ok(r.urlEvidenceOverride && r.final.category === 'high', 'URL evidence override: local high beats AI "not a scam"');

// CASE 3b: benign URL, AI safe → normal disagreement path, no override.
r = reconcile(L(40, 'medium', [{ url: 'https://google.com', suspicious: false }]), A(10, 'no', 'high'));
ok(!r.urlEvidenceOverride, 'no URL override without hard evidence');

// CASE 4: AI missing (null) → local stands.
r = reconcile(L(55, 'medium'), null);
ok(r.final.category === 'medium' && !r.disagreement, 'AI unavailable → local verdict stands');

// Boundaries across engines.
r = reconcile(L(29, 'low'), A(30, 'unclear', 'medium'));
ok(r.final.category === 'medium' && r.aiRaised, 'boundary: local 29 low, AI 30 raises to medium');
r = reconcile(L(59, 'medium'), A(60, 'yes', 'medium'));
ok(r.final.category === 'high' && r.aiRaised, 'boundary: local 59 medium, AI 60 raises to high');
r = reconcile(L(60, 'high'), A(59, 'unclear', 'medium'));
ok(r.final.category === 'high' && r.disagreement, 'boundary: local 60 high, AI 59 → floor + disagreement');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
