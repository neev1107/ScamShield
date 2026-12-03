/**
 * ScamShield backend — Express server.
 *   - Serves the existing frontend unchanged (static).
 *   - POST /api/ai-analyze: validated, rate-limited Gemini proxy.
 *   - GET  /api/health: tells the frontend whether AI is available.
 * The API key stays in this process. Message content is never logged.
 */
'use strict';

const path = require('path');
const express = require('express');
const config = require('./config');
const { createRateLimiter } = require('./rate-limit');
const gemini = require('./gemini');

const app = express();
const limiter = createRateLimiter(config.rateLimit);

// Same-origin only: no CORS headers, so browsers enforce the origin rule.
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' })); // text-only requests; images deferred

/* ---------- Health ---------- */
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, aiEnabled: config.aiEnabled, model: config.model });
});

/* ---------- Input validation (server-side, independent of the browser) ---------- */
function validateBody(body) {
  if (!body || typeof body !== 'object') return 'Invalid request body';
  const text = typeof body.text === 'string' ? body.text.replace(/\s+/g, ' ').trim() : '';
  const meaningful = text.replace(/\s/g, '').length;
  if (meaningful < config.minTextLength) return 'Message text is empty or too short';
  if (text.length > config.maxTextLength) return 'Message exceeds 4000 characters';

  const channel = ['sms', 'whatsapp', 'email'].includes(body.channel) ? body.channel : 'unknown';

  // localSummary is advisory context; clamp everything hard.
  let localSummary = null;
  if (body.localSummary && typeof body.localSummary === 'object') {
    localSummary = {
      score: Number(body.localSummary.score) || 0,
      category: String(body.localSummary.category || '').slice(0, 10),
      families: Array.isArray(body.localSummary.families)
        ? body.localSummary.families.slice(0, 8).map(f => String(f).slice(0, 30))
        : [],
      urlTraits: Array.isArray(body.localSummary.urlTraits)
        ? body.localSummary.urlTraits.slice(0, 6).map(u => String(u).slice(0, 60))
        : [],
    };
  }
  return { text, channel, localSummary };
}

/* ---------- AI analyze endpoint ---------- */
app.post('/api/ai-analyze', (req, res) => {
  // Behind Vercel's edge, req.ip is the edge connection — derive the real
  // client IP from x-forwarded-for so the rate limiter buckets per visitor.
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim()
          || req.ip || 'unknown';
  const rl = limiter.allow(ip);
  if (!rl.ok) {
    res.set('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ error: 'Too many requests — slow down.', fallback: true });
  }

  const parsed = validateBody(req.body);
  if (typeof parsed === 'string') {
    return res.status(422).json({ error: parsed, fallback: false });
  }

  gemini.analyze(parsed)
    .then(aiResult => res.json({ ok: true, ai: aiResult }))
    .catch(err => {
      // Log status/size only — NEVER message content, NEVER the key.
      console.log(`[ai-analyze] failed: ${err.message}`);
      const status = err.status || 502;
      res.status(status).json({
        error: 'AI analysis is unavailable right now. Showing local analysis only.',
        fallback: true,
      });
    });
});

/* ---------- Static frontend ----------
 * Allow-list only: never serve server sources, node_modules, tests or
 * dotfiles. On Vercel the CDN serves these files before any rewrite;
 * this list matters for local runs.
 */
const PUBLIC_FILES = new Set(['index.html', 'style.css', 'script.js', 'reconcile.js', 'ai-bridge.js']);
app.use((req, res, next) => {
  if (req.method === 'GET' && PUBLIC_FILES.has(req.path.replace(/^\//, ''))) {
    res.sendFile(req.path, { root: path.join(__dirname, '..') });
    return;
  }
  if (req.method === 'GET' && req.path === '/') {
    res.sendFile('index.html', { root: path.join(__dirname, '..') });
    return;
  }
  next();
});

const PORT = config.port;
if (require.main === module) {
  // Local development only: `npm start`. On Vercel the app is imported by
  // api/index.js as a serverless function and listen() must NOT run.
  app.listen(PORT, () => {
    console.log(`ScamShield server: http://localhost:${PORT}  (AI ${config.aiEnabled ? 'ENABLED' : 'disabled — no key'})`);
  });
}

module.exports = app;
