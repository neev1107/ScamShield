/**
 * ScamShield backend configuration.
 * All secrets live here (server-side only) and are NEVER sent to the browser.
 */
'use strict';

require('dotenv').config();

const config = {
  // Gemini API key — server-side environment variable only.
  apiKey: process.env.GEMINI_API_KEY || '',
  model: process.env.GEMINI_MODEL || 'gemini-2.5-flash',
  port: parseInt(process.env.PORT || '4173', 10),

  // Request limits (defence in depth — the frontend validates too).
  maxTextLength: 4000,   // characters of message text
  minTextLength: 10,     // must be a real message
  geminiTimeoutMs: 20000,
  clientTimeoutMs: 25000,

  // In-memory rate limiting (per IP).
  rateLimit: { windowMs: 60_000, max: 10 },
};

config.aiEnabled = Boolean(config.apiKey);

module.exports = config;
