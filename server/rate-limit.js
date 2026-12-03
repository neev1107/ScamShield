/**
 * Minimal in-memory sliding-window rate limiter (per IP).
 * Good enough for a local hackathon deployment; swap for a store
 * (e.g. Redis) if this ever goes multi-instance.
 */
'use strict';

function createRateLimiter({ windowMs, max }) {
  const hits = new Map(); // ip -> timestamps[]

  function allow(ip) {
    const now = Date.now();
    const list = (hits.get(ip) || []).filter(t => now - t < windowMs);
    if (list.length >= max) {
      hits.set(ip, list);
      return { ok: false, retryAfterSec: Math.ceil(windowMs / 1000) };
    }
    list.push(now);
    hits.set(ip, list);

    // Occasional cleanup so the Map cannot grow without bound.
    if (hits.size > 1000) {
      for (const [key, ts] of hits) {
        if (!ts.some(t => now - t < windowMs)) hits.delete(key);
      }
    }
    return { ok: true };
  }

  return { allow };
}

module.exports = { createRateLimiter };
