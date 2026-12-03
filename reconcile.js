/**
 * ScamShield — reconcile.js
 * ---------------------------------------------------------------------------
 * Merges the LOCAL rule-engine verdict with the GEMINI AI verdict.
 *
 * PRINCIPLES (from the approved architecture):
 *   1. The local engine is the FLOOR: Gemini may raise risk, never lower
 *      it silently.
 *   2. Deterministic URL evidence (bare IP, look-alike domain) beats the
 *      model's opinion unconditionally.
 *   3. Every disagreement is surfaced, never hidden.
 *   4. AI failures leave the local verdict untouched.
 *
 * Pure functions — no DOM access. Runs in browser AND Node (tests).
 * ---------------------------------------------------------------------------
 */
'use strict';

(function (root) {
  const SEVERITY = { low: 0, medium: 1, high: 2 };

  /**
   * reconcile(localResult, aiResult) → {
   *   final:       { score, category },        // hybrid verdict
   *   disagreement: null | {                    // populated when AI < local
   *     aiCategory, localCategory, note
   *   },
   *   aiRaised:    boolean,                    // AI raised the verdict
   *   urlEvidenceOverride: boolean              // local URL evidence won
   * }
   */
  function reconcile(localResult, aiResult) {
    const localCat = localResult && localResult.category;
    const localScore = (localResult && Number(localResult.score)) || 0;

    // AI missing/invalid → local verdict stands alone.
    if (!aiResult || !localResult) {
      return {
        final: { score: localScore, category: localCat || 'low' },
        disagreement: null,
        aiRaised: false,
        urlEvidenceOverride: false,
      };
    }

    // Map the AI verdict onto our bands.
    const aiScore = Math.max(0, Math.min(100, Number(aiResult.riskScore) || 0));
    let aiCat;
    if (aiScore >= 60 || aiResult.isScam === 'yes') aiCat = 'high';
    else if (aiScore >= 30 || aiResult.isScam === 'unclear') aiCat = 'medium';
    else aiCat = 'low';

    // CASE 3: AI says "not a scam" while the local URL engine found
    // deterministic technical evidence — local wins unconditionally.
    const hardUrlEvidence = (localResult.urls || []).some(u => u.suspicious);
    const urlEvidenceOverride = aiCat === 'low' && hardUrlEvidence && (localCat !== 'low');

    // CASE 1: AI raises or agrees → final = max severity, score = max.
    if (SEVERITY[aiCat] >= SEVERITY[localCat]) {
      return {
        final: { score: Math.max(localScore, aiScore), category: aiCat },
        disagreement: null,
        aiRaised: SEVERITY[aiCat] > SEVERITY[localCat],
        urlEvidenceOverride: false,
      };
    }

    // CASE 2: AI is more lenient than the local engine → local floor holds,
    // and the disagreement is reported transparently.
    const highConfidenceAI = aiResult.confidence === 'high';
    const note = highConfidenceAI
      ? 'The AI engine disagrees and is highly confident this is not a scam. Both verdicts are shown — verify independently through an official channel.'
      : 'The AI engine is more lenient than the rule engine. The rule-based verdict is kept as the safety floor, and the AI view is shown alongside.';

    return {
      final: { score: localScore, category: localCat },
      disagreement: { aiCategory: aiCat, localCategory: localCat, note },
      aiRaised: false,
      urlEvidenceOverride,
    };
  }

  const api = { reconcile };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;      // Node (tests)
  }
  root.ScamShieldReconcile = api; // browser
})(typeof globalThis !== 'undefined' ? globalThis : this);
