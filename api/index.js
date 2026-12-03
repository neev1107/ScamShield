/**
 * Vercel serverless function — mounts the existing Express app.
 * All traffic not matched by a static file is rewritten here (vercel.json);
 * the app's internal /api/health and /api/ai-analyze routes serve it.
 */
module.exports = require('../server/index.js');
