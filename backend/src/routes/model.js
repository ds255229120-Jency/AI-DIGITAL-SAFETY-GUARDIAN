/**
 * backend/src/routes/model.js
 * ----------------------------------------------------------------------------
 * Module 8 – Machine Learning model performance for the dashboard.
 *   GET /api/model/metrics -> evaluation results (engine/model/metrics.json,
 *                             produced by `npm run train`), fusion config,
 *                             classifier info and active threat-intel sources.
 * Public (no login) because it contains no personal data.
 * ----------------------------------------------------------------------------
 */
'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const engine = require('../../../engine');
const intel = require('../services/threatIntel');

const router = express.Router();
const MODEL_DIR = path.join(__dirname, '..', '..', '..', 'engine', 'model');

/** readJson(file) – parsed JSON or null if the file is missing. */
function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(path.join(MODEL_DIR, file), 'utf8'));
  } catch {
    return null;
  }
}

router.get('/metrics', (req, res) => {
  const nb = readJson('nb-model.json');
  res.json({
    engineVersion: engine.ENGINE_VERSION,
    metrics: readJson('metrics.json'),
    config: engine.getConfig(),
    classifier: nb ? { type: nb.type, classes: nb.classes, vocabulary: nb.vocabSize, trainedOn: nb.trainedOn, trainedAt: nb.trainedAt, sources: nb.sources } : null,
    threatIntel: intel.sources(),
  });
});

module.exports = router;
