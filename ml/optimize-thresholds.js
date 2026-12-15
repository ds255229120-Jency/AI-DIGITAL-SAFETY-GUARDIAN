#!/usr/bin/env node
/**
 * ml/optimize-thresholds.js
 * ----------------------------------------------------------------------------
 * Validation-based optimisation of the Adaptive Risk Fusion (Module 6).
 *
 * Grid-searches the detector reliability weights and the alert threshold on
 * the VALIDATION split, picking the combination with the best F1-score whose
 * False Positive Rate stays below MAX_FPR (false alarms annoy users and make
 * them switch protection off). The result is written to
 * engine/model/config.json and is used by the backend and the mobile app.
 *
 * Usage: node ml/optimize-thresholds.js [messageFiles...]
 * ----------------------------------------------------------------------------
 */
'use strict';

const fs = require('fs');
const path = require('path');
const engine = require('../engine');
const { DEFAULT_CONFIG } = require('../engine/riskFusion');
const { binaryMetrics, MODEL_DIR } = require('./common');
const { buildSets } = require('./dataset');

const MAX_FPR = 0.05;

/**
 * evaluateConfig(items, cfg)
 * Runs the engine with a candidate configuration and returns metrics.
 */
function evaluateConfig(items, cfg) {
  engine.setConfig(cfg);
  const scores = items.map((it) => engine.analyze(it.input).risk);
  return binaryMetrics(items.map((it) => it.y), scores, cfg.alertThreshold);
}

/**
 * range(from, to, step) – inclusive numeric range helper.
 */
function range(from, to, step) {
  const out = [];
  for (let x = from; x <= to + 1e-9; x += step) out.push(Math.round(x * 1000) / 1000);
  return out;
}

function main() {
  const { validation } = buildSets(process.argv.slice(2));
  let best = null;
  for (const wl of range(0.6, 0.95, 0.05)) {
    for (const wc of range(0.3, 0.9, 0.1)) {
      for (const wu of [0.85, 0.95]) {
        for (const thr of range(0.25, 0.7, 0.025)) {
          const cfg = { ...DEFAULT_CONFIG, weights: { ...DEFAULT_CONFIG.weights, linguistic: wl, classifier: wc, url: wu }, alertThreshold: thr };
          const m = evaluateConfig(validation, cfg);
          const ok = m.fpr <= MAX_FPR;
          const better = !best || (ok && !best.ok) || (ok === best.ok && (m.f1 > best.m.f1 || (m.f1 === best.m.f1 && m.fpr < best.m.fpr)));
          if (better) best = { cfg, m, ok };
        }
      }
    }
  }
  const thr = best.cfg.alertThreshold;
  // Derive display levels around the optimised alert threshold.
  const config = {
    weights: best.cfg.weights,
    agreementBonus: best.cfg.agreementBonus,
    alertThreshold: thr,
    thresholds: {
      low: Math.round((thr / 2) * 1000) / 1000,
      medium: thr,
      high: Math.round((thr + (1 - thr) * 0.4) * 1000) / 1000,
      critical: Math.round((thr + (1 - thr) * 0.75) * 1000) / 1000,
    },
    optimisedOn: { split: 'validation', items: validation.length, maxFpr: MAX_FPR, metrics: best.m, at: new Date().toISOString() },
  };
  fs.writeFileSync(path.join(MODEL_DIR, 'config.json'), JSON.stringify(config, null, 2));
  console.log('Best validation result:', best.m);
  console.log('Saved engine/model/config.json:', JSON.stringify({ weights: config.weights, thresholds: config.thresholds }, null, 0));
}

main();
