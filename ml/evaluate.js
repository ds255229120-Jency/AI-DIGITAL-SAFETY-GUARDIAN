#!/usr/bin/env node
/**
 * ml/evaluate.js
 * ----------------------------------------------------------------------------
 * Performance evaluation (Section 11 of the project spec).
 *
 * On the held-out TEST split it measures each individual detector and the
 * combined Adaptive Risk Fusion, so the research question "does combining
 * signals beat individual models?" can be answered with numbers:
 *   Accuracy, Precision, Recall, F1-score, False Positive Rate, PR-AUC,
 *   Detection Latency (mean / p95) and Memory consumption.
 * (Battery usage must be measured on a real phone – see README.)
 *
 * Results are printed as a table and saved to engine/model/metrics.json,
 * which the web dashboard shows under "Model performance".
 *
 * Usage: node ml/evaluate.js [messageFiles...]
 * ----------------------------------------------------------------------------
 */
'use strict';

const fs = require('fs');
const path = require('path');
const engine = require('../engine');
const { binaryMetrics, MODEL_DIR } = require('./common');
const { buildSets } = require('./dataset');

/**
 * percentile(values, p) – p-th percentile of a numeric list.
 */
function percentile(values, p) {
  const s = values.slice().sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
}

function main() {
  const { test, train, validation } = buildSets(process.argv.slice(2));
  const cfg = engine.getConfig();
  const heapBefore = process.memoryUsage().heapUsed;

  const latencies = [];
  const results = test.map((it) => {
    const t = process.hrtime.bigint();
    const r = engine.analyze(it.input);
    latencies.push(Number(process.hrtime.bigint() - t) / 1e6);
    return r;
  });
  const heapAfter = process.memoryUsage().heapUsed;
  const y = test.map((it) => it.y);

  const detectors = {
    'Rules / NLP signals only': { scores: results.map((r) => r.components.linguistic), thr: 0.5 },
    'Naive Bayes classifier only': { scores: results.map((r) => r.components.classifier), thr: 0.5 },
    'URL model only': { scores: results.map((r) => r.components.url), thr: 0.5 },
    'Adaptive Risk Fusion (combined)': { scores: results.map((r) => r.risk), thr: cfg.alertThreshold },
  };
  const comparison = Object.entries(detectors).map(([name, d]) => ({ model: name, threshold: d.thr, ...binaryMetrics(y, d.scores, d.thr) }));

  const byChannel = {};
  for (const kind of ['message', 'url']) {
    const idx = test.map((it, i) => (it.kind === kind ? i : -1)).filter((i) => i >= 0);
    byChannel[kind] = binaryMetrics(idx.map((i) => y[i]), idx.map((i) => results[i].risk), cfg.alertThreshold);
  }

  const modelFile = path.join(MODEL_DIR, 'nb-model.json');
  const metrics = {
    evaluatedAt: new Date().toISOString(),
    engineVersion: engine.ENGINE_VERSION,
    dataset: {
      note: 'Small author-written sample dataset bundled with the repo. Re-run with real datasets (UCI SMS Spam, PhishTank, etc.) for publishable numbers – see README.',
      train: train.length,
      validation: validation.length,
      test: test.length,
      positivesInTest: y.filter(Boolean).length,
    },
    alertThreshold: cfg.alertThreshold,
    comparison,
    byChannel,
    latency: {
      meanMs: Math.round((latencies.reduce((a, b) => a + b, 0) / latencies.length) * 1000) / 1000,
      p95Ms: Math.round(percentile(latencies, 95) * 1000) / 1000,
      maxMs: Math.round(Math.max(...latencies) * 1000) / 1000,
    },
    memory: {
      heapUsedMB: Math.round((heapAfter / 1048576) * 100) / 100,
      heapDeltaDuringEvalMB: Math.round(((heapAfter - heapBefore) / 1048576) * 100) / 100,
      modelSizeKB: fs.existsSync(modelFile) ? Math.round(fs.statSync(modelFile).size / 102.4) / 10 : 0,
    },
  };
  fs.writeFileSync(path.join(MODEL_DIR, 'metrics.json'), JSON.stringify(metrics, null, 2));

  console.log(`\nTest set: ${test.length} items (${metrics.dataset.positivesInTest} threats)\n`);
  console.table(comparison.map((c) => ({ model: c.model, acc: c.accuracy, prec: c.precision, rec: c.recall, f1: c.f1, fpr: c.fpr, prAuc: c.prAuc })));
  console.log('By channel (fusion):', byChannel);
  console.log('Latency:', metrics.latency, 'Memory:', metrics.memory);
  console.log('\nSaved engine/model/metrics.json');
}

main();
