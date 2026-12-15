#!/usr/bin/env node
/**
 * ml/train.js
 * ----------------------------------------------------------------------------
 * Trains the Multinomial Naive Bayes message classifier and saves it to
 * engine/model/nb-model.json (loaded automatically by the engine on the
 * backend AND in the mobile app).
 *
 * Usage:
 *   node ml/train.js                       # uses ml/data/messages.tsv
 *   node ml/train.js path/to/SMSSpamCollection path/to/extra.tsv
 *
 * Several files can be combined. Any "label<TAB>text" file works; the UCI
 * label "ham" is mapped to "legitimate". Only the TRAIN split (60 %) is used
 * so that evaluate.js can report honest results on unseen TEST data.
 * ----------------------------------------------------------------------------
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { loadTsv, split, MODEL_DIR } = require('./common');
const nb = require('../engine/naiveBayes');

/**
 * main()
 * Loads data, splits it, trains, prints a summary and writes the model file.
 */
function main() {
  const files = process.argv.slice(2);
  const sources = files.length ? files : [path.join(__dirname, 'data', 'messages.tsv')];
  const rows = sources.flatMap((f) => loadTsv(f));
  const { train } = split(rows);
  const counts = train.reduce((m, r) => ((m[r.label] = (m[r.label] || 0) + 1), m), {});
  console.log(`Loaded ${rows.length} messages from ${sources.length} file(s). Training on ${train.length}:`, counts);

  // minCount 2 keeps the model small when training on large datasets
  const model = nb.train(train, { alpha: 1, minCount: rows.length > 1000 ? 2 : 1 });
  model.trainedAt = new Date().toISOString();
  model.sources = sources.map((s) => path.basename(s));

  fs.mkdirSync(MODEL_DIR, { recursive: true });
  const out = path.join(MODEL_DIR, 'nb-model.json');
  fs.writeFileSync(out, JSON.stringify(model));
  console.log(`Saved model (${model.vocabSize} tokens, ${(fs.statSync(out).size / 1024).toFixed(1)} KB) -> ${path.relative(process.cwd(), out)}`);
}

main();
