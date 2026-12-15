/**
 * ml/common.js
 * ----------------------------------------------------------------------------
 * Shared helpers for the training, optimisation and evaluation scripts:
 * dataset loading, a reproducible stratified train/validation/test split and
 * the evaluation metrics required by the project (Accuracy, Precision, Recall,
 * F1, False Positive Rate, PR-AUC).
 * ----------------------------------------------------------------------------
 */
'use strict';

const fs = require('fs');
const path = require('path');

/**
 * loadTsv(file, labelMap)
 * Reads "label<TAB>text" lines (same format as the UCI SMS Spam Collection,
 * so the original "SMSSpamCollection" file can be used directly).
 * @param {string} file - path to the TSV file
 * @param {Object<string,string>} [labelMap] - rename labels, e.g. {ham:'legitimate'}
 * @returns {Array<{label:string,text:string}>}
 */
function loadTsv(file, labelMap = { ham: 'legitimate' }) {
  return fs
    .readFileSync(file, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim() && !l.startsWith('#'))
    .map((line) => {
      const i = line.indexOf('\t');
      const label = line.slice(0, i).trim().toLowerCase();
      return { label: labelMap[label] || label, text: line.slice(i + 1).trim() };
    })
    .filter((r) => r.label && r.text);
}

/**
 * seededRandom(seed)
 * Small deterministic pseudo-random generator (mulberry32) so every run uses
 * exactly the same split – results are reproducible.
 */
function seededRandom(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * split(rows, ratios, seed)
 * Stratified split: each label keeps the same proportion in every part.
 * @returns {{train:Array, validation:Array, test:Array}}
 */
function split(rows, ratios = [0.6, 0.2, 0.2], seed = 42) {
  const rand = seededRandom(seed);
  const byLabel = {};
  rows.forEach((r) => (byLabel[r.label] = byLabel[r.label] || []).push(r));
  const out = { train: [], validation: [], test: [] };
  for (const list of Object.values(byLabel)) {
    const shuffled = list.slice();
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1));
      [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }
    const nTrain = Math.round(shuffled.length * ratios[0]);
    const nVal = Math.round(shuffled.length * ratios[1]);
    out.train.push(...shuffled.slice(0, nTrain));
    out.validation.push(...shuffled.slice(nTrain, nTrain + nVal));
    out.test.push(...shuffled.slice(nTrain + nVal));
  }
  return out;
}

/**
 * binaryMetrics(yTrue, scores, threshold)
 * @param {number[]} yTrue  - 1 = threat, 0 = legitimate
 * @param {number[]} scores - predicted probability of threat (0..1)
 * @param {number} threshold - score at/above which we predict "threat"
 * @returns {{accuracy,precision,recall,f1,fpr,prAuc,tp,fp,tn,fn,n}}
 */
function binaryMetrics(yTrue, scores, threshold = 0.5) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  yTrue.forEach((y, i) => {
    const p = scores[i] >= threshold ? 1 : 0;
    if (p && y) tp++;
    else if (p && !y) fp++;
    else if (!p && !y) tn++;
    else fn++;
  });
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return {
    accuracy: r4((tp + tn) / yTrue.length),
    precision: r4(precision),
    recall: r4(recall),
    f1: r4(f1),
    fpr: r4(fp + tn ? fp / (fp + tn) : 0),
    prAuc: r4(averagePrecision(yTrue, scores)),
    tp, fp, tn, fn, n: yTrue.length,
  };
}

/**
 * averagePrecision(yTrue, scores)
 * PR-AUC computed as Average Precision (area under the precision-recall curve
 * using the step-wise definition used by scikit-learn).
 */
function averagePrecision(yTrue, scores) {
  const pairs = scores.map((s, i) => [s, yTrue[i]]).sort((a, b) => b[0] - a[0]);
  const positives = yTrue.filter(Boolean).length;
  if (!positives) return 0;
  let tp = 0, fp = 0, ap = 0, prevRecall = 0;
  for (let i = 0; i < pairs.length; i++) {
    if (pairs[i][1]) tp++;
    else fp++;
    // only evaluate at the end of a group of tied scores
    if (i === pairs.length - 1 || pairs[i + 1][0] !== pairs[i][0]) {
      const recall = tp / positives;
      ap += (recall - prevRecall) * (tp / (tp + fp));
      prevRecall = recall;
    }
  }
  return ap;
}

function r4(x) {
  return Math.round(x * 10000) / 10000;
}

const ROOT = path.join(__dirname, '..');
const MODEL_DIR = path.join(ROOT, 'engine', 'model');

module.exports = { loadTsv, split, binaryMetrics, averagePrecision, seededRandom, ROOT, MODEL_DIR };
