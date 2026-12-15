/**
 * engine/naiveBayes.js
 * ----------------------------------------------------------------------------
 * A small, dependency-free Multinomial Naive Bayes text classifier.
 *
 * Why Naive Bayes?
 *   - It is a proven baseline for SMS spam detection (it is the classic model
 *     used with the UCI SMS Spam Collection dataset).
 *   - It trains in milliseconds and the trained model is a small JSON file,
 *     so it can run fully on the phone (privacy: text never leaves the device).
 *   - It is explainable: we can list the words that pushed the prediction.
 *
 * Classes used by this project: "legitimate", "spam", "fraud".
 * The model is trained by `ml/train.js` and saved to engine/model/nb-model.json.
 * ----------------------------------------------------------------------------
 */

'use strict';

const { tokenize } = require('./textFeatures');

/**
 * train(samples, options)
 * Learns word statistics for every class.
 * @param {Array<{text:string,label:string}>} samples - labelled training data
 * @param {{alpha?:number, minCount?:number}} options
 *        alpha    – Laplace smoothing (avoids zero probabilities for unseen words)
 *        minCount – ignore tokens seen fewer times than this (reduces noise)
 * @returns {object} serialisable model {classes, priors, counts, totals, vocabSize, alpha}
 */
function train(samples, options = {}) {
  const alpha = options.alpha ?? 1;
  const minCount = options.minCount ?? 1;
  const docCount = {};
  const tokenCounts = {}; // class -> token -> count
  const globalCounts = {};

  for (const { text, label } of samples) {
    docCount[label] = (docCount[label] || 0) + 1;
    tokenCounts[label] = tokenCounts[label] || {};
    for (const t of tokenize(text)) {
      tokenCounts[label][t] = (tokenCounts[label][t] || 0) + 1;
      globalCounts[t] = (globalCounts[t] || 0) + 1;
    }
  }

  const vocab = Object.keys(globalCounts).filter((t) => globalCounts[t] >= minCount);
  const vocabSet = new Set(vocab);
  const classes = Object.keys(docCount).sort();
  const counts = {};
  const totals = {};
  const priors = {};
  for (const c of classes) {
    counts[c] = {};
    totals[c] = 0;
    for (const [t, n] of Object.entries(tokenCounts[c])) {
      if (!vocabSet.has(t)) continue;
      counts[c][t] = n;
      totals[c] += n;
    }
    priors[c] = Math.log(docCount[c] / samples.length);
  }
  return { type: 'multinomial-naive-bayes', version: 1, classes, priors, counts, totals, vocabSize: vocab.length, alpha, trainedOn: samples.length };
}

/**
 * predict(model, text, topK)
 * Classifies a message.
 * @param {object} model - model produced by train()
 * @param {string} text - message to classify
 * @param {number} topK - how many explanatory tokens to return
 * @returns {{label:string, probabilities:Object<string,number>, topTokens:Array<{token,cls,weight}>}}
 *          probabilities sum to 1; topTokens are the words that most favoured
 *          the predicted class compared to "legitimate".
 */
function predict(model, text, topK = 5) {
  if (!model || !model.classes) return { label: 'unknown', probabilities: {}, topTokens: [] };
  const tokens = tokenize(text);
  const { classes, priors, counts, totals, vocabSize, alpha } = model;
  const logp = {};
  const tokenLogLik = {}; // class -> token -> log p(token|class)

  for (const c of classes) {
    let lp = priors[c];
    const denom = totals[c] + alpha * (vocabSize + 1);
    tokenLogLik[c] = {};
    for (const t of tokens) {
      const ll = Math.log(((counts[c][t] || 0) + alpha) / denom);
      tokenLogLik[c][t] = ll;
      lp += ll;
    }
    logp[c] = lp;
  }

  // Convert log-probabilities to normal probabilities with the log-sum-exp trick
  const max = Math.max(...Object.values(logp));
  let sum = 0;
  const probabilities = {};
  for (const c of classes) {
    probabilities[c] = Math.exp(logp[c] - max);
    sum += probabilities[c];
  }
  for (const c of classes) probabilities[c] /= sum;

  const label = classes.reduce((a, b) => (probabilities[a] >= probabilities[b] ? a : b));

  // Explanation: tokens whose likelihood ratio most favours the predicted class
  const base = label === 'legitimate' ? classes.find((c) => c !== 'legitimate') : 'legitimate';
  const seen = new Set();
  const topTokens = [];
  if (base && tokenLogLik[base]) {
    for (const t of tokens) {
      if (seen.has(t) || !model.counts[label][t]) continue;
      seen.add(t);
      topTokens.push({ token: readableToken(t), cls: label, weight: tokenLogLik[label][t] - tokenLogLik[base][t] });
    }
    topTokens.sort((a, b) => b.weight - a.weight);
  }
  return { label, probabilities, topTokens: topTokens.filter((t) => t.weight > 0).slice(0, topK) };
}

/**
 * readableToken(t)
 * Turns internal tokens into words a user understands for explanations,
 * e.g. "__url__" -> "a link", "verify_account" -> "verify account".
 */
function readableToken(t) {
  return t
    .replace(/__url__/g, '[a link]')
    .replace(/__money__/g, '[money amount]')
    .replace(/__longnum__/g, '[long number]')
    .replace(/__num__/g, '[number]')
    .replace(/_/g, ' ')
    .trim();
}

module.exports = { train, predict, readableToken };
