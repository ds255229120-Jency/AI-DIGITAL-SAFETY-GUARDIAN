/**
 * ml/dataset.js
 * ----------------------------------------------------------------------------
 * Builds the combined multi-channel evaluation set used by the optimiser and
 * the evaluator: SMS / chat messages AND stand-alone URLs, each with a binary
 * target (1 = threat, 0 = legitimate).
 * ----------------------------------------------------------------------------
 */
'use strict';

const path = require('path');
const { loadTsv, split } = require('./common');

/**
 * buildSets(messageFiles)
 * @param {string[]} [messageFiles] optional message datasets (default sample)
 * @returns {{train:Array, validation:Array, test:Array}} items: {input, y, kind, label}
 */
function buildSets(messageFiles) {
  const msgFiles = messageFiles && messageFiles.length ? messageFiles : [path.join(__dirname, 'data', 'messages.tsv')];
  const messages = split(msgFiles.flatMap((f) => loadTsv(f)));
  const urls = split(loadTsv(path.join(__dirname, 'data', 'urls.tsv')));
  const toItems = (part) => [
    ...messages[part].map((r) => ({ kind: 'message', label: r.label, y: r.label === 'legitimate' ? 0 : 1, input: { channel: 'sms', text: r.text } })),
    ...urls[part].map((r) => ({ kind: 'url', label: r.label, y: r.label === 'safe' ? 0 : 1, input: { channel: 'url', url: r.text } })),
  ];
  return { train: toItems('train'), validation: toItems('validation'), test: toItems('test') };
}

module.exports = { buildSets };
