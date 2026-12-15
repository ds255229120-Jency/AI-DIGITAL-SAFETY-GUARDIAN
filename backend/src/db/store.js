/**
 * backend/src/db/store.js
 * ----------------------------------------------------------------------------
 * Tiny JSON-file database (zero dependencies).
 *
 * Data lives in DATA_DIR/db.json with three collections: users, devices,
 * threats. Everything is kept in memory for fast reads; every change is
 * written to disk atomically (write temp file -> rename) so a crash can never
 * leave a half-written file.
 *
 * This is ideal for a single-server deployment and for a student/research
 * project. For many thousands of users, swap this file for PostgreSQL – all
 * routes only use the functions exported here, so nothing else changes.
 * ----------------------------------------------------------------------------
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');

const FILE = path.join(config.dataDir, 'db.json');
let data = { users: [], devices: [], threats: [] };
let writing = Promise.resolve();

/**
 * load()
 * Reads the database file into memory (creates it if missing).
 */
function load() {
  fs.mkdirSync(config.dataDir, { recursive: true });
  if (fs.existsSync(FILE)) {
    try {
      data = { users: [], devices: [], threats: [], ...JSON.parse(fs.readFileSync(FILE, 'utf8')) };
    } catch (e) {
      const backup = FILE + '.corrupt-' + Date.now();
      fs.copyFileSync(FILE, backup);
      console.error(`Database file was unreadable; saved a copy to ${backup} and started empty.`);
    }
  }
  return data;
}

/**
 * persist()
 * Queues an atomic write of the whole database. Writes are serialised so two
 * requests can never write at the same time.
 * @returns {Promise<void>}
 */
function persist() {
  writing = writing.then(
    () =>
      new Promise((resolve, reject) => {
        const tmp = FILE + '.tmp';
        fs.writeFile(tmp, JSON.stringify(data), (err) => {
          if (err) return reject(err);
          fs.rename(tmp, FILE, (err2) => (err2 ? reject(err2) : resolve()));
        });
      }),
  ).catch((err) => console.error('DB write failed:', err.message));
  return writing;
}

/** newId() – random unique id for new records. */
function newId() {
  return crypto.randomUUID();
}

/**
 * collection(name)
 * Returns helper functions for one collection.
 */
function collection(name) {
  return {
    /** all(): every record (do not mutate the result directly) */
    all: () => data[name],
    /** find(predicate): records matching a filter function */
    find: (pred) => data[name].filter(pred),
    /** findOne(predicate): first matching record or undefined */
    findOne: (pred) => data[name].find(pred),
    /** insert(doc): adds a record with id/createdAt and saves */
    insert: async (doc) => {
      const rec = { id: newId(), createdAt: new Date().toISOString(), ...doc };
      data[name].push(rec);
      await persist();
      return rec;
    },
    /** insertMany(docs): adds several records with a single disk write */
    insertMany: async (docs) => {
      const now = new Date().toISOString();
      const recs = docs.map((d) => ({ id: newId(), createdAt: now, ...d }));
      data[name].push(...recs);
      await persist();
      return recs;
    },
    /** update(id, changes): merges changes into one record and saves */
    update: async (id, changes) => {
      const rec = data[name].find((r) => r.id === id);
      if (!rec) return null;
      Object.assign(rec, changes, { updatedAt: new Date().toISOString() });
      await persist();
      return rec;
    },
    /** remove(predicate): deletes matching records, returns how many */
    remove: async (pred) => {
      const before = data[name].length;
      data[name] = data[name].filter((r) => !pred(r));
      const removed = before - data[name].length;
      if (removed) await persist();
      return removed;
    },
  };
}

load();

module.exports = {
  users: collection('users'),
  devices: collection('devices'),
  threats: collection('threats'),
  load,
  persist,
  FILE,
};
