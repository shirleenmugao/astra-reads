const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3-multiple-ciphers');

const SQLITE_HEADER = Buffer.from('SQLite format 3\0');

function isPlaintextSQLite(file) {
  let descriptor;
  try {
    descriptor = fs.openSync(file, 'r');
    const header = Buffer.alloc(SQLITE_HEADER.length);
    return fs.readSync(descriptor, header, 0, header.length, 0) === header.length &&
      header.equals(SQLITE_HEADER);
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

function openDatabase(file = path.join(__dirname, 'astra.db')) {
  const key = process.env.DATABASE_ENCRYPTION_KEY;
  if (!key || !/^[a-f0-9]{64}$/i.test(key)) {
    throw new Error('Set DATABASE_ENCRYPTION_KEY to a persistent 64-character hexadecimal key.');
  }
  const database = new Database(file);
  try {
    if (isPlaintextSQLite(file)) {
      const integrity = database.pragma('integrity_check', { simple: true });
      if (integrity !== 'ok') throw new Error('The existing SQLite database failed its integrity check.');
      database.pragma('journal_mode = DELETE');
      database.pragma(`rekey='${key}'`);
      console.warn('Encrypted the existing plaintext SQLite database in place.');
    } else {
      database.pragma(`key='${key}'`);
    }
    const integrity = database.pragma('integrity_check', { simple: true });
    if (integrity !== 'ok') throw new Error('Database key is incorrect or the SQLite database is corrupt.');
    fs.chmodSync(file, 0o600);
    return database;
  } catch (error) {
    database.close();
    throw error;
  }
}

module.exports = { openDatabase };
