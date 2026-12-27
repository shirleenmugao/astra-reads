const path = require('node:path');
const { openDatabase } = require('./database');
const db = openDatabase(process.env.DB_PATH || path.join(__dirname, 'astra.db'));
const days = Number(process.env.DATA_RETENTION_DAYS || 365);
if (!Number.isFinite(days) || days < 30) throw new Error('DATA_RETENTION_DAYS must be at least 30.');
const cutoff = Date.now() - days * 86400000;
db.exec('BEGIN IMMEDIATE');
try {
  db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now());
  db.prepare("DELETE FROM mpesa_payments WHERE status IN ('failed','paid') AND created_at<?").run(cutoff);
  db.exec('COMMIT');
  console.log(`Retention cleanup complete: sessions expired and terminal M-Pesa requests older than ${days} days removed.`);
} catch (e) {
  db.exec('ROLLBACK');
  throw e;
} finally {
  db.close();
}
