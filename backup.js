const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { openDatabase } = require('./database');

const dbPath = process.env.DB_PATH || path.join(__dirname, 'astra.db');
const outDir = process.env.BACKUP_DEST_DIR || path.join(__dirname, 'backups');
const keyHex = process.env.BACKUP_ENCRYPTION_KEY;
if (!keyHex || !/^[a-f0-9]{64}$/i.test(keyHex)) throw new Error('Set BACKUP_ENCRYPTION_KEY to a 64-character hexadecimal key.');
fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });

const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const snapshot = path.join(outDir, `astra-${stamp}.sqlite`);
const encrypted = snapshot + '.enc';
const db = openDatabase(dbPath);
db.exec('BEGIN IMMEDIATE');
try {
  fs.copyFileSync(dbPath, snapshot);
  db.exec('COMMIT');
} catch (error) {
  db.exec('ROLLBACK');
  throw error;
} finally {
  db.close();
}

const key = Buffer.from(keyHex, 'hex');
const iv = crypto.randomBytes(12);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
const plaintext = fs.readFileSync(snapshot);
const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const payload = Buffer.concat([
  Buffer.from('ASTRA-BACKUP-1'),
  iv,
  cipher.getAuthTag(),
  ciphertext
]);
fs.writeFileSync(encrypted, payload, { mode: 0o600 });
fs.unlinkSync(snapshot);

const target = process.env.BACKUP_OFFSITE_TARGET;
if (target) {
  const result = spawnSync('rclone', ['copy', encrypted, target], { stdio: 'inherit' });
  if (result.status !== 0) throw new Error('Encrypted off-site backup upload failed.');
}

const retentionDays = Number(process.env.BACKUP_RETENTION_DAYS || 30);
if (Number.isFinite(retentionDays) && retentionDays > 0) {
  const cutoff = Date.now() - retentionDays * 86400000;
  for (const name of fs.readdirSync(outDir)) {
    if (!name.endsWith('.enc') || name === path.basename(encrypted)) continue;
    const file = path.join(outDir, name);
    if (fs.statSync(file).mtimeMs < cutoff) fs.unlinkSync(file);
  }
}
console.log(`Encrypted backup created: ${encrypted}`);
