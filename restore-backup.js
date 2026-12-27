const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { openDatabase } = require('./database');

const [encryptedPath, destination] = process.argv.slice(2);
const keyHex = process.env.BACKUP_ENCRYPTION_KEY;
if (!encryptedPath || !destination) throw new Error('Usage: node restore-backup.js backup.enc destination.sqlite');
if (!keyHex || !/^[a-f0-9]{64}$/i.test(keyHex)) throw new Error('Set BACKUP_ENCRYPTION_KEY to the original 64-character hexadecimal key.');
const payload = fs.readFileSync(encryptedPath);
const magic = Buffer.from('ASTRA-BACKUP-1');
if (!payload.subarray(0, magic.length).equals(magic)) throw new Error('Not an Astra Reads backup.');
let offset = magic.length;
const iv = payload.subarray(offset, offset + 12); offset += 12;
const tag = payload.subarray(offset, offset + 16); offset += 16;
const ciphertext = payload.subarray(offset);
const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(keyHex, 'hex'), iv);
decipher.setAuthTag(tag);
const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
const destinationPath = path.resolve(destination), temporaryPath = destinationPath + `.restore-${process.pid}`;
fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
try {
  fs.writeFileSync(temporaryPath, plaintext, { mode: 0o600 });
  const restored = openDatabase(temporaryPath);
  restored.close();
  fs.renameSync(temporaryPath, destinationPath);
  console.log(`Encrypted backup restored to ${destinationPath}. Verify and test before replacing a live database.`);
} catch (error) {
  if (fs.existsSync(temporaryPath)) fs.unlinkSync(temporaryPath);
  throw error;
}
