// Astra Reads. Node 24+, no packages to install.
const http = require('node:http'), crypto = require('node:crypto'), fs = require('node:fs'), path = require('node:path');
const https = require('node:https');
const { openDatabase } = require('./database');
const DEV_EMAIL = process.env.DEV_EMAIL || '', PAY_TO = '0703619757';
const db = openDatabase(process.env.DB_PATH || path.join(__dirname, 'astra.db'));
db.exec(`CREATE TABLE IF NOT EXISTS schools(code TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS users(school TEXT, login TEXT, name TEXT, role TEXT, salt TEXT, hash TEXT, UNIQUE(school,login));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, school TEXT, login TEXT, expires INTEGER);
CREATE TABLE IF NOT EXISTS kv(school TEXT, key TEXT, value TEXT, PRIMARY KEY(school,key));
CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS subscriptions(school TEXT PRIMARY KEY, plan TEXT NOT NULL, started_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, reminder_for INTEGER);
CREATE TABLE IF NOT EXISTS learners(school TEXT NOT NULL, class_id TEXT NOT NULL, learner_id TEXT NOT NULL, display_name TEXT NOT NULL, position INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(school,class_id,learner_id));
CREATE TABLE IF NOT EXISTS learner_private(school TEXT NOT NULL, learner_id TEXT NOT NULL, admission_number TEXT NOT NULL, admission_key TEXT NOT NULL, PRIMARY KEY(school,learner_id), UNIQUE(school,admission_key));
CREATE TABLE IF NOT EXISTS parent_links(school TEXT NOT NULL, learner_id TEXT NOT NULL, parent_key TEXT NOT NULL, PRIMARY KEY(school,learner_id,parent_key));
CREATE TABLE IF NOT EXISTS teacher_assignments(school TEXT NOT NULL, teacher_key TEXT NOT NULL, assignments TEXT NOT NULL, PRIMARY KEY(school,teacher_key));
CREATE TABLE IF NOT EXISTS marks(school TEXT NOT NULL, class_id TEXT NOT NULL, subject TEXT NOT NULL, learner_id TEXT NOT NULL, assessment TEXT NOT NULL, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(school,class_id,subject,learner_id,assessment));
CREATE TABLE IF NOT EXISTS marks_audit(id INTEGER PRIMARY KEY, school TEXT NOT NULL, class_id TEXT NOT NULL, subject TEXT NOT NULL, learner_id TEXT NOT NULL, assessment TEXT NOT NULL, old_value TEXT, new_value TEXT, actor TEXT NOT NULL, changed_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mpesa_payments(checkout_id TEXT PRIMARY KEY, school TEXT NOT NULL, plan TEXT NOT NULL, phone TEXT NOT NULL, receipt TEXT, status TEXT NOT NULL, created_at INTEGER NOT NULL);`);
const one = (q, ...a) => db.prepare(q).get(...a), all = (q, ...a) => db.prepare(q).all(...a), run = (q, ...a) => db.prepare(q).run(...a);
function addColumn(table, column, definition) {
  try { db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`); }
  catch (e) { if (!String(e.message).includes('duplicate column name')) throw e; }
}
addColumn('schools', 'access', 'TEXT');
addColumn('schools', 'pending', 'TEXT');
addColumn('schools', 'pending_plan', 'TEXT');
addColumn('users', 'must_change_password', 'INTEGER NOT NULL DEFAULT 0');
addColumn('users', 'password_is_custom', 'INTEGER NOT NULL DEFAULT 0');
if (!one('SELECT 1 FROM schema_migrations WHERE name=?', 'legacy-school-access-v1')) {
  run('UPDATE schools SET access=code WHERE access IS NULL');
  run('INSERT INTO schema_migrations(name) VALUES(?)', 'legacy-school-access-v1');
}
if (!one('SELECT 1 FROM schema_migrations WHERE name=?', 'legacy-first-login-password-v1')) {
  run("UPDATE users SET must_change_password=1 WHERE role IN ('teacher','parent')");
  run('INSERT INTO schema_migrations(name) VALUES(?)', 'legacy-first-login-password-v1');
}
class Fail extends Error { constructor(code, m) { super(m); this.code = code; } }
const need = (ok, m = 'Not allowed', c = 403) => { if (!ok) throw new Fail(c, m); };
const hash = (p, s) => crypto.scryptSync(p, s, 64).toString('hex');
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
const dataKey = (() => {
  const secret = process.env.DATA_ENCRYPTION_KEY;
  if (!secret) throw new Error('DATA_ENCRYPTION_KEY must be configured before starting Astra Reads.');
  const key = /^[a-f0-9]{64}$/i.test(secret) ? Buffer.from(secret, 'hex') :
    /^[A-Za-z0-9+/]{43}=$/.test(secret) ? Buffer.from(secret, 'base64') :
    crypto.createHash('sha256').update(secret).digest();
  return key.length === 32 ? key : null;
})();
function encryptValue(value) {
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', dataKey, iv);
  const ciphertext = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  return 'enc:v1:' + Buffer.from(iv).toString('base64') + ':' + cipher.getAuthTag().toString('base64') + ':' + ciphertext.toString('base64');
}
function decryptValue(value) {
  if (typeof value !== 'string' || !value.startsWith('enc:v1:')) return value;
  need(dataKey, 'Data encryption key is unavailable. Restore DATA_ENCRYPTION_KEY and restart.', 503);
  const [, , ivB64, tagB64, ciphertextB64] = value.split(':');
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', dataKey, Buffer.from(ivB64, 'base64'));
    decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(ciphertextB64, 'base64')), decipher.final()]).toString('utf8');
  } catch { throw new Fail(500, 'Encrypted data could not be authenticated.'); }
}
const str = v => String(v ?? '').trim();
const privateKey = (school, login) => crypto.createHmac('sha256', dataKey).update(`${school}\0${login}`).digest('hex');
const admissionKey = (school, admission) => crypto.createHmac('sha256', dataKey).update(`${school}\0${admission.toLowerCase()}`).digest('hex');
const email = v => { const e = str(v).toLowerCase(); need(/^\S+@\S+\.\S+$/.test(e), 'Enter a valid email', 400); return e; };
const phone = v => { const p = str(v).replace(/[\s-]/g, '').replace(/^\+?254/, '0'); need(/^0\d{9}$/.test(p), 'Enter a phone number like 07XXXXXXXX', 400); return p; };
// teachers: email + phone. parents: phone + email.
const norm = v => str(v).includes('@') ? str(v).toLowerCase() : str(v).replace(/[\s-]/g, '').replace(/^\+?254/, '0');
function addUser(school, login, password, name, role) {
  need(!one('SELECT 1 FROM users WHERE school=? AND login=?', school, login), 'That username already exists', 400);
  const salt = crypto.randomBytes(16).toString('hex');
  run('INSERT INTO users(school,login,name,role,salt,hash,must_change_password) VALUES(?,?,?,?,?,?,?)',
    school, login, name, role, salt, hash(password, salt), role === 'admin' ? 0 : 1);
}
async function mail(subject, text, to = DEV_EMAIL) {
  need(to && process.env.RESEND_API_KEY && process.env.MAIL_FROM, 'Email delivery is not configured.', 503);
  const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.MAIL_FROM || 'onboarding@resend.dev', to, subject, text }) });
  need(r.ok, 'Email could not be sent. Try again later.', 502);
  return true;
}
const hits = new Map();
function limit(key, max) {
  let h = hits.get(key); if (!h || Date.now() - h.t > 9e5) hits.set(key, h = { n: 0, t: Date.now() });
  need(++h.n <= max, 'Too many attempts. Wait 15 minutes.', 429);
}
const read = (s, k) => {
  const row = one('SELECT value FROM kv WHERE school=? AND key=?', s, k);
  return row ? decryptValue(row.value) : null;
};
const write = (s, k, v) => run('INSERT OR REPLACE INTO kv VALUES(?,?,?)', s, k, encryptValue(v));
const office = s => JSON.parse(read(s, 'office') || '{}');
const scrub = v => JSON.stringify(JSON.parse(v), (k, x) => /password/i.test(k) ? undefined : x);
function syncLearners(school, profile) {
  const activeClasses = new Set();
  for (const cls of profile.classes || []) {
    if (!cls || cls.id === undefined) continue;
    const classId = String(cls.id);
    activeClasses.add(classId);
    const students = String(cls.studentsText || '').split('\n').map(s => s.trim()).filter(Boolean);
    const existing = all('SELECT learner_id,display_name,position FROM learners WHERE school=? AND class_id=? ORDER BY position', school, classId);
    run('UPDATE learners SET active=0 WHERE school=? AND class_id=?', school, classId);
    const used = new Set();
    students.forEach((name, position) => {
      const match = existing.find(row => !used.has(row.learner_id) && decryptValue(row.display_name) === name);
      const id = match?.learner_id || crypto.randomUUID();
      used.add(id);
      run(`INSERT INTO learners(school,class_id,learner_id,display_name,position,active) VALUES(?,?,?,?,?,1)
        ON CONFLICT(school,class_id,learner_id) DO UPDATE SET display_name=excluded.display_name,position=excluded.position,active=1`,
      school, classId, id, encryptValue(name), position);
    });
  }
  for (const row of all('SELECT DISTINCT class_id FROM learners WHERE school=?', school)) {
    if (!activeClasses.has(row.class_id)) run('UPDATE learners SET active=0 WHERE school=? AND class_id=?', school, row.class_id);
  }
}
const DAY = 86400000;
const planDays = plan => plan === 'monthly' ? 30 : plan === 'termly' ? 90 : 0;
function subscriptionFor(school, now = Date.now()) {
  const sub = one('SELECT plan,started_at,expires_at FROM subscriptions WHERE school=?', school);
  const active = !!sub && sub.expires_at > now;
  return {
    plan: sub?.plan || null,
    startedAt: sub?.started_at || null,
    expiresAt: sub?.expires_at || null,
    active,
    daysRemaining: active ? Math.ceil((sub.expires_at - now) / DAY) : 0
  };
}
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const equal = (a, b) => a === b || (a !== undefined && b !== undefined && JSON.stringify(a) === JSON.stringify(b));
const ABSENT = Symbol('absent');
function hasUnsafeKey(value) {
  if (Array.isArray(value)) return value.some(hasUnsafeKey);
  if (!object(value)) return false;
  return Object.entries(value).some(([key, child]) =>
    ['__proto__', 'prototype', 'constructor'].includes(key) || hasUnsafeKey(child));
}
function mergeThreeWay(base, mine, current, path = '') {
  if (equal(mine, base)) return current;
  if (object(base) && object(mine) && object(current)) {
    const out = { ...current };
    for (const key of new Set([...Object.keys(base), ...Object.keys(mine)])) {
      const next = mergeThreeWay(
        Object.hasOwn(base, key) ? base[key] : ABSENT,
        Object.hasOwn(mine, key) ? mine[key] : ABSENT,
        Object.hasOwn(current, key) ? current[key] : ABSENT,
        path ? path + '.' + key : key
      );
      if (next === ABSENT) delete out[key];
      else out[key] = next;
    }
    return out;
  }
  if (equal(current, base) || equal(current, mine)) return mine;
  throw new Fail(409, `Conflicting update to ${path || 'assessment setup'}. Pull the latest data and retry.`);
}
function assessmentSnapshot(school) {
  const meta = JSON.parse(read(school, 'assessment') || '{}');
  const scores = {}, markVersions = {}, learnerIds = {}, roster = new Map();
  for (const row of all('SELECT class_id,learner_id,position FROM learners WHERE school=? AND active=1', school)) {
    roster.set(row.class_id + '\u0000' + row.learner_id, String(row.position));
    (learnerIds[row.class_id] ||= {})[row.position] = row.learner_id;
  }
  for (const row of all('SELECT class_id,subject,learner_id,assessment,value,version FROM marks WHERE school=?', school)) {
    const position = roster.get(row.class_id + '\u0000' + row.learner_id);
    if (position === undefined) continue;
    const storedValue = decryptValue(row.value);
    if (storedValue !== '') (((scores[row.class_id] ||= {})[row.subject] ||= {})[position] ||= {})[row.assessment] = storedValue;
    (((markVersions[row.class_id] ||= {})[row.subject] ||= {})[position] ||= {})[row.assessment] = row.version;
  }
  return { ...meta, scores, markVersions, learnerIds };
}
function migrateLegacyAssessment(school) {
  const raw = read(school, 'assessment');
  if (!raw) return;
  const old = JSON.parse(raw);
  if (!object(old.scores)) return;
  const profileRaw = read(school, 'profile');
  if (profileRaw) syncLearners(school, JSON.parse(profileRaw));
  db.exec('BEGIN IMMEDIATE');
  try {
    for (const [classId, bySubject] of Object.entries(old.scores)) {
      if (!object(bySubject)) continue;
      for (const [subject, byLearner] of Object.entries(bySubject)) {
        if (!object(byLearner)) continue;
        for (const [learnerId, byAssessment] of Object.entries(byLearner)) {
          if (!object(byAssessment)) continue;
          for (const [assessment, value] of Object.entries(byAssessment)) {
            if (value === '' || value === null || value === undefined) continue;
            const learner = one('SELECT learner_id FROM learners WHERE school=? AND class_id=? AND position=? AND active=1',
              school, classId, Number(learnerId));
            if (learner) run(`INSERT OR IGNORE INTO marks(school,class_id,subject,learner_id,assessment,value,version,updated_by,updated_at)
              VALUES(?,?,?,?,?,?,1,'migration',?)`, school, classId, subject, learner.learner_id, assessment, encryptValue(String(value)), Date.now());
          }
        }
      }
    }
    delete old.scores;
    write(school, 'assessment', JSON.stringify(old));
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
function assessmentFor(school) {
  const profileRaw = read(school, 'profile');
  if (profileRaw) syncLearners(school, JSON.parse(profileRaw));
  migrateLegacyAssessment(school);
  return assessmentSnapshot(school);
}
function teachingFor(school, login) {
  const row = one('SELECT assignments FROM teacher_assignments WHERE school=? AND teacher_key=?',
    school, privateKey(school, login));
  return row ? JSON.parse(decryptValue(row.assignments)) : [];
}
function profileFor(school) {
  const raw = read(school, 'profile');
  return raw ? JSON.parse(raw) : { classes: [] };
}
function classFor(profile, classId) {
  return (profile.classes || []).find(c => String(c.id) === String(classId));
}
function parentRecords(school, login) {
  const profile = profileFor(school), key = privateKey(school, login);
  const rows = all(`SELECT l.class_id,l.learner_id,l.display_name,p.admission_number
    FROM parent_links x JOIN learners l ON l.school=x.school AND l.learner_id=x.learner_id
    JOIN learner_private p ON p.school=l.school AND p.learner_id=l.learner_id
    WHERE x.school=? AND x.parent_key=? AND l.active=1 ORDER BY l.class_id,l.position`, school, key);
  return { children: rows.map(row => {
    const cls = classFor(profile, row.class_id);
    const progress = all(`SELECT subject,assessment,value,updated_at FROM marks
      WHERE school=? AND class_id=? AND learner_id=? ORDER BY updated_at DESC`,
    school, row.class_id, row.learner_id).map(mark => ({ ...mark, value: decryptValue(mark.value) }))
      .filter(mark => mark.value !== '').map(mark => ({
        subject: mark.subject, assessment: mark.assessment, mark: mark.value,
        updatedAt: new Date(mark.updated_at).toISOString()
      }));
    return {
      name: decryptValue(row.display_name),
      admissionNumber: decryptValue(row.admission_number),
      className: str(cls?.name),
      stream: str(cls?.stream),
      progress
    };
  }) };
}
function teacherAssessmentView(school, login, assessment) {
  const allowed = teachingFor(school, login);
  const scores = {}, markVersions = {}, learnerIds = {};
  for (const assignment of allowed) {
    const { classId } = assignment;
    for (const subject of assignment.subjects) {
      if (assessment.scores?.[classId]?.[subject]) {
        (scores[classId] ||= {})[subject] = assessment.scores[classId][subject];
      }
      if (assessment.markVersions?.[classId]?.[subject]) {
        (markVersions[classId] ||= {})[subject] = assessment.markVersions[classId][subject];
      }
    }
    if (assessment.learnerIds?.[classId]) learnerIds[classId] = assessment.learnerIds[classId];
  }
  return { ...assessment, scores, markVersions, learnerIds };
}
function saveTeaching(school, login, assignments) {
  need(Array.isArray(assignments) && assignments.length <= 100, 'Invalid teaching assignments.', 400);
  const profile = profileFor(school), classes = new Set((profile.classes || []).map(c => String(c.id)));
  const clean = assignments.map(item => {
    need(object(item) && typeof item.classId === 'string' && classes.has(item.classId) &&
      Array.isArray(item.subjects) && (item.subjects.length > 0 || item.isClassTeacher) &&
      item.subjects.every(s => typeof s === 'string' && str(s).length > 0 && str(s).length <= 120) &&
      typeof item.isClassTeacher === 'boolean', 'Choose a class, subjects and class-teacher status.', 400);
    const subjects = [...new Set(item.subjects.map(str))];
    need(new Set(subjects.map(subject => subject.toLowerCase())).size === subjects.length,
      'Duplicate subjects are not allowed for the same class.', 400);
    return { classId: item.classId, subjects, isClassTeacher: item.isClassTeacher };
  });
  need(new Set(clean.map(x => x.classId)).size === clean.length, 'Each class should appear once.', 400);
  const ownerKey = privateKey(school, login);
  const claimed = new Set(clean.filter(x => x.isClassTeacher).map(x => x.classId));
  for (const row of all('SELECT teacher_key,assignments FROM teacher_assignments WHERE school=?', school)) {
    if (row.teacher_key === ownerKey) continue;
    for (const assignment of JSON.parse(decryptValue(row.assignments))) {
      need(!assignment.isClassTeacher || !claimed.has(assignment.classId),
        'Another teacher is already recorded as class teacher for one of these classes.', 409);
      for (const subject of assignment.subjects) {
        need(!clean.some(item => item.classId === assignment.classId &&
          item.subjects.some(value => value.toLowerCase() === subject.toLowerCase())),
        `Another teacher is already assigned to ${subject} in this class.`, 409);
      }
    }
  }
  run(`INSERT INTO teacher_assignments(school,teacher_key,assignments) VALUES(?,?,?)
    ON CONFLICT(school,teacher_key) DO UPDATE SET assignments=excluded.assignments`,
  school, ownerKey, encryptValue(JSON.stringify(clean)));
  return { assignments: clean };
}
function validateAssessment(data) {
  need(object(data) && Array.isArray(data.subjects) && Array.isArray(data.columns) &&
    object(data.maxScores) && object(data.scores) && !hasUnsafeKey(data),
  'Invalid assessment data; nothing was saved.', 400);
  need(data.subjects.every(x => typeof x === 'string' && x.length <= 120) &&
    data.columns.every(x => typeof x === 'string' && x.length > 0 && x.length <= 120),
  'Invalid assessment subjects or columns; nothing was saved.', 400);
}
function changedScores(school, base, incoming, mergedMeta, actor, role) {
  const profileRaw = read(school, 'profile');
  const profile = profileRaw ? JSON.parse(profileRaw) : {};
  const classes = new Map((profile.classes || []).map(c => [String(c.id), c]));
  const changes = [];
  for (const [classId, bySubject] of Object.entries(incoming.scores)) {
    need(/^[\w-]{1,80}$/.test(classId) && object(bySubject), 'Invalid class marks; nothing was saved.', 400);
    for (const [subject, byLearner] of Object.entries(bySubject)) {
      need(typeof subject === 'string' && object(byLearner), 'Invalid subject marks; nothing was saved.', 400);
      if (role === 'teacher') {
        const assigned = teachingFor(school, actor).some(x => x.classId === classId && x.subjects.includes(subject));
        need(assigned, `You are not assigned to teach ${subject} in this class.`, 403);
      }
      for (const [learnerId, byAssessment] of Object.entries(byLearner)) {
        need(/^\d{1,5}$/.test(learnerId) && object(byAssessment), 'Invalid learner marks; nothing was saved.', 400);
        const cls = classes.get(classId), students = (cls?.studentsText || '').split('\n').map(s => s.trim()).filter(Boolean);
        need(cls && Number(learnerId) < students.length, 'Class or learner is no longer in the school profile; nothing was saved.', 409);
        const learner = one('SELECT learner_id FROM learners WHERE school=? AND class_id=? AND position=? AND active=1',
          school, classId, Number(learnerId));
        need(learner, 'Class or learner is no longer in the school profile; nothing was saved.', 409);
        need(base.learnerIds?.[classId]?.[learnerId] === learner.learner_id,
          'The class roster changed while you were editing; reload the assessment before saving.', 409);
        for (const [assessment, rawValue] of Object.entries(byAssessment)) {
          if (typeof rawValue !== 'string' && typeof rawValue !== 'number') {
            throw new Fail(400, 'Invalid mark value; nothing was saved.');
          }
          const value = String(rawValue).trim() === '' ? null : String(rawValue);
          const before = base.scores?.[classId]?.[subject]?.[learnerId]?.[assessment];
          const normalizedBefore = before === undefined || before === '' || before === null ? null : String(before);
          const record = one('SELECT value,version FROM marks WHERE school=? AND class_id=? AND subject=? AND learner_id=? AND assessment=?',
            school, classId, subject, learner.learner_id, assessment);
          const storedRecordValue = record ? decryptValue(record.value) : '';
          const currentValue = !record || storedRecordValue === '' ? null : storedRecordValue, currentVersion = record?.version || 0;
          if (value === currentValue) continue;
          const baseVersion = base.markVersions?.[classId]?.[subject]?.[learnerId]?.[assessment];
          if ((baseVersion !== undefined && baseVersion !== currentVersion) ||
              (baseVersion === undefined && (currentVersion > 0 || normalizedBefore !== currentValue))) {
            throw new Fail(409, `Mark for ${subject} (learner ${Number(learnerId) + 1}, ${assessment}) changed in another session. Pull latest before retrying.`);
          }
          need(mergedMeta.subjects.includes(subject) && mergedMeta.columns.includes(assessment),
            'Subject or assessment is no longer available; nothing was saved.', 409);
          if (value !== null) {
            const mark = Number(value), max = Number(mergedMeta.maxScores[assessment] || 100);
            need(Number.isFinite(mark) && Number.isFinite(max) && max > 0 && mark >= 0 && mark <= max,
              `Mark for ${subject} (learner ${Number(learnerId) + 1}, ${assessment}) must be between 0 and ${max}.`, 400);
          }
          changes.push({ classId, subject, learnerId: learner.learner_id, assessment, oldValue: currentValue, value, actor });
        }
      }
    }
  }
  return changes;
}
function saveAssessment(school, actor, role, body) {
  let incoming, base;
  try {
    incoming = JSON.parse(body.value);
    base = JSON.parse(body.base || '{}');
  } catch { throw new Fail(400, 'Invalid assessment data; nothing was saved.'); }
  validateAssessment(incoming);
  if (!object(base)) base = {};
  delete incoming.markVersions;
  const profileRaw = read(school, 'profile');
  if (profileRaw) syncLearners(school, JSON.parse(profileRaw));
  migrateLegacyAssessment(school);
  db.exec('BEGIN IMMEDIATE');
  try {
    const current = assessmentSnapshot(school);
    const incomingMeta = { ...incoming }, baseMeta = { ...base }, currentMeta = { ...current };
    for (const meta of [incomingMeta, baseMeta, currentMeta]) {
      delete meta.scores;
      delete meta.markVersions;
      delete meta.learnerIds;
    }
    const mergedMeta = mergeThreeWay(baseMeta, incomingMeta, currentMeta);
    validateAssessment({ ...mergedMeta, scores: incoming.scores });
    const changes = changedScores(school, base, incoming, mergedMeta, actor, role);
    const now = Date.now();
    for (const c of changes) {
      run(`INSERT INTO marks(school,class_id,subject,learner_id,assessment,value,version,updated_by,updated_at)
        VALUES(?,?,?,?,?,?,1,?,?)
        ON CONFLICT(school,class_id,subject,learner_id,assessment) DO UPDATE SET
        value=excluded.value,version=marks.version+1,updated_by=excluded.updated_by,updated_at=excluded.updated_at`,
      school, c.classId, c.subject, c.learnerId, c.assessment, encryptValue(c.value ?? ''), actor, now);
      run(`INSERT INTO marks_audit(school,class_id,subject,learner_id,assessment,old_value,new_value,actor,changed_at)
        VALUES(?,?,?,?,?,?,?,?,?)`, school, c.classId, c.subject, c.learnerId, c.assessment,
      c.oldValue === null ? null : encryptValue(c.oldValue),
      c.value === null ? null : encryptValue(c.value), actor, now);
    }
    delete mergedMeta.scores;
    write(school, 'assessment', JSON.stringify(mergedMeta));
    const result = assessmentSnapshot(school);
    db.exec('COMMIT');
    return JSON.stringify(result);
  } catch (e) { db.exec('ROLLBACK'); throw e; }
}
const same = (a, b) => a.at === b.at && a.text === b.text && a.by === b.by;
// ---- access rules ----
const fromHead=x=>!x.from||x.fromRole==='admin';
const canJoin=(l,me,role)=>role==='admin'||l.owner===me||!l.access||l.access==='all'||l.access===role+'s'||(Array.isArray(l.access)&&l.access.includes(me));
const teacherPosts=(o,me)=>(o.posts||[]).filter(p=>p.from===me||(fromHead(p)&&['Teachers','Everyone',me].includes(p.to))).map(p=>p.from===me||p.to===me?p:{...p,replies:(p.replies||[]).filter(r=>r.from===me||r.fromRole==='admin')});
const teacherView=(o,me)=>{ const {bank,fees,structure,audit,...rest}=o; return {...rest,posts:teacherPosts(o,me),lessons:(o.lessons||[]).filter(l=>canJoin(l,me,'teacher'))}; };
function mergeOffice(old,nu,me,role){
  const head=role==='admin', out=head?{...old,...nu}:{...old}, posts=[...(old.posts||[])], seen=head?posts:teacherPosts(old,me);
  const stamp=x=>({...x,from:me,fromRole:role});
  for(const p of nu.posts||[]){
    const i=posts.findIndex(x=>same(x,p));
    if(i<0){ posts.unshift({...stamp(p),to:head?p.to:'Principal',replies:[]}); continue; }
    if(!seen.some(x=>same(x,p))) continue;
    for(const r of p.replies||[]) if(!(posts[i].replies||[]).some(x=>same(x,r))) posts[i]={...posts[i],replies:[...(posts[i].replies||[]),{...stamp(r),role:head?'Principal':'Teacher'}]};
  }
  out.posts=posts;
  const lessons=[...(old.lessons||[])];
  for(const l of nu.lessons||[]) if(!lessons.some(x=>x.title===l.title&&x.when===l.when&&x.link===l.link)) lessons.unshift({...l,owner:me});
  out.lessons=lessons;
  if(!head){ out.remarks={...old.remarks}; for(const [k,r] of Object.entries(nu.remarks||{})){ const o=out.remarks[k]||{}; if((r.teacher||'')!==(o.teacher||'')) out.remarks[k]={...o,teacher:r.teacher,ok:false}; } }
  return out;
}
function familyView(o,me,revision){
  return {structure:o.structure?.published||null, bank:o.bank||'', revision,
    posts:(o.posts||[]).filter(p=>fromHead(p)&&['Parents','Everyone',me].includes(p.to)).map(p=>({...p,replies:(p.replies||[]).filter(r=>r.from===me||r.fromRole==='admin')})),
    lessons:(o.lessons||[]).filter(l=>canJoin(l,me,'parent'))};
}
const fileIds=v=>[v.structure?.doc,...(v.posts||[]).flatMap(p=>[...(p.files||[]),...(p.replies||[]).flatMap(r=>r.files||[])])].filter(Boolean).map(f=>f.id);
const revisions = s => JSON.parse(read(s, 'revisionIndex') || '[]');

// 8 characters: exactly 4 capital letters and 4 numbers, mixed, never shared by two schools
function newSchoolCode() {
  const pick = set => set[crypto.randomInt(set.length)];
  for (;;) {
    const c = [...Array(4)].map(() => pick('ABCDEFGHJKLMNPQRSTUVWXYZ')).concat([...Array(4)].map(() => pick('23456789')));
    for (let i = c.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [c[i], c[j]] = [c[j], c[i]]; }
    const code = c.join('');
    if (!one('SELECT 1 FROM schools WHERE code=? OR access=? OR pending=?', code, code, code)) return code;
  }
}
async function issueCode(school, who, ref, plan) {
  ref = str(ref).toUpperCase(); need(/^[A-Z0-9]{10}$/.test(ref), 'Enter the 10-character M-Pesa code', 400);
  need(planDays(plan) > 0, 'Choose a valid subscription plan', 400);
  limit('pay' + school, 5);
  const s = one('SELECT name,pending FROM schools WHERE code=?', school);
  need(s && !s.pending, 'A payment confirmation is already pending for this school.', 409);
  const code = newSchoolCode();
  await mail('New school code for ' + s.name, `Administrator: ${who.name} <${who.login}>\nM-Pesa code: ${ref}\nAmount expected: ${plan === 'monthly' ? 'KES 1,000 (monthly)' : 'KES 3,000 (termly)'} to ${PAY_TO}\n\nNEW SCHOOL CODE: ${code}\n\nCheck your M-Pesa messages first. Only if the money arrived, send this code to the school.`);
  run('UPDATE schools SET pending=?,pending_plan=? WHERE code=?', code, plan, school);
  return { message: 'Received. Once your payment is confirmed, you will be sent your new school code.' };
}
async function darajaAccessToken() {
  const key = process.env.MPESA_CONSUMER_KEY, secret = process.env.MPESA_CONSUMER_SECRET;
  need(key && secret, 'Live M-Pesa is not configured. Use manual confirmation.', 503);
  const response = await fetch('https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials', {
    headers: { Authorization: 'Basic ' + Buffer.from(key + ':' + secret).toString('base64') }
  });
  const data = await response.json();
  need(response.ok && data.access_token, 'M-Pesa authorization failed.', 502);
  return data.access_token;
}
async function mpesaStkPush(school, who, plan, phoneNumber) {
  need(process.env.MPESA_BUSINESS_SHORTCODE && process.env.MPESA_PASSKEY && process.env.MPESA_CALLBACK_URL,
    'Live M-Pesa is not configured. Use manual confirmation.', 503);
  need(planDays(plan) > 0, 'Choose a valid subscription plan', 400);
  const p = phone(phoneNumber), amount = plan === 'monthly' ? 1000 : 3000;
  limit('mpesa' + school, 5);
  const timestamp = new Date().toISOString().replace(/[-T:.Z]/g, '').slice(0, 14);
  const shortcode = process.env.MPESA_BUSINESS_SHORTCODE;
  const password = crypto.createHash('sha256').update(shortcode + process.env.MPESA_PASSKEY + timestamp).digest('base64');
  const token = await darajaAccessToken();
  const base = process.env.MPESA_API_BASE || 'https://sandbox.safaricom.co.ke';
  const response = await fetch(base + '/mpesa/stkpush/v1/processrequest', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      BusinessShortCode: shortcode, Password: password, Timestamp: timestamp,
      TransactionType: 'CustomerPayBillOnline', Amount: amount,
      PartyA: p, PartyB: shortcode, PhoneNumber: p, CallBackURL: process.env.MPESA_CALLBACK_URL,
      AccountReference: String(school).slice(0, 12), TransactionDesc: 'Astra Reads ' + plan + ' subscription'
    })
  });
  const data = await response.json();
  need(response.ok && data.CheckoutRequestID && data.ResponseCode === '0', data.errorMessage || data.ResponseDescription || 'M-Pesa request failed.', 502);
  run(`INSERT OR REPLACE INTO mpesa_payments(checkout_id,school,plan,phone,receipt,status,created_at)
    VALUES(?,?,?,?,NULL,'pending',?)`, data.CheckoutRequestID, school, plan, p, Date.now());
  return { message: 'M-Pesa prompt sent. Enter your PIN to complete payment.', checkoutId: data.CheckoutRequestID };
}
async function sendExpiryReminders() {
  const now = Date.now();
  const due = all('SELECT school,plan,expires_at FROM subscriptions WHERE expires_at>? AND expires_at<=? AND (reminder_for IS NULL OR reminder_for!=expires_at)',
    now, now + 7 * DAY);
  for (const sub of due) {
    const admins = all("SELECT login,name FROM users WHERE school=? AND role='admin'", sub.school);
    let sent = admins.length > 0;
    for (const admin of admins) {
      try {
        const ok = await mail('Astra Reads subscription expires soon',
          `Hello ${admin.name},\n\nYour ${sub.plan} Astra Reads subscription expires on ${new Date(sub.expires_at).toISOString()}. Please renew before then to avoid interruption. Your school records will remain available after expiry.`,
          admin.login);
        sent = sent && ok;
      } catch (e) { sent = false; console.error('Subscription reminder failed:', e.message); }
    }
    if (sent) run('UPDATE subscriptions SET reminder_for=? WHERE school=? AND expires_at=?', sub.expires_at, sub.school, sub.expires_at);
  }
}
const routes = {
  register(b, u, ip) {
    limit('reg' + ip, 3);
    const e = email(b.email), name = str(b.name), school = str(b.school);
    need(name && school && str(b.password).length >= 10, 'Fill in everything. Password needs 10+ characters.', 400);
    const id = crypto.randomBytes(8).toString('hex');
    run('INSERT INTO schools(code,name) VALUES(?,?)', id, school); addUser(id, e, b.password, name, 'admin');
    return { message: 'Account created.' };
  },
  async billing(b, u, ip) {
    const e = email(b.email); limit('bill' + e, 10); limit('ip' + ip, 100);
    const x = all("SELECT * FROM users WHERE login=? AND role='admin'", e).find(x => crypto.timingSafeEqual(Buffer.from(hash(String(b.password), x.salt)), Buffer.from(x.hash)));
    need(x, 'Wrong email or password', 401);
    return b.ref ? issueCode(x.school, x, b.ref, b.plan) : { payTo: PAY_TO };
  },
  login(b, u, ip) {
    const code = str(b.code).toUpperCase(), login = norm(b.login);
    limit(code + login, 5); limit('ip' + ip, 100);
    const sch = one('SELECT * FROM schools WHERE access=? OR pending=?', code, code);
    const x = sch && one('SELECT * FROM users WHERE school=? AND login=?', sch.code, login);
    const pw = x?.password_is_custom ? String(b.password) :
      x?.role === 'teacher' ? str(b.password).replace(/[\s-]/g, '').replace(/^\+?254/, '0') :
      x?.role === 'parent' ? str(b.password).toLowerCase() : String(b.password);
    need(x && crypto.timingSafeEqual(Buffer.from(hash(pw, x.salt)), Buffer.from(x.hash)), 'Wrong school code, username or password', 401);
    hits.delete(code + login);
    if (sch.pending === code) {
      const plan = sch.pending_plan, days = planDays(plan);
      need(days > 0, 'This payment confirmation is invalid. Contact the administrator.', 409);
      db.exec('BEGIN IMMEDIATE');
      try {
        const now = Date.now(), previous = one('SELECT expires_at FROM subscriptions WHERE school=?', sch.code)?.expires_at || 0;
        const startsAt = Math.max(now, previous), expiresAt = startsAt + days * DAY;
        run(`INSERT INTO subscriptions(school,plan,started_at,expires_at,reminder_for) VALUES(?,?,?,?,NULL)
          ON CONFLICT(school) DO UPDATE SET plan=excluded.plan,started_at=excluded.started_at,expires_at=excluded.expires_at,reminder_for=NULL`,
        sch.code, plan, startsAt, expiresAt);
        run('UPDATE schools SET access=?,pending=NULL,pending_plan=NULL WHERE code=?', code, sch.code);
        db.exec('COMMIT');
      } catch (e) { db.exec('ROLLBACK'); throw e; }
    }
    const token = crypto.randomBytes(32).toString('hex');
    run('INSERT INTO sessions VALUES(?,?,?,?)', sha(token), sch.code, login, Date.now() + 432e5);
    return { token, code, login, role: x.role, name: x.name, mustChangePassword: !!x.must_change_password, subscription: subscriptionFor(sch.code) };
  },
  'change-password'(b, u) {
    const password = String(b.password || '');
    need(password.length >= 12, 'Choose a password with at least 12 characters.', 400);
    const salt = crypto.randomBytes(16).toString('hex');
    run('UPDATE users SET salt=?,hash=?,must_change_password=0,password_is_custom=1 WHERE school=? AND login=?',
      salt, hash(password, salt), u.school, u.login);
    return { message: 'Password updated.' };
  },
  subscription(b, u) { return subscriptionFor(u.school); },
  'marks-audit'(b, u) {
    need(u.role === 'admin');
    const positions = new Map(all('SELECT class_id,learner_id,position FROM learners WHERE school=? AND active=1', u.school)
      .map(row => [row.class_id + '\u0000' + row.learner_id, row.position]));
    const entries = all(`SELECT id,class_id,subject,learner_id,assessment,old_value,new_value,actor,changed_at
      FROM marks_audit WHERE school=? ORDER BY id DESC LIMIT 100`, u.school);
    return { entries: entries.map(({ learner_id, ...entry }) => ({
      ...entry,
      old_value: entry.old_value === null ? null : decryptValue(entry.old_value),
      new_value: entry.new_value === null ? null : decryptValue(entry.new_value),
      learner_index: positions.get(entry.class_id + '\u0000' + learner_id) ?? null
    })) };
  },
  members(b, u) {
    need(u.role === 'admin');
    if (b.op === 'add') {
      need(['teacher', 'parent'].includes(b.role) && str(b.name), 'Role and name are required', 400);
      const e = email(b.email), p = phone(b.phone), t = b.role === 'teacher';
      addUser(u.school, t ? e : p, t ? p : e, str(b.name), b.role);
    } else if (b.op === 'remove') {
      const l = norm(b.login); need(l !== u.login, 'You cannot remove yourself', 400);
      const target = one('SELECT role FROM users WHERE school=? AND login=?', u.school, l);
      if (target?.role === 'parent') run('DELETE FROM parent_links WHERE school=? AND parent_key=?', u.school, privateKey(u.school, l));
      if (target?.role === 'teacher') run('DELETE FROM teacher_assignments WHERE school=? AND teacher_key=?', u.school, privateKey(u.school, l));
      run('DELETE FROM users WHERE school=? AND login=?', u.school, l); run('DELETE FROM sessions WHERE school=? AND login=?', u.school, l);
    }
    return { members: all('SELECT login,name,role FROM users WHERE school=?', u.school) };
  },
  'parent-records'(b, u) {
    need(u.role === 'parent');
    return parentRecords(u.school, u.login);
  },
  'parent-links'(b, u) {
    need(u.role === 'admin');
    if (b.op === 'link') {
      const login = norm(b.parentLogin), parent = one("SELECT login FROM users WHERE school=? AND login=? AND role='parent'", u.school, login);
      need(parent, 'Choose a parent account from this school.', 400);
      const classId = str(b.classId), position = Number(b.position), admission = str(b.admissionNumber);
      need(admission && admission.length <= 60 && Number.isInteger(position) && position >= 0,
        'Enter an admission number and select a learner.', 400);
      const profile = profileFor(u.school), cls = classFor(profile, classId);
      need(cls, 'The selected class no longer exists.', 409);
      syncLearners(u.school, profile);
      const learner = one('SELECT learner_id FROM learners WHERE school=? AND class_id=? AND position=? AND active=1',
        u.school, classId, position);
      need(learner, 'The selected learner is no longer active.', 409);
      const uniqueKey = admissionKey(u.school, admission);
      need(!one('SELECT learner_id FROM learner_private WHERE school=? AND admission_key=? AND learner_id!=?',
        u.school, uniqueKey, learner.learner_id), 'That admission number is already assigned to another learner.', 409);
      db.exec('BEGIN IMMEDIATE');
      try {
        run(`INSERT INTO learner_private(school,learner_id,admission_number,admission_key) VALUES(?,?,?,?)
          ON CONFLICT(school,learner_id) DO UPDATE SET admission_number=excluded.admission_number,admission_key=excluded.admission_key`,
        u.school, learner.learner_id, encryptValue(admission), uniqueKey);
        run('INSERT OR IGNORE INTO parent_links(school,learner_id,parent_key) VALUES(?,?,?)',
          u.school, learner.learner_id, privateKey(u.school, login));
        db.exec('COMMIT');
      } catch (e) { db.exec('ROLLBACK'); throw e; }
    } else if (b.op === 'unlink') {
      const login = norm(b.parentLogin), parent = one("SELECT login FROM users WHERE school=? AND login=? AND role='parent'", u.school, login);
      need(parent && typeof b.learnerId === 'string', 'Choose a parent and learner to unlink.', 400);
      run('DELETE FROM parent_links WHERE school=? AND learner_id=? AND parent_key=?',
        u.school, b.learnerId, privateKey(u.school, login));
    }
    const parents = all("SELECT login,name FROM users WHERE school=? AND role='parent'", u.school);
    const parentsByKey = new Map(parents.map(parent => [privateKey(u.school, parent.login), parent]));
    const profile = profileFor(u.school);
    const links = all(`SELECT x.learner_id,x.parent_key,l.class_id,l.display_name,p.admission_number
      FROM parent_links x JOIN learners l ON l.school=x.school AND l.learner_id=x.learner_id
      JOIN learner_private p ON p.school=l.school AND p.learner_id=l.learner_id
      WHERE x.school=? AND l.active=1 ORDER BY l.class_id,l.position`, u.school)
      .flatMap(row => {
        const parent = parentsByKey.get(row.parent_key), cls = classFor(profile, row.class_id);
        return parent ? [{
          learnerId: row.learner_id, parentLogin: parent.login, parentName: parent.name,
          learnerName: decryptValue(row.display_name), admissionNumber: decryptValue(row.admission_number),
          className: str(cls?.name), stream: str(cls?.stream)
        }] : [];
      });
    return { links };
  },
  teaching(b, u) {
    need(u.role === 'teacher');
    if (b.op === 'save') return saveTeaching(u.school, u.login, b.assignments);
    return { assignments: teachingFor(u.school, u.login) };
  },
  kv(b, u) {
    need(['admin', 'teacher'].includes(u.role));
    const m = /^school:[^:]+:(profile|register|assessment|revisionIndex|office|(?:revisionFile|file):[\w-]+)$/.exec(b.key);
    need(m, 'Bad key', 400); const k = m[1]; // the school always comes from the login, never from the request
    if (b.op === 'get') {
      if (k === 'assessment') {
        const assessment = assessmentFor(u.school);
        return { value: JSON.stringify(u.role === 'teacher' ? teacherAssessmentView(u.school, u.login, assessment) : assessment) };
      }
      const v = read(u.school, k);
      if (u.role === 'teacher' && k === 'office') return { value: v && JSON.stringify(teacherView(JSON.parse(v), u.login)) };
      if (u.role === 'teacher' && k.startsWith('file:')) need(fileIds(teacherView(office(u.school), u.login)).includes(k.slice(5)));
      return { value: v };
    }
    need(u.role === 'admin' || k !== 'profile');
    if (u.role === 'teacher') need(!(k === 'office' && b.op === 'delete') && !(k.startsWith('file:') && read(u.school, k)), 'Only the principal can change this');
    if (b.op === 'delete') run('DELETE FROM kv WHERE school=? AND key=?', u.school, k);
    else {
      need(typeof b.value === 'string', 'Bad value', 400);
      if (k === 'register') {
        const next = JSON.parse(b.value), old = JSON.parse(read(u.school, 'register') || '{}');
        const attendance = { ...(old.attendance || {}) };
        for (const c of JSON.parse(read(u.school, 'profile') || '{}').classes || [])
          if (String(c.classTeacherLogin || '').trim().toLowerCase() === String(u.login).toLowerCase() && next.attendance?.[c.id]) attendance[c.id] = next.attendance[c.id];
        write(u.school, k, JSON.stringify({ ...next, attendance }));
      }
      else if (k === 'assessment') return { value: saveAssessment(u.school, u.login, u.role, b) };
      else if (k === 'office') write(u.school, k, JSON.stringify(mergeOffice(office(u.school), JSON.parse(b.value), u.login, u.role)));
      else if (k === 'profile') {
        let profile;
        try { profile = JSON.parse(scrub(b.value)); }
        catch { throw new Fail(400, 'Invalid school profile.'); }
        db.exec('BEGIN IMMEDIATE');
        try {
          write(u.school, k, JSON.stringify(profile));
          syncLearners(u.school, profile);
          db.exec('COMMIT');
        } catch (e) { db.exec('ROLLBACK'); throw e; }
      } else write(u.school, k, b.value);
    }
    return {};
  },
  family(b, u) {
    need(u.role === 'parent');
    const o = office(u.school);
    if (b.op === 'reply') {
      const p = familyView(o, u.login, []).posts.some(x => same(x, b.post)) && o.posts.find(x => same(x, b.post));
      need(p && str(b.text), 'Write a reply', 400);
      const files = [];
      if (b.file) {
        need(/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png)$/i.test(b.file.name) && /^data:/.test(b.file.data) && b.file.data.length < 4.2e6, 'Unsupported file, or over 3 MB', 400);
        const id = crypto.randomBytes(8).toString('hex'); write(u.school, 'file:' + id, b.file.data); files.push({ id, name: str(b.file.name) });
      }
      (p.replies ||= []).push({ by: u.name, role: 'Parent', from: u.login, fromRole: 'parent', text: str(b.text), files, at: new Date().toLocaleString() });
      write(u.school, 'office', JSON.stringify(o));
    } else if (b.op === 'file') {
      const list = revisions(u.school);
      if (list.some(x => x.id === b.id)) return { data: read(u.school, 'revisionFile:' + b.id) };
      need(fileIds(familyView(o, u.login, [])).includes(b.id)); return { data: read(u.school, 'file:' + b.id) };
    }
    return familyView(o, u.login, revisions(u.school));
  },
  async payment(b, u) {
    need(u.role === 'admin');
    if (b.ref) return issueCode(u.school, u, b.ref, b.plan);
    need(b.phone, 'Enter the phone number to receive the M-Pesa prompt.', 400);
    return mpesaStkPush(u.school, u, b.plan, b.phone);
  },
  async ai(b, u) {
    need(['admin', 'teacher'].includes(u.role)); limit('ai' + u.school, 30);
    need(process.env.ANTHROPIC_API_KEY, 'AI is not set up yet', 503);
    const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body: JSON.stringify({ model: process.env.AI_MODEL || 'claude-sonnet-5-6', max_tokens: 4000, system: b.system, messages: b.messages }) });
    return await r.json();
  }
};

const requestHandler = async (req, res) => {
  if (req.method === 'GET' && req.url === '/health') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    return res.end(JSON.stringify({ status: 'ok', service: 'astra-reads', timestamp: new Date().toISOString() }));
  }
  if (req.method === 'GET' && req.url === '/stats') {
    const users = all(`SELECT role,COUNT(*) AS count FROM users GROUP BY role`);
    const counts = Object.fromEntries(users.map(row => [row.role, row.count]));
    const body = JSON.stringify({
      schools: one('SELECT COUNT(*) AS count FROM schools').count,
      administrators: counts.admin || 0,
      teachers: counts.teacher || 0,
      parents: counts.parent || 0
    });
    res.writeHead(200, {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer'
    });
    return res.end(body);
  }
  if (req.method === 'POST' && req.url === '/mpesa/callback') {
    if (process.env.MPESA_CALLBACK_SECRET && req.headers['x-callback-secret'] !== process.env.MPESA_CALLBACK_SECRET) {
      res.writeHead(401, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Unauthorized callback' }));
    }
    const chunks = []; let n = 0;
    try {
      for await (const c of req) { n += c.length; need(n < 100e3, 'Too large', 413); chunks.push(c); }
      const body = JSON.parse(Buffer.concat(chunks).toString());
      const callback = body.Body?.stkCallback;
      if (callback?.ResultCode === 0) {
        const checkout = callback.CheckoutRequestID;
        const payment = one('SELECT * FROM mpesa_payments WHERE checkout_id=?', checkout);
        if (payment && payment.status === 'pending') {
          const receiptItem = callback.CallbackMetadata?.Item?.find(x => x.Name === 'MpesaReceiptNumber');
          const receipt = receiptItem?.Value ? String(receiptItem.Value) : null;
          const now = Date.now(), previous = one('SELECT expires_at FROM subscriptions WHERE school=?', payment.school)?.expires_at || 0;
          const startsAt = Math.max(now, previous), expiresAt = startsAt + planDays(payment.plan) * DAY;
          db.exec('BEGIN IMMEDIATE');
          try {
            run(`INSERT INTO subscriptions(school,plan,started_at,expires_at,reminder_for) VALUES(?,?,?,?,NULL)
              ON CONFLICT(school) DO UPDATE SET plan=excluded.plan,started_at=excluded.started_at,expires_at=excluded.expires_at,reminder_for=NULL`,
            payment.school, payment.plan, startsAt, expiresAt);
            run(`UPDATE mpesa_payments SET receipt=?,status='paid' WHERE checkout_id=?`, receipt, checkout);
            db.exec('COMMIT');
          } catch (e) { db.exec('ROLLBACK'); throw e; }
        }
      } else if (callback?.CheckoutRequestID) {
        run(`UPDATE mpesa_payments SET status='failed' WHERE checkout_id=?`, callback.CheckoutRequestID);
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ResultCode: 0, ResultDesc: 'Accepted' }));
    } catch (e) {
      console.error('M-Pesa callback error:', e);
      res.writeHead(500, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Callback could not be processed' }));
    }
  }
  const send = (c, o) => { res.writeHead(c, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'content-security-policy': "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com",
    ...(process.env.TLS_CERT && process.env.TLS_KEY ? { 'strict-transport-security': 'max-age=31536000; includeSubDomains' } : {})
  }); res.end(JSON.stringify(o)); };
  if (req.method === 'GET' && req.url !== '/') return send(404, { error: 'Not found' });
  try {
    if (req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      const publicUrl = process.env.PUBLIC_URL || 'https://www.mywebsite.com';
      const html = fs.readFileSync(__dirname + '/index.html', 'utf8').replaceAll('{{PUBLIC_URL}}', publicUrl);
      return res.end(html);
    }
    const name = req.url.slice(1);
    need(req.method === 'POST' && Object.hasOwn(routes, name) && req.headers['content-type'] === 'application/json', 'Not found', 404);
    let u = null;
    if (!['login', 'register', 'billing'].includes(name)) {
      u = one('SELECT u.* FROM sessions s JOIN users u ON u.school=s.school AND u.login=s.login WHERE s.token=? AND s.expires>?', sha(str(req.headers.authorization).replace('Bearer ', '')), Date.now());
      need(u, 'Please log in', 401);
      if (u.must_change_password) need(name === 'change-password', 'Change your initial password before using Astra Reads.', 403);
      if (!['payment', 'subscription', 'change-password'].includes(name)) {
        need(subscriptionFor(u.school).active, 'Your school subscription has expired or is not active. An administrator must renew it.', 402);
      }
    }
    const chunks = []; let n = 0;
    for await (const c of req) { n += c.length; need(n < 6e6, 'Too large', 413); chunks.push(c); }
    send(200, await routes[name](JSON.parse(Buffer.concat(chunks).toString() || '{}'), u, req.socket.remoteAddress));
  } catch (e) {
    if (!(e instanceof Fail)) console.error(e);
    send(e.code > 0 ? e.code : 500, { error: e instanceof Fail ? e.message : 'Server error' });
  }
};
let server;
if (process.env.TLS_CERT && process.env.TLS_KEY) {
  server = https.createServer({
    cert: fs.readFileSync(process.env.TLS_CERT),
    key: fs.readFileSync(process.env.TLS_KEY),
    minVersion: 'TLSv1.2'
  }, requestHandler);
} else {
  console.warn('TLS_CERT/TLS_KEY are not configured; HTTPS is disabled.');
  server = http.createServer(requestHandler);
}
server.listen(process.env.PORT || 3000, () => {
  console.log(`Astra Reads running with ${process.env.TLS_CERT ? 'HTTPS' : 'HTTP'} on port ${process.env.PORT || 3000}`);
  sendExpiryReminders().catch(e => console.error('Subscription reminder check failed:', e));
});
setInterval(() => sendExpiryReminders().catch(e => console.error('Subscription reminder check failed:', e)), 24 * 60 * 60 * 1000).unref();
