// End-to-end flows through the real Cloud Functions on the emulators: npm run test:flows (repo root).
// Callables are invoked over HTTP with unsigned ID tokens, which the Functions emulator accepts.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { getFirestore, Timestamp, FieldValue } from 'firebase-admin/firestore';
import { getStorage } from 'firebase-admin/storage';
import { getAuth } from 'firebase-admin/auth';
import * as C from '../../js/crypto.js';
import { softPasskey } from './webauthn-soft.js';

const PROJECT = 'demo-secure-transfer';
process.env.GCLOUD_PROJECT = PROJECT;
process.env.FIREBASE_CONFIG = JSON.stringify({ projectId: PROJECT, storageBucket: `${PROJECT}.appspot.com` });
process.env.FIREBASE_STORAGE_EMULATOR_HOST ||= '127.0.0.1:9199';
// Same Admin SDK app the functions use, so runCleanup can be run directly.
const { runCleanup } = await import('../src/index.js');
const db = getFirestore();
const bucket = getStorage().bucket();
const FAST = 1000;

function token(uid, { admin = false, mfa = true, email = `${uid}@example.gov` } = {}) {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  return `${b({ alg: 'none', typ: 'JWT' })}.${b({
    iss: `https://securetoken.google.com/${PROJECT}`, aud: PROJECT, sub: uid, user_id: uid, iat: now, exp: now + 3600, auth_time: now,
    email, ...(admin ? { admin: true } : {}),
    firebase: { sign_in_provider: 'password', ...(mfa ? { sign_in_second_factor: 'totp' } : {}) },
  })}.`;
}
// Every flow goes through the single "api" function, as the portal does.
async function call(name, data, who, headers = {}) { return post('api', { op: name, data }, who, headers); }
async function post(fn, data, who, headers = {}) {
  const res = await fetch(`http://127.0.0.1:5001/${PROJECT}/us-east1/${fn}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...(who ? { Authorization: `Bearer ${who}` } : {}), ...headers },
    body: JSON.stringify({ data }),
  });
  const body = await res.json();
  if (body.error) { const e = new Error(body.error.message); e.status = body.error.status; throw e; }
  return body.result;
}
const rejects = async (p, status) => { await assert.rejects(p, (e) => { assert.equal(e.status, status, e.message); return true; }); };

const K = {};
const ADMIN = token('admin1', { admin: true, email: 'nate@example.gov' });
async function seedUser(uid, admin = false) {
  K[uid] = await C.generateKeyPair();
  await db.doc(`users/${uid}`).set({ email: `${uid}@example.gov`, name: uid, admin, removed: false, createdAt: Date.now() });
  await db.doc(`publicKeys/${uid}`).set({ jwk: K[uid].publicJwk });
}
async function put(path, bytes) { await bucket.file(path).save(Buffer.from(bytes), { contentType: 'application/octet-stream' }); }
async function fetchBytes(url) { const r = await fetch(url); assert.equal(r.status, 200, 'download ' + url); return new Uint8Array(await r.arrayBuffer()); }

async function upload(fid, uid, who, text, options = {}) {
  const { recipients } = await call('recipients', { folder: fid }, who);
  const sealed = await C.sealFile(new TextEncoder().encode(text), `${uid}-${Date.now()}.csv`, recipients);
  const fileId = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
  await put(`folders/${fid}/${uid}/${fileId}`, sealed.ciphertext);
  await call('finalizeUpload', { folder: fid, fileId, name: sealed.name, sha256: sealed.sha256, size: text.length, keys: sealed.keys, ext: 'csv', options }, who);
  return { fileId, recipients: recipients.map((r) => r.id) };
}
async function download(fid, fileId, uid, who) {
  const r = await call('getDownload', { folder: fid, file: fileId }, who);
  const ct = await fetchBytes(r.url);
  const out = await C.openFile({ keys: r.keys, name: r.name, sha256: r.sha256, ciphertext: ct }, uid, K[uid].privateKey);
  return new TextDecoder().decode(out.data);
}

let fid, bobUid, carolUid, BOB, CAROL;
before(async () => {
  await getAuth().createUser({ uid: 'admin1', email: 'nate@example.gov' });
  await getAuth().setCustomUserClaims('admin1', { admin: true });
  await seedUser('admin1', true);
  K.recovery = await C.generateKeyPair();
  await db.doc('settings/recovery').set({ jwk: K.recovery.publicJwk, setAt: Date.now() });
});

test('the authenticator step is required, and only admins manage', async () => {
  await rejects(call('listFolders', {}, token('admin1', { admin: true, mfa: false })), 'PERMISSION_DENIED');
  await rejects(call('listFolders', {}), 'UNAUTHENTICATED');
  await rejects(call('createFolder', { name: 'x', days: 7 }, token('someone')), 'PERMISSION_DENIED');
});

test('folder, invitations and permissions', async () => {
  ({ id: fid } = await call('createFolder', { name: 'Canvass', days: 7 }, ADMIN));
  bobUid = (await call('invite', { folder: fid, email: 'bob@example.gov', name: 'Bob', perm: 'download', days: 30 }, ADMIN)).uid;
  carolUid = (await call('invite', { folder: fid, email: 'carol@example.gov', name: 'Carol', perm: 'upload', days: 30 }, ADMIN)).uid;
  assert.ok((await getAuth().getUser(bobUid)).email === 'bob@example.gov');
  for (const uid of [bobUid, carolUid]) {
    K[uid] = await C.generateKeyPair();
    await db.doc(`publicKeys/${uid}`).set({ jwk: K[uid].publicJwk });
  }
  BOB = token(bobUid, { email: 'bob@example.gov' });
  CAROL = token(carolUid, { email: 'carol@example.gov' });
  const bobView = await call('listFolders', {}, BOB);
  assert.deepEqual(bobView.folders.map((f) => [f.id, f.perm]), [[fid, 'download']]);
  assert.equal(bobView.folders[0].members, undefined, 'members list is admin-only');
  assert.equal((await call('listFolders', {}, token('stranger'))).folders.length, 0);
});

test('admin file reaches the download member; fingerprints and recovery key work', async () => {
  const { fileId, recipients } = await upload(fid, 'admin1', ADMIN, 'precinct,votes\n101,422\n');
  assert.ok(recipients.includes(bobUid) && recipients.includes('recovery') && !recipients.includes(carolUid));
  assert.equal(await download(fid, fileId, bobUid, BOB), 'precinct,votes\n101,422\n');
  await rejects(call('getDownload', { folder: fid, file: fileId }, CAROL), 'PERMISSION_DENIED');
  const r = await call('getDownload', { folder: fid, file: fileId, useRecovery: true }, ADMIN);
  const out = await C.openFile({ keys: r.keys, name: r.name, sha256: r.sha256, ciphertext: await fetchBytes(r.url) }, 'recovery', K.recovery.privateKey);
  assert.equal(new TextDecoder().decode(out.data), 'precinct,votes\n101,422\n');
});

test('an outside uploader’s file goes only to the commission', async () => {
  const { fileId, recipients } = await upload(fid, carolUid, CAROL, 'signed,petition\n');
  assert.deepEqual(recipients.sort(), ['admin1', carolUid, 'recovery'].sort());
  await rejects(call('getDownload', { folder: fid, file: fileId }, BOB), 'PERMISSION_DENIED');
  assert.equal(await download(fid, fileId, carolUid, CAROL), 'signed,petition\n');
  assert.equal(await download(fid, fileId, 'admin1', ADMIN), 'signed,petition\n');
});

test('download limits and delete-after-download', async () => {
  const { fileId } = await upload(fid, 'admin1', ADMIN, 'once', { maxDownloads: 1, deleteAfterDownload: true });
  assert.equal(await download(fid, fileId, bobUid, BOB), 'once');
  await rejects(call('getDownload', { folder: fid, file: fileId }, BOB), 'PERMISSION_DENIED');
  const rec = (await db.doc(`folders/${fid}/files/${fileId}`).get()).data();
  assert.ok(rec.expiresAt.toMillis() < Date.now() + 11 * 60e3, 'set to delete within 10 minutes');
});

test('per-file visibility', async () => {
  const daveUid = (await call('invite', { folder: fid, email: 'dave@example.gov', name: 'Dave', perm: 'download', days: 30 }, ADMIN)).uid;
  K[daveUid] = await C.generateKeyPair();
  await db.doc(`publicKeys/${daveUid}`).set({ jwk: K[daveUid].publicJwk });
  const { fileId } = await upload(fid, 'admin1', ADMIN, 'for bob only', { visibleTo: [bobUid] });
  assert.equal(await download(fid, fileId, bobUid, BOB), 'for bob only');
  await rejects(call('getDownload', { folder: fid, file: fileId }, token(daveUid)), 'PERMISSION_DENIED');
});

test('removed members lose access at once', async () => {
  await call('updateMember', { folder: fid, uid: bobUid, remove: true }, ADMIN);
  await rejects(call('recipients', { folder: fid }, BOB), 'PERMISSION_DENIED');
});

test('drop-off: wrong code refused, right code delivers to the commission', async () => {
  const d = await call('createDropoff', { label: 'Petitions', days: 7, openDays: 7 }, ADMIN);
  await rejects(call('dropoffStart', { id: d.id, code: 'AAAAA-AAAAA', ext: 'pdf' }), 'PERMISSION_DENIED');
  await rejects(call('dropoffStart', { id: d.id, code: d.code, ext: 'exe' }), 'INVALID_ARGUMENT');
  const start = await call('dropoffStart', { id: d.id, code: d.code.toLowerCase(), ext: 'pdf' });
  assert.ok(start.recipients.some((r) => r.id === 'recovery') && start.recipients.some((r) => r.id === 'admin1'));
  const sealed = await C.sealFile(new TextEncoder().encode('%PDF-1.7'), 'petition.pdf', start.recipients);
  const dropFolder = (await db.doc(`dropoffs/${d.id}`).get()).data().folder;
  await put(`folders/${dropFolder}/dropoff/${start.fileId}`, sealed.ciphertext);
  await call('dropoffFinish', { id: d.id, code: d.code, fileId: start.fileId, name: sealed.name, sha256: sealed.sha256, size: 8, keys: sealed.keys, ext: 'pdf', sender: 'Pat, pat@example.com' });
  assert.equal(await download(dropFolder, start.fileId, 'admin1', ADMIN), '%PDF-1.7');
});

test('quick send: password, download limit, then gone', async () => {
  const sealed = await C.sealSend(new TextEncoder().encode('your record'), 'Record.pdf', 'maple-river-123',
    [{ id: 'admin1', publicJwk: K.admin1.publicJwk }, { id: 'recovery', publicJwk: K.recovery.publicJwk }], FAST);
  const fileId = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
  await put(`sends/admin1/${fileId}`, sealed.ciphertext);
  const { id } = await call('createSend', { fileId, name: sealed.name, sha256: sealed.sha256, size: 11, keys: sealed.keys, ext: 'pdf',
    accessHash: sealed.accessHash, salt: sealed.salt, iterations: sealed.iterations, hasPassword: true, maxDownloads: 1, days: 7 }, ADMIN);
  const info = await call('sendInfo', { id });
  assert.equal(info.hasPassword, true); assert.equal(info.authMode, 'password'); assert.equal(info.remaining, 1); assert.equal(info.label, '');
  await rejects(call('sendOpen', { id, access: await C.sendAccess(sealed.secret, 'wrong', info.salt, info.iterations) }), 'PERMISSION_DENIED');
  const r = await call('sendOpen', { id, access: await C.sendAccess(sealed.secret, 'maple-river-123', info.salt, info.iterations) });
  const out = await C.openSend(sealed.secret, 'maple-river-123', info.salt, info.iterations, { ...r, ciphertext: await fetchBytes(r.url) });
  assert.equal(new TextDecoder().decode(out.data), 'your record');
  await rejects(call('sendInfo', { id }), 'NOT_FOUND');
});

async function makeOtpSend(recipientEmail, { maxDownloads = 1, label = 'Sensitive Label', text = 'otp secret file' } = {}) {
  const sealed = await C.sealSend(new TextEncoder().encode(text), 'OtpDoc.pdf', '',
    [{ id: 'admin1', publicJwk: K.admin1.publicJwk }, { id: 'recovery', publicJwk: K.recovery.publicJwk }], FAST);
  const fileId = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
  await put(`sends/admin1/${fileId}`, sealed.ciphertext);
  const { id } = await call('createSend', { fileId, name: sealed.name, sha256: sealed.sha256, size: text.length, keys: sealed.keys, ext: 'pdf',
    accessHash: sealed.accessHash, salt: sealed.salt, iterations: sealed.iterations, authMode: 'otp', hasPassword: false,
    recipientEmail, label, maxDownloads, days: 7 }, ADMIN);
  return { id, sealed, fileId };
}
const extractOtp = (mail) => mail.text.match(/\b(\d{6})\b/)[1];

test('quick send OTP: happy path, privacy, static subject, audit rules, cleanup of recipientEmail', async () => {
  const email = 'otp1@example.gov';
  const { id, sealed } = await makeOtpSend(email, { label: 'Confidential Ballot Audit', text: 'otp payload' });
  const info = await call('sendInfo', { id });
  assert.equal(info.authMode, 'otp');
  assert.equal(info.hasPassword, false);
  assert.equal('recipientEmail' in info, false, 'recipientEmail never returned');
  assert.ok(!JSON.stringify(info).includes('otp1'), 'no masked email hint');
  const access = await C.sendAccess(sealed.secret, '', info.salt, info.iterations);

  // Missing code before requesting OTP fails without burning otpAttempts.
  await rejects(call('sendOpen', { id, access, otp: '123456' }), 'FAILED_PRECONDITION');
  assert.equal((await db.doc(`sends/${id}`).get()).data().otpAttempts, 0);

  const sent = await call('sendOtp', { id, access });
  assert.equal(sent.ok, true);
  assert.equal(sent.remainingSends, 2);
  assert.equal(sent.cooldownSeconds, 60);
  const mail = (await mailsTo(email)).at(-1);
  assert.equal(mail.subject, 'Your Secure Transfer download code', 'static subject, never d.label');
  assert.ok(!mail.text.includes('Confidential Ballot Audit'), 'no label in email');
  assert.ok(!mail.text.includes('#send-'), 'no link in email');
  assert.ok(!mail.text.includes(sealed.secret), 'no secret in email');
  const code = extractOtp(mail);
  assert.ok(typeof mail.html === 'string' && mail.html.includes(code), 'OTP HTML includes code');
  assert.ok(!mail.html.includes('Confidential Ballot Audit'), 'no label in OTP HTML');
  assert.ok(!mail.html.includes('#send-'), 'no link in OTP HTML');
  assert.ok(!mail.html.includes(sealed.secret), 'no secret in OTP HTML');
  assert.ok(!/href=["']?https?:/i.test(mail.html), 'no http(s) anchor links in OTP HTML');

  // Non-6-digit / missing code rejected without burning otpAttempts.
  await rejects(call('sendOpen', { id, access, otp: '' }), 'INVALID_ARGUMENT');
  await rejects(call('sendOpen', { id, access, otp: '12345' }), 'INVALID_ARGUMENT');
  await rejects(call('sendOpen', { id, access, otp: 'abc' }), 'INVALID_ARGUMENT');
  assert.equal((await db.doc(`sends/${id}`).get()).data().otpAttempts, 0);

  // Spaced/hyphenated code works and decrypts.
  const formatted = `${code.slice(0, 3)} ${code.slice(3)}`;
  const r = await call('sendOpen', { id, access, otp: formatted });
  const out = await C.openSend(sealed.secret, '', info.salt, info.iterations, { ...r, ciphertext: await fetchBytes(r.url) });
  assert.equal(new TextDecoder().decode(out.data), 'otp payload');

  // Final download removes recipientEmail from sends/{id}.
  const afterDoc = (await db.doc(`sends/${id}`).get()).data();
  assert.equal('recipientEmail' in afterDoc, false, 'recipientEmail deleted on final download');
  assert.equal(afterDoc.otpHash, '');
  await rejects(call('sendInfo', { id }), 'NOT_FOUND');

  // Admin audit log records recipientEmail and NEVER records the 6-digit code.
  const logs = (await actionsLogged()).filter((e) => e.file === id);
  assert.ok(logs.some((e) => e.action === 'send.create' && e.target === email));
  assert.ok(logs.some((e) => e.action === 'send.otp-sent' && e.target === email));
  assert.ok(logs.some((e) => e.action === 'send.download' && e.actorEmail === email && e.target === email));
  for (const e of logs) assert.ok(!JSON.stringify(e).includes(code), `OTP leaked in audit ${e.action}`);
});

test('quick send OTP: replay blocked, multi-download resets cycle & cooldown, expired OTP, limits, bad access, bad id', async () => {
  // Malformed ID with slash returns NOT_FOUND (no path-injection 500).
  await rejects(call('sendInfo', { id: 'a/b' }), 'NOT_FOUND');
  await rejects(call('sendOtp', { id: 'a/b', access: 'x' }), 'NOT_FOUND');
  await rejects(call('sendOpen', { id: 'a/b', access: 'x', otp: '123456' }), 'NOT_FOUND');

  // Validation: invalid email rejected, maxDownloads clamped to <= 5, non-otp ignores recipientEmail.
  const badSealed = await C.sealSend(new TextEncoder().encode('x'), 'x.pdf', '',
    [{ id: 'admin1', publicJwk: K.admin1.publicJwk }, { id: 'recovery', publicJwk: K.recovery.publicJwk }], FAST);
  const badFid = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
  await put(`sends/admin1/${badFid}`, badSealed.ciphertext);
  await rejects(call('createSend', { fileId: badFid, name: badSealed.name, sha256: badSealed.sha256, size: 1, keys: badSealed.keys, ext: 'pdf',
    accessHash: badSealed.accessHash, salt: badSealed.salt, iterations: badSealed.iterations, authMode: 'otp', recipientEmail: 'not-an-email', days: 7 }, ADMIN), 'INVALID_ARGUMENT');
  await rejects(call('createSend', { fileId: badFid, name: badSealed.name, sha256: badSealed.sha256, size: 1, keys: badSealed.keys, ext: 'pdf',
    accessHash: badSealed.accessHash, salt: badSealed.salt, iterations: badSealed.iterations, authMode: 'bogus', days: 7 }, ADMIN), 'INVALID_ARGUMENT');
  const { id: clampedId } = await call('createSend', { fileId: badFid, name: badSealed.name, sha256: badSealed.sha256, size: 1, keys: badSealed.keys, ext: 'pdf',
    accessHash: badSealed.accessHash, salt: badSealed.salt, iterations: badSealed.iterations, authMode: 'otp', recipientEmail: 'OTP-Clamp@Example.gov', maxDownloads: 10, days: 7 }, ADMIN);
  assert.equal((await db.doc(`sends/${clampedId}`).get()).data().maxDownloads, 5);
  assert.equal((await db.doc(`sends/${clampedId}`).get()).data().recipientEmail, 'otp-clamp@example.gov');
  await call('deleteSend', { id: clampedId }, ADMIN);

  // Non-otp mode ignores recipientEmail completely.
  const noneFid = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
  await put(`sends/admin1/${noneFid}`, badSealed.ciphertext);
  const { id: noneId } = await call('createSend', { fileId: noneFid, name: badSealed.name, sha256: badSealed.sha256, size: 1, keys: badSealed.keys, ext: 'pdf',
    accessHash: badSealed.accessHash, salt: badSealed.salt, iterations: badSealed.iterations, authMode: 'none', recipientEmail: 'should-ignore@example.gov', days: 7 }, ADMIN);
  const noneDoc = (await db.doc(`sends/${noneId}`).get()).data();
  assert.equal(noneDoc.authMode, 'none');
  assert.equal('recipientEmail' in noneDoc, false, 'non-otp ignores recipientEmail');
  await call('deleteSend', { id: noneId }, ADMIN);

  // sendOtp clamps otpExpiresAt to d.expiresAt when < 10 min remain on the send.
  const shortExp = Date.now() + 3 * 60e3;
  const sc = await makeOtpSend('otp-short@example.gov', { maxDownloads: 1 });
  const scAccess = await C.sendAccess(sc.sealed.secret, '', sc.sealed.salt, sc.sealed.iterations);
  await db.doc(`sends/${sc.id}`).update({ expiresAt: Timestamp.fromMillis(shortExp) });
  const scRes = await call('sendOtp', { id: sc.id, access: scAccess });
  assert.equal(scRes.expiresAt, shortExp, 'OTP expiry clamped to send expiry');
  assert.equal((await db.doc(`sends/${sc.id}`).get()).data().otpExpiresAt, shortExp);
  await call('deleteSend', { id: sc.id }, ADMIN);

  // maxDownloads = 2: cooldown, resend replay blocked, download 1 resets cycle & cooldown, download 2 works immediately.
  const email = 'otp2@example.gov';
  const { id, sealed } = await makeOtpSend(email, { maxDownloads: 2, text: 'twice' });
  const info = await call('sendInfo', { id });
  const access = await C.sendAccess(sealed.secret, '', info.salt, info.iterations);

  // Bad access on sendOtp sends NO mail and increments failures.
  await rejects(call('sendOtp', { id, access: 'wrong-access' }), 'PERMISSION_DENIED');
  assert.equal((await mailsTo(email)).length, 0);
  assert.equal((await db.doc(`sends/${id}`).get()).data().failures, 1);

  await call('sendOtp', { id, access });
  const code1 = extractOtp((await mailsTo(email)).at(-1));
  // 60s cooldown enforced.
  await rejects(call('sendOtp', { id, access }), 'RESOURCE_EXHAUSTED');

  // Resend after cooldown replaces code1 with code2.
  await db.doc(`sends/${id}`).update({ otpLastSentAt: Date.now() - 61000 });
  const r2 = await call('sendOtp', { id, access });
  assert.equal(r2.remainingSends, 1);
  let code2 = extractOtp((await mailsTo(email)).at(-1));
  if (code1 === code2) {
    await db.doc(`sends/${id}`).update({ otpLastSentAt: Date.now() - 61000 });
    await call('sendOtp', { id, access });
    code2 = extractOtp((await mailsTo(email)).at(-1));
  }
  await rejects(call('sendOpen', { id, access, otp: code1 }), 'PERMISSION_DENIED'); // replayed old code fails

  // Expired OTP returns DEADLINE_EXCEEDED without burning otpAttempts.
  const attemptsBefore = (await db.doc(`sends/${id}`).get()).data().otpAttempts;
  await db.doc(`sends/${id}`).update({ otpExpiresAt: Date.now() - 1000 });
  await rejects(call('sendOpen', { id, access, otp: code2 }), 'DEADLINE_EXCEEDED');
  assert.equal((await db.doc(`sends/${id}`).get()).data().otpAttempts, attemptsBefore);

  // Restore valid expiry and complete download 1.
  await db.doc(`sends/${id}`).update({ otpExpiresAt: Date.now() + 5 * 60e3 });
  await call('sendOpen', { id, access, otp: code2 });
  const mid = (await db.doc(`sends/${id}`).get()).data();
  assert.equal(mid.otpCycleSent, 0, 'cycle reset on download');
  assert.equal(mid.otpLastSentAt, 0, 'cooldown cleared on download');
  assert.equal(mid.otpHash, '');
  assert.equal(mid.recipientEmail, email, 'kept while downloads remain');

  // Download 2 gets a fresh code immediately (no cooldown).
  const r3 = await call('sendOtp', { id, access });
  assert.equal(r3.remainingSends, 2);
  const code3 = extractOtp((await mailsTo(email)).at(-1));
  await call('sendOpen', { id, access, otp: code3 });
  assert.equal('recipientEmail' in (await db.doc(`sends/${id}`).get()).data(), false);

  // 4th send blocked for maxDownloads=1 (max 3 sends per download).
  const email3 = 'otp3@example.gov';
  const s3 = await makeOtpSend(email3, { maxDownloads: 1 });
  const a3 = await C.sendAccess(s3.sealed.secret, '', s3.sealed.salt, s3.sealed.iterations);
  assert.equal((await call('sendOtp', { id: s3.id, access: a3 })).remainingSends, 2);
  await db.doc(`sends/${s3.id}`).update({ otpLastSentAt: Date.now() - 61000 });
  assert.equal((await call('sendOtp', { id: s3.id, access: a3 })).remainingSends, 1);
  await db.doc(`sends/${s3.id}`).update({ otpLastSentAt: Date.now() - 61000 });
  assert.equal((await call('sendOtp', { id: s3.id, access: a3 })).remainingSends, 0);
  await db.doc(`sends/${s3.id}`).update({ otpLastSentAt: Date.now() - 61000 });
  await rejects(call('sendOtp', { id: s3.id, access: a3 }), 'RESOURCE_EXHAUSTED');

  // Cumulative lock: 5 wrong codes across resends locks the send permanently.
  const emailLock = 'otp-lock@example.gov';
  const sl = await makeOtpSend(emailLock, { maxDownloads: 2 });
  const al = await C.sendAccess(sl.sealed.secret, '', sl.sealed.salt, sl.sealed.iterations);
  await call('sendOtp', { id: sl.id, access: al });
  const lc1 = extractOtp((await mailsTo(emailLock)).at(-1));
  const wrong1 = lc1 === '000000' ? '000001' : '000000';
  for (let i = 0; i < 3; i++) await rejects(call('sendOpen', { id: sl.id, access: al, otp: wrong1 }), 'PERMISSION_DENIED');
  await db.doc(`sends/${sl.id}`).update({ otpLastSentAt: Date.now() - 61000 });
  await call('sendOtp', { id: sl.id, access: al });
  const lc2 = extractOtp((await mailsTo(emailLock)).at(-1));
  const wrong2 = lc2 === '999999' ? '999998' : '999999';
  for (let i = 0; i < 2; i++) await rejects(call('sendOpen', { id: sl.id, access: al, otp: wrong2 }), 'PERMISSION_DENIED');
  assert.equal((await db.doc(`sends/${sl.id}`).get()).data().otpAttempts, 5);
  await rejects(call('sendOpen', { id: sl.id, access: al, otp: lc2 }), 'RESOURCE_EXHAUSTED');
  await db.doc(`sends/${sl.id}`).update({ otpLastSentAt: Date.now() - 61000 });
  await rejects(call('sendOtp', { id: sl.id, access: al }), 'RESOURCE_EXHAUSTED');
  assert.ok((await actionsLogged()).some((e) => e.action === 'send.bad-otp' && e.file === sl.id && e.target === emailLock));
});

test('quick send link email: happy path, validation, auth, duplicate, lockout, mail failure rollback, non-otp & expired', async () => {
  // Happy path: sends static-subject email with link (no code, ET expiry), marks linkEmailSentAt, audits without secret, OTP flow still works.
  const email = 'link1@example.gov';
  const { id, sealed } = await makeOtpSend(email, { label: 'Confidential Link Label', text: 'via link email' });
  const initDoc = (await db.doc(`sends/${id}`).get()).data();
  assert.equal(initDoc.linkEmailSentAt, 0);

  // Non-admin & unauthenticated rejected.
  await rejects(call('sendLink', { id, secret: sealed.secret }), 'UNAUTHENTICATED');
  await rejects(call('sendLink', { id, secret: sealed.secret }, BOB), 'PERMISSION_DENIED');

  // Wrong / non-canonical / malformed secrets rejected with INVALID_ARGUMENT, no mail sent, failures NOT bumped.
  await rejects(call('sendLink', { id, secret: sealed.secret + 'A' }, ADMIN), 'INVALID_ARGUMENT');
  await rejects(call('sendLink', { id, secret: 'short' }, ADMIN), 'INVALID_ARGUMENT');
  await rejects(call('sendLink', { id, secret: 'A'.repeat(32) }, ADMIN), 'INVALID_ARGUMENT');
  await rejects(call('sendLink', { id, secret: 12345 }, ADMIN), 'INVALID_ARGUMENT');
  assert.equal((await mailsTo(email)).length, 0);
  assert.equal((await db.doc(`sends/${id}`).get()).data().failures, 0);

  // Happy path sendLink.
  assert.deepEqual(await call('sendLink', { id, secret: sealed.secret }, ADMIN), { ok: true });
  const afterSend = (await db.doc(`sends/${id}`).get()).data();
  assert.ok(afterSend.linkEmailSentAt > 0);
  const linkMails = await mailsTo(email);
  assert.equal(linkMails.length, 1);
  const m = linkMails[0];
  assert.equal(m.subject, 'Hamilton County Election Commission sent you a file');
  assert.ok(!m.subject.includes('Confidential Link Label'), 'label never in subject');
  assert.ok(m.text.includes('Confidential Link Label'), 'optional label in body');
  const expectedUrl = `https://govotehamiltontn.gov/SecureTransfer/#send-${id}.${sealed.secret}`;
  assert.ok(m.text.includes(expectedUrl), 'exact link in body');
  assert.ok(m.text.includes('Send me a code'), 'instructions to request code');
  assert.ok(/\b(EST|EDT)\b/.test(m.text), 'expiry formatted in America/New_York');
  assert.ok(!/\b\d{6}\b/.test(m.text.replace(expectedUrl, '')), 'no 6-digit code in link email');
  assert.ok(typeof m.html === 'string' && m.html.includes(expectedUrl), 'exact link in HTML');
  assert.ok(m.html.includes('Confidential Link Label'), 'optional label in HTML');
  assert.ok(/\b(EST|EDT)\b/.test(m.html), 'expiry timezone in HTML');
  assert.ok(!/\b\d{6}\b/.test(m.html.replaceAll(expectedUrl, '').replace(/#[0-9a-f]{6}\b/gi, '')), 'no 6-digit code in link HTML');

  // Audit records send.link-sent without leaking secret or full link.
  const logs = (await actionsLogged()).filter((e) => e.file === id);
  assert.ok(logs.some((e) => e.action === 'send.link-sent' && e.target === email));
  for (const e of logs) assert.ok(!JSON.stringify(e).includes(sealed.secret), `secret leaked in audit ${e.action}`);

  // Duplicate sendLink rejected.
  await rejects(call('sendLink', { id, secret: sealed.secret }, ADMIN), 'ALREADY_EXISTS');
  assert.equal((await mailsTo(email)).length, 1);

  // Subsequent OTP + download still works end to end.
  const info = await call('sendInfo', { id });
  const access = await C.sendAccess(sealed.secret, '', info.salt, info.iterations);
  await call('sendOtp', { id, access });
  const code = extractOtp((await mailsTo(email)).at(-1));
  const dl = await call('sendOpen', { id, access, otp: code });
  const out = await C.openSend(sealed.secret, '', info.salt, info.iterations, { ...dl, ciphertext: await fetchBytes(dl.url) });
  assert.equal(new TextDecoder().decode(out.data), 'via link email');

  // Expired / exhausted rejected with NOT_FOUND.
  await rejects(call('sendLink', { id, secret: sealed.secret }, ADMIN), 'NOT_FOUND');
  const exp = await makeOtpSend('link-exp@example.gov');
  await db.doc(`sends/${exp.id}`).update({ expiresAt: Timestamp.fromMillis(Date.now() - 1000) });
  await rejects(call('sendLink', { id: exp.id, secret: exp.sealed.secret }, ADMIN), 'NOT_FOUND');
  await call('deleteSend', { id: exp.id }, ADMIN);

  // Locked-out send rejected with RESOURCE_EXHAUSTED (both failures >= 10 and otpAttempts >= 5).
  const locked1 = await makeOtpSend('link-lock1@example.gov');
  await db.doc(`sends/${locked1.id}`).update({ failures: 10 });
  await rejects(call('sendLink', { id: locked1.id, secret: locked1.sealed.secret }, ADMIN), 'RESOURCE_EXHAUSTED');
  await call('deleteSend', { id: locked1.id }, ADMIN);
  const locked2 = await makeOtpSend('link-lock2@example.gov');
  await db.doc(`sends/${locked2.id}`).update({ otpAttempts: 5 });
  await rejects(call('sendLink', { id: locked2.id, secret: locked2.sealed.secret }, ADMIN), 'RESOURCE_EXHAUSTED');
  await call('deleteSend', { id: locked2.id }, ADMIN);

  // Mail failure rolls back linkEmailSentAt to 0 and audits send.link-mail-failed (without secret).
  const failEmail = 'link-mailfail@example.gov';
  const mf = await makeOtpSend(failEmail);
  await rejects(call('sendLink', { id: mf.id, secret: mf.sealed.secret }, ADMIN), 'UNAVAILABLE');
  assert.equal((await db.doc(`sends/${mf.id}`).get()).data().linkEmailSentAt, 0);
  const mfLogs = (await actionsLogged()).filter((e) => e.file === mf.id);
  assert.ok(mfLogs.some((e) => e.action === 'send.link-mail-failed' && e.target === failEmail));
  for (const e of mfLogs) assert.ok(!JSON.stringify(e).includes(mf.sealed.secret), `secret leaked in audit ${e.action}`);
  await call('deleteSend', { id: mf.id }, ADMIN);

  // Non-otp (password & link-only) sends rejected with FAILED_PRECONDITION.
  for (const [mode, pw] of [['password', 'pw-123'], ['none', '']]) {
    const s = await C.sealSend(new TextEncoder().encode('x'), 'x.pdf', pw,
      [{ id: 'admin1', publicJwk: K.admin1.publicJwk }, { id: 'recovery', publicJwk: K.recovery.publicJwk }], FAST);
    const fid2 = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
    await put(`sends/admin1/${fid2}`, s.ciphertext);
    const { id: nid } = await call('createSend', { fileId: fid2, name: s.name, sha256: s.sha256, size: 1, keys: s.keys, ext: 'pdf',
      accessHash: s.accessHash, salt: s.salt, iterations: s.iterations, authMode: mode, hasPassword: mode === 'password', days: 7 }, ADMIN);
    await rejects(call('sendLink', { id: nid, secret: s.secret }, ADMIN), 'FAILED_PRECONDITION');
    await call('deleteSend', { id: nid }, ADMIN);
  }
});

test('quick send OTP: mail failure rolls back all 6 fields, audits failure; legacy doc & cleanup work', async () => {
  const email = 'otp-mailfail@example.gov';
  const { id, sealed } = await makeOtpSend(email);
  const access = await C.sendAccess(sealed.secret, '', sealed.salt, sealed.iterations);
  await rejects(call('sendOtp', { id, access }), 'UNAVAILABLE');
  const d0 = (await db.doc(`sends/${id}`).get()).data();
  assert.equal(d0.otpHash, '');
  assert.equal(d0.otpSalt, '');
  assert.equal(d0.otpExpiresAt, 0);
  assert.equal(d0.otpLastSentAt, 0);
  assert.equal(d0.otpCycleSent, 0);
  assert.equal(d0.otpTotalSent, 0);
  assert.ok((await actionsLogged()).some((e) => e.action === 'send.otp-mail-failed' && e.file === id && e.target === email));

  // Rollback also restores a PREVIOUS valid OTP state verbatim.
  const prevState = { otpHash: 'a'.repeat(64), otpSalt: 'prevsalt', otpExpiresAt: Date.now() + 300000, otpLastSentAt: Date.now() - 65000, otpCycleSent: 1, otpTotalSent: 1 };
  await db.doc(`sends/${id}`).update(prevState);
  await rejects(call('sendOtp', { id, access }), 'UNAVAILABLE');
  const d1 = (await db.doc(`sends/${id}`).get()).data();
  for (const [k, v] of Object.entries(prevState)) assert.equal(d1[k], v, `rollback kept ${k}`);

  // Cleanup removes expired OTP send and its ciphertext.
  const recPath = d1.path;
  await db.doc(`sends/${id}`).update({ expiresAt: Timestamp.fromMillis(Date.now() - 1000) });
  await runCleanup(Date.now());
  assert.equal((await db.doc(`sends/${id}`).get()).exists, false);
  assert.equal((await bucket.file(recPath).exists())[0], false);

  // Legacy send doc without authMode still works via sendInfo & sendOpen.
  const leg = await C.sealSend(new TextEncoder().encode('legacy'), 'leg.pdf', 'old-pass',
    [{ id: 'admin1', publicJwk: K.admin1.publicJwk }, { id: 'recovery', publicJwk: K.recovery.publicJwk }], FAST);
  const legFid = C.b64url(crypto.getRandomValues(new Uint8Array(12)));
  await put(`sends/admin1/${legFid}`, leg.ciphertext);
  const legId = 'legacy_' + C.b64url(crypto.getRandomValues(new Uint8Array(6)));
  await db.doc(`sends/${legId}`).set({
    path: `sends/admin1/${legFid}`, name: leg.name, sha256: leg.sha256, ext: 'pdf', size: leg.ciphertext.length, plainSize: 6,
    keys: leg.keys, accessHash: leg.accessHash, salt: leg.salt, iterations: leg.iterations, hasPassword: true,
    label: 'Legacy', createdBy: 'admin1', creatorEmail: 'nate@example.gov', createdAt: Date.now(),
    expiresAt: Timestamp.fromMillis(Date.now() + 864e5), maxDownloads: 1, downloads: 0, failures: 0,
  });
  const legInfo = await call('sendInfo', { id: legId });
  assert.equal(legInfo.authMode, 'password');
  assert.equal(legInfo.hasPassword, true);
  const legAccess = await C.sendAccess(leg.secret, 'old-pass', legInfo.salt, legInfo.iterations);
  const legR = await call('sendOpen', { id: legId, access: legAccess });
  const legOut = await C.openSend(leg.secret, 'old-pass', legInfo.salt, legInfo.iterations, { ...legR, ciphertext: await fetchBytes(legR.url) });
  assert.equal(new TextDecoder().decode(legOut.data), 'legacy');
});

test('automatic deletion removes expired files, sends and memberships', async () => {
  const { fileId } = await upload(fid, 'admin1', ADMIN, 'old');
  const recPath = (await db.doc(`folders/${fid}/files/${fileId}`).get()).data().path;
  await db.doc(`folders/${fid}/files/${fileId}`).update({ expiresAt: Timestamp.fromMillis(Date.now() - 1000) });
  await db.doc(`folders/${fid}`).update({ [`members.${carolUid}.until`]: Timestamp.fromMillis(Date.now() - 1000) });
  const r = await runCleanup(Date.now());
  assert.ok(r.files >= 1 && r.members >= 1, JSON.stringify(r));
  assert.equal((await db.doc(`folders/${fid}/files/${fileId}`).get()).exists, false);
  assert.equal((await bucket.file(recPath).exists())[0], false);
  assert.equal((await db.doc(`folders/${fid}`).get()).data().members[carolUid], undefined);
});

test('administrators are never removed: not for being unused, not from the People page', async () => {
  await db.doc('users/admin1').update({ lastSignIn: Date.now() - 400 * 864e5, createdAt: Date.now() - 400 * 864e5 });
  await runCleanup(Date.now());
  assert.equal((await db.doc('users/admin1').get()).data().removed, false);
  await rejects(call('removeUser', { uid: 'admin1' }, ADMIN), 'FAILED_PRECONDITION');
});

test('activity log: everything recorded, chain intact, tampering detected', async () => {
  const v = await call('verifyLog', {}, ADMIN);
  assert.equal(v.ok, true, JSON.stringify(v));
  const actions = (await db.collection('audit').get()).docs.map((d) => d.data().entry.action);
  for (const a of ['folder.create', 'member.add', 'file.upload', 'file.download', 'dropoff.bad-code', 'dropoff.upload', 'send.create', 'send.bad-password', 'send.download', 'member.remove', 'cleanup']) {
    assert.ok(actions.includes(a), 'missing ' + a);
  }
  const csv = (await call('exportLog', {}, ADMIN)).csv;
  assert.match(csv, /^seq,time \(UTC\),action/);
  const first = (await db.collection('audit').orderBy('seq').limit(3).get()).docs[2];
  await first.ref.update({ 'entry.note': 'edited by someone' });
  const bad = await call('verifyLog', {}, ADMIN);
  assert.equal(bad.ok, false); assert.equal(bad.seq, 3); assert.equal(bad.reason, 'entry changed');
});

test('passkeys: add, sign in (unlocking files), reject a stranger\u2019s, remove', async () => {
  const site = { Origin: 'http://localhost:8000' };
  const pk = softPasskey('http://localhost:8000', 'localhost');
  await rejects(call('passkeyRegisterOptions', {}, ADMIN, { Origin: 'https://evil.example' }), 'FAILED_PRECONDITION');
  const reg = await call('passkeyRegisterOptions', {}, ADMIN, site);
  assert.equal(reg.options.rp.id, 'localhost');
  assert.equal(reg.options.authenticatorSelection.userVerification, 'required');
  const prf = crypto.getRandomValues(new Uint8Array(32));
  const extractable = await C.generateKeyPair();
  const wrapped = await C.wrapPrivateKeyWithPrf(extractable.privateKey, prf, pk.id);
  const done = await call('passkeyRegister', { id: reg.id, response: pk.register(reg.options), label: 'Test key', privateKey: wrapped }, ADMIN, site);
  assert.equal(done.unlocks, true);
  await rejects(call('passkeyRegister', { id: reg.id, response: pk.register(reg.options) }, ADMIN, site), 'DEADLINE_EXCEEDED'); // challenge used once

  const opts = await call('passkeyLoginOptions', {}, null, site);
  const r = await call('passkeyLogin', { id: opts.id, response: pk.login(opts.options) }, null, site);
  assert.equal(r.credentialId, pk.id);
  const key = await C.unwrapPrivateKeyWithPrf(r.privateKey, prf, r.credentialId);
  assert.equal(key.type, 'private');
  // The custom token signs in, and the resulting session passes the two-factor check.
  const s = await (await fetch(`http://127.0.0.1:9099/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=fake`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: r.token, returnSecureToken: true }) })).json();
  assert.ok(s.idToken, JSON.stringify(s));
  const listed = await call('passkeyList', {}, s.idToken);
  assert.equal(listed.passkeys.length, 1); assert.ok(listed.passkeys[0].lastUsed > 0);

  // A replayed sign-in, a passkey nobody registered, and a wrong origin all fail.
  const again = await call('passkeyLoginOptions', {}, null, site);
  await rejects(call('passkeyLogin', { id: opts.id, response: pk.login(again.options) }, null, site), 'DEADLINE_EXCEEDED');
  const stranger = softPasskey('http://localhost:8000', 'localhost');
  await rejects(call('passkeyLogin', { id: again.id, response: stranger.login(again.options) }, null, site), 'PERMISSION_DENIED');
  const o3 = await call('passkeyLoginOptions', {}, null, site);
  await rejects(call('passkeyLogin', { id: o3.id, response: pk.login(o3.options, { asOrigin: 'https://evil.example' }) }, null, site), 'PERMISSION_DENIED');

  // A passkey that gave no unlock copy at first can have one added by its owner, and only its owner.
  await rejects(call('passkeySetUnlock', { credentialId: pk.id, privateKey: wrapped }, BOB), 'NOT_FOUND');
  await call('passkeySetUnlock', { credentialId: pk.id, privateKey: wrapped }, s.idToken);

  // Removing works, and the passkey then no longer signs in.
  await call('passkeyDelete', { uid: 'admin1', all: true }, ADMIN);
  const o4 = await call('passkeyLoginOptions', {}, null, site);
  await rejects(call('passkeyLogin', { id: o4.id, response: pk.login(o4.options) }, null, site), 'PERMISSION_DENIED');
});

test('forgot password answers the same for real and unknown addresses', async () => {
  assert.deepEqual(await call('requestPasswordEmail', { email: 'nobody@example.gov' }), { ok: true });
  assert.deepEqual(await call('requestPasswordEmail', { email: 'nate@example.gov' }), { ok: true });
  assert.deepEqual(await call('requestPasswordEmail', { email: 'not an email' }), { ok: true });
});

// Helpers for invitation tests: the emulator's mail stub writes to emuMail; links are checked on the Auth emulator.
const AUTH_API = 'http://127.0.0.1:9099/identitytoolkit.googleapis.com/v1';
async function mailsTo(to) {
  return (await db.collection('emuMail').get()).docs.map((d) => d.data())
    .filter((m) => (Array.isArray(m.to) ? m.to : [m.to]).includes(to)).sort((x, y) => x.at - y.at);
}
async function lastCode(to) {
  const m = (await mailsTo(to)).at(-1);
  return decodeURIComponent(m.text.match(/oobCode=([^\s&]+)/)[1]);
}
async function linkWorks(oobCode) {
  const r = await fetch(`${AUTH_API}/accounts:resetPassword?key=fake`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ oobCode }) });
  return r.ok;
}
const actionsLogged = async () => (await db.collection('audit').get()).docs.map((d) => d.data().entry);

test('resend invite: a fresh link replaces the old one, only for people who never signed in, recorded', async () => {
  const email = 'dana@example.gov';
  const inv = await call('invite', { email, name: 'Dana' }, ADMIN);
  assert.deepEqual([inv.created, inv.pending, inv.emailed], [true, true, true]);
  const { uid } = inv;
  assert.equal((await mailsTo(email)).length, 1);
  assert.match((await mailsTo(email))[0].subject, /invited/);
  assert.ok(typeof (await mailsTo(email))[0].html === 'string' && (await mailsTo(email))[0].html.includes('oobCode='), 'invite HTML includes oobCode link');
  const first = await lastCode(email);
  assert.ok(await linkWorks(first), 'first link works');
  assert.ok((await db.doc(`users/${uid}`).get()).data().invitedAt > 0);

  await rejects(call('resendInvite', { uid }, token('someone')), 'PERMISSION_DENIED');
  await rejects(call('resendInvite', {}, ADMIN), 'INVALID_ARGUMENT');
  await rejects(call('resendInvite', { uid: 'nobody-here' }, ADMIN), 'NOT_FOUND');
  await rejects(call('resendInvite', { uid }, ADMIN), 'RESOURCE_EXHAUSTED'); // the invitation went out just now

  await db.doc(`users/${uid}`).update({ passwordEmailAt: 0, approvedValidAfter: 123 });
  const pwBefore = (await getAuth().getUser(uid)).passwordHash;
  assert.deepEqual(await call('resendInvite', { uid }, ADMIN), { ok: true });
  const after = (await db.doc(`users/${uid}`).get()).data();
  assert.ok(after.passwordEmailAt > 0);
  assert.equal(after.approvedValidAfter, undefined);
  assert.notEqual((await getAuth().getUser(uid)).passwordHash, pwBefore, 'password replaced');
  assert.equal((await mailsTo(email)).length, 2);
  assert.match((await mailsTo(email))[1].subject, /invited/);
  const second = await lastCode(email);
  assert.ok(await linkWorks(second), 'new link works');
  console.log(`# emulator: earlier link after resend ${await linkWorks(first) ? 'STILL WORKS' : 'refused'} (real check is on staging)`);
  assert.ok((await actionsLogged()).some((e) => e.action === 'user.invite-resent' && e.target === email));
  await rejects(call('resendInvite', { uid }, ADMIN), 'RESOURCE_EXHAUSTED');

  // The unused-account clock restarts with each invitation.
  await db.doc(`users/${uid}`).update({ createdAt: Date.now() - 100 * 864e5 });
  await runCleanup(Date.now());
  assert.equal((await db.doc(`users/${uid}`).get()).data().removed, false);

  // Someone who signed in (by our record, or only by the login's own record) uses "Forgot your password?".
  await db.doc(`users/${uid}`).update({ lastSignIn: Date.now(), passwordEmailAt: 0 });
  await rejects(call('resendInvite', { uid }, ADMIN), 'FAILED_PRECONDITION');
  await db.doc(`users/${uid}`).update({ lastSignIn: FieldValue.delete() });
  await getAuth().updateUser(uid, { password: 'a long test password 123' });
  await new Promise((r) => setTimeout(r, 6000)); // a sign-in at least a few seconds after the account was made
  const si = await fetch(`${AUTH_API}/accounts:signInWithPassword?key=fake`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password: 'a long test password 123', returnSecureToken: true }) });
  assert.ok(si.ok, 'emulator sign-in');
  assert.ok((await getAuth().getUser(uid)).metadata.lastSignInTime);
  await rejects(call('resendInvite', { uid }, ADMIN), 'FAILED_PRECONDITION');

  // A disabled login is refused; a removed person is refused and pointed to inviting again.
  const gus = (await call('invite', { email: 'gus@example.gov', name: 'Gus' }, ADMIN)).uid;
  await db.doc(`users/${gus}`).update({ passwordEmailAt: 0 });
  await getAuth().updateUser(gus, { disabled: true });
  await rejects(call('resendInvite', { uid: gus }, ADMIN), 'NOT_FOUND');
  await getAuth().updateUser(gus, { disabled: false });
  await call('removeUser', { uid: gus }, ADMIN);
  await rejects(call('resendInvite', { uid: gus }, ADMIN), 'NOT_FOUND');
});

test('inviting again: a removed person gets their login back and a fresh setup email; a pending one a fresh email', async () => {
  const email = 'gus@example.gov';
  const { uid } = await getAuth().getUserByEmail(email);
  const before = (await mailsTo(email)).length;
  const r = await call('invite', { email, name: 'Gus' }, ADMIN);
  assert.deepEqual([r.created, r.pending, r.emailed], [false, true, true]);
  assert.equal((await getAuth().getUser(uid)).disabled, false);
  const doc = (await db.doc(`users/${uid}`).get()).data();
  assert.equal(doc.removed, false); assert.equal(doc.removedAt, undefined);
  assert.equal((await mailsTo(email)).length, before + 1);
  assert.ok((await actionsLogged()).some((e) => e.action === 'user.restore' && e.target === email));
  // Already invited, never signed in, invited to a folder: a fresh setup email instead of "added to a folder".
  const { id: f2 } = await call('createFolder', { name: 'Petitions', days: 7 }, ADMIN);
  await db.doc(`users/${uid}`).update({ passwordEmailAt: 0 });
  const r2 = await call('invite', { folder: f2, email, name: 'Gus', perm: 'upload', days: 7 }, ADMIN);
  assert.deepEqual([r2.pending, r2.emailed], [true, true]);
  assert.match((await mailsTo(email)).at(-1).subject, /invited/);
});

test('a failed invitation email is reported and can be resent; nothing else changes', async () => {
  const email = 'mailfail@example.gov';
  const r = await call('invite', { email, name: 'Mia' }, ADMIN);
  assert.deepEqual([r.pending, r.emailed], [true, false]);
  await db.doc(`users/${r.uid}`).update({ approvedValidAfter: 123 });
  await rejects(call('resendInvite', { uid: r.uid }, ADMIN), 'UNAVAILABLE');
  const d = (await db.doc(`users/${r.uid}`).get()).data();
  assert.equal(d.passwordEmailAt, 0, 'can retry at once');
  assert.equal(d.approvedValidAfter, 123, 'kept when nothing was sent');
});

test('"email reset turned off": the password at the first sign-in becomes the approved one', async () => {
  const { uid } = await call('invite', { email: 'hal@example.gov', name: 'Hal', noSelfReset: true }, ADMIN);
  assert.equal((await db.doc(`users/${uid}`).get()).data().approvedValidAfter, undefined);
  await call('recordSignIn', { deviceId: 'd1', deviceLabel: 'test' }, token(uid, { email: 'hal@example.gov' }));
  const a = await getAuth().getUser(uid);
  assert.equal((await db.doc(`users/${uid}`).get()).data().approvedValidAfter, Date.parse(a.tokensValidAfterTime));
});

test('administrators: staff can be made one and back; at once; never zero, never yourself; staff addresses only', async () => {
  const email = 'erin@govotehamiltontn.gov';
  const { uid } = await call('invite', { email, name: 'Erin' }, ADMIN);
  const ERIN = token(uid, { admin: true, email });
  await rejects(call('setAdmin', { uid, admin: true }, token(uid, { email })), 'PERMISSION_DENIED');
  await rejects(call('setAdmin', { admin: true }, ADMIN), 'INVALID_ARGUMENT');
  await rejects(call('setAdmin', { uid: 'nobody-here', admin: true }, ADMIN), 'NOT_FOUND');
  const outsider = (await call('invite', { email: 'ivan@example.gov', name: 'Ivan' }, ADMIN)).uid;
  await rejects(call('setAdmin', { uid: outsider, admin: true }, ADMIN), 'FAILED_PRECONDITION');
  const county = (await call('invite', { email: 'kim@hamiltontn.gov', name: 'Kim' }, ADMIN)).uid;
  await call('setAdmin', { uid: county, admin: true }, ADMIN);
  await call('setAdmin', { uid: county, admin: false }, ADMIN);
  const gus = (await getAuth().getUserByEmail('gus@example.gov')).uid;
  await call('removeUser', { uid: gus }, ADMIN);
  await rejects(call('setAdmin', { uid: gus, admin: false }, ADMIN), 'NOT_FOUND'); // removed (and its login is off)

  await call('setAdmin', { uid, admin: true }, ADMIN);
  assert.equal((await getAuth().getUser(uid)).customClaims.admin, true);
  assert.equal((await db.doc(`users/${uid}`).get()).data().admin, true);
  assert.match((await mailsTo(email)).at(-1).subject, /now an administrator/);
  assert.ok((await mailsTo('admin1@example.gov')).some((m) => /administrator change/.test(m.subject) && typeof m.html === 'string' && m.html.includes('seal-email.png') && m.html.includes('Hamilton County Election Commission')));
  assert.deepEqual(await call('mailStatus', {}, ERIN), { configured: true, sendOtp: true, sendLink: true });
  await rejects(call('setAdmin', { uid: 'admin1', admin: false }, ADMIN), 'FAILED_PRECONDITION'); // not yourself

  // Removed: refused at once, even with a sign-in that still says administrator.
  await db.doc(`users/${uid}`).update({ lastSignIn: Date.now() - 400 * 864e5, createdAt: Date.now() - 400 * 864e5 });
  await call('setAdmin', { uid, admin: false }, ADMIN);
  assert.equal((await getAuth().getUser(uid)).customClaims.admin, false);
  assert.equal((await db.doc(`users/${uid}`).get()).data().admin, false);
  assert.match((await mailsTo(email)).at(-1).subject, /administrator access was removed/);
  await rejects(call('mailStatus', {}, ERIN), 'PERMISSION_DENIED');
  await rejects(call('setAdmin', { uid: 'admin1', admin: false }, ERIN), 'PERMISSION_DENIED');
  // Everywhere else too, the stale "administrator" sign-in counts only as an ordinary person.
  const { id: secret } = await call('createFolder', { name: 'Board only', days: 7 }, ADMIN);
  const { fileId } = await upload(secret, 'admin1', ADMIN, 'a,b\n1,2\n');
  const view = await call('listFolders', {}, ERIN);
  assert.equal(view.admin, false);
  assert.ok(!view.folders.some((f) => f.id === secret));
  await rejects(call('getDownload', { folder: secret, file: fileId, useRecovery: true }, ERIN), 'PERMISSION_DENIED');
  await rejects(call('deleteFile', { folder: secret, file: fileId }, ERIN), 'PERMISSION_DENIED');
  assert.ok((await db.doc(`folders/${secret}/files/${fileId}`).get()).exists);
  const pk = await db.collection('passkeys').add({ uid: 'admin1', label: 'test key', createdAt: Date.now() });
  await rejects(call('passkeyDelete', { uid: 'admin1', all: true }, ERIN), 'NOT_FOUND'); // only their own (none)
  assert.ok((await pk.get()).exists);
  assert.equal((await call('passkeyList', { uid: 'admin1' }, ERIN)).passkeys.length, 0);
  await pk.delete();
  // Asking for what is already so changes nothing: no sign-out, no email, no log entry.
  const mails = (await mailsTo(email)).length, logged = (await actionsLogged()).length;
  const validAfter = (await getAuth().getUser(uid)).tokensValidAfterTime;
  assert.deepEqual(await call('setAdmin', { uid, admin: false }, ADMIN), { ok: true, unchanged: true });
  assert.equal((await mailsTo(email)).length, mails);
  assert.equal((await actionsLogged()).length, logged);
  assert.equal((await getAuth().getUser(uid)).tokensValidAfterTime, validAfter);
  // Just demoted and long unused: not removed by cleanup straight away.
  await runCleanup(Date.now());
  assert.equal((await db.doc(`users/${uid}`).get()).data().removed, false);

  // Two administrators removing each other at the same moment: one always remains.
  await call('setAdmin', { uid, admin: true }, ADMIN);
  const out = await Promise.allSettled([call('setAdmin', { uid, admin: false }, ADMIN), call('setAdmin', { uid: 'admin1', admin: false }, ERIN)]);
  assert.ok(out.some((o) => o.status === 'rejected'), 'one is refused');
  const left = (await db.collection('users').where('admin', '==', true).get()).docs.filter((d) => !d.data().removed);
  assert.ok(left.length >= 1);
  for (const d of left) assert.equal((await getAuth().getUser(d.id)).customClaims?.admin, true);
  if (out[0].status === 'rejected') await call('setAdmin', { uid: 'admin1', admin: true }, ERIN); // put things back

  const actions = (await actionsLogged()).map((e) => e.action);
  assert.ok(actions.includes('user.admin-add') && actions.includes('user.admin-remove'));
});

test('removed people are refused everywhere at once', async () => {
  const gus = (await getAuth().getUserByEmail('gus@example.gov')).uid;
  assert.equal((await db.doc(`users/${gus}`).get()).data().removed, true);
  await rejects(call('listFolders', {}, token(gus, { email: 'gus@example.gov' })), 'PERMISSION_DENIED');
  await rejects(call('recordSignIn', {}, token(gus, { email: 'gus@example.gov' })), 'PERMISSION_DENIED');
});

test('"email reset turned off" people are not blocked after being signed out by an administrator', async () => {
  // Demoted administrator.
  const email = 'nora@govotehamiltontn.gov';
  const { uid } = await call('invite', { email, name: 'Nora', noSelfReset: true }, ADMIN);
  await call('recordSignIn', { deviceId: 'd1', deviceLabel: 'test' }, token(uid, { email }));
  await call('setAdmin', { uid, admin: true }, ADMIN);
  await new Promise((r) => setTimeout(r, 1100)); // token times have one-second resolution
  await call('setAdmin', { uid, admin: false }, ADMIN);
  let a = await getAuth().getUser(uid);
  assert.equal((await db.doc(`users/${uid}`).get()).data().approvedValidAfter, Date.parse(a.tokensValidAfterTime));
  // Removed, then invited back.
  await new Promise((r) => setTimeout(r, 1100));
  await call('removeUser', { uid }, ADMIN);
  a = await getAuth().getUser(uid);
  assert.equal((await db.doc(`users/${uid}`).get()).data().approvedValidAfter, Date.parse(a.tokensValidAfterTime));
  const r = await call('invite', { email, name: 'Nora', noSelfReset: true }, ADMIN);
  assert.equal(r.pending, false);
  assert.equal((await db.doc(`users/${uid}`).get()).data().approvedValidAfter, Date.parse(a.tokensValidAfterTime));
});

test('one entry point: ping needs no sign-in, unknown actions refused', async () => {
  assert.deepEqual(await post('api', { op: 'ping' }), { ok: true });
  await rejects(call('nope', {}, ADMIN), 'NOT_FOUND');
  await rejects(call('hasOwnProperty', {}, ADMIN), 'NOT_FOUND');
  await rejects(call('listFolders', {}, null), 'UNAUTHENTICATED');
});
