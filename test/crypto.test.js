import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../js/crypto.js';

const FAST = 1000; // PBKDF2 iterations for tests only

test('private key round-trips under the right password and fails under a wrong one', async () => {
  const { privateKey } = await c.generateKeyPair();
  const rec = await c.wrapPrivateKey(privateKey, 'correct horse', FAST);
  const back = await c.unwrapPrivateKey(rec, 'correct horse');
  assert.equal(back.type, 'private');
  await assert.rejects(c.unwrapPrivateKey(rec, 'wrong'), /Wrong password/);
});

test('a sealed file opens for each recipient and for the recovery key, and the name is hidden', async () => {
  const alice = await c.generateKeyPair(), bob = await c.generateKeyPair(), rec = await c.generateKeyPair();
  const data = new TextEncoder().encode('precinct,votes\n101,422\n');
  const sealed = await c.sealFile(data, 'Totals.csv', [
    { id: 'alice', publicJwk: alice.publicJwk }, { id: 'bob', publicJwk: bob.publicJwk },
    { id: 'recovery', publicJwk: rec.publicJwk }]);
  assert.ok(!JSON.stringify(sealed.name).includes('Totals'));
  for (const [id, kp] of [['alice', alice], ['bob', bob], ['recovery', rec]]) {
    const out = await c.openFile(sealed, id, kp.privateKey);
    assert.equal(out.fileName, 'Totals.csv');
    assert.deepEqual(out.data, data);
    assert.equal(out.sha256, await c.sha256Hex(data));
  }
});

test('someone not on the list cannot open it, even with another entry', async () => {
  const a = await c.generateKeyPair(), r = await c.generateKeyPair(), eve = await c.generateKeyPair();
  const sealed = await c.sealFile(new Uint8Array([1, 2, 3]), 'x.txt',
    [{ id: 'a', publicJwk: a.publicJwk }, { id: 'recovery', publicJwk: r.publicJwk }]);
  await assert.rejects(c.openFile(sealed, 'eve', eve.privateKey), /not shared/);
  await assert.rejects(c.unwrapFileKey(sealed.keys.a, 'a', eve.privateKey), /cannot open/);
  // An entry made for "a" cannot be relabelled for another recipient id.
  await assert.rejects(c.unwrapFileKey(sealed.keys.a, 'recovery', a.privateKey), /cannot open/);
});

test('sealing without the recovery key is refused', async () => {
  const a = await c.generateKeyPair();
  await assert.rejects(c.sealFile(new Uint8Array(1), 'x', [{ id: 'a', publicJwk: a.publicJwk }]), /recovery/);
});

test('multi-chunk files survive; tampering, truncation and reordering are caught', async () => {
  const key = await c.newFileKey();
  const data = globalThis.crypto.getRandomValues(new Uint8Array(65536));
  const big = new Uint8Array(c.CHUNK_SIZE * 2 + 1234);
  for (let i = 0; i < big.length; i += 65536) big.set(data.subarray(0, Math.min(65536, big.length - i)), i);
  const { ciphertext } = await c.encryptFile(key, big);
  const ok = await c.decryptFile(key, ciphertext);
  assert.deepEqual(ok.data, big);

  const flipped = ciphertext.slice(); flipped[flipped.length - 5] ^= 1;
  await assert.rejects(c.decryptFile(key, flipped), /changed or damaged/);

  const full = c.CHUNK_SIZE + 16;
  const truncated = ciphertext.slice(0, 16 + full * 2); // drop the last chunk
  await assert.rejects(c.decryptFile(key, truncated), /changed or damaged/);

  const swapped = ciphertext.slice();
  swapped.set(ciphertext.subarray(16 + full, 16 + 2 * full), 16);
  swapped.set(ciphertext.subarray(16, 16 + full), 16 + full);
  await assert.rejects(c.decryptFile(key, swapped), /changed or damaged/);
});

test('empty files work', async () => {
  const key = await c.newFileKey();
  const { ciphertext } = await c.encryptFile(key, new Uint8Array(0));
  const out = await c.decryptFile(key, ciphertext);
  assert.equal(out.data.length, 0);
});

test('public key fingerprints are stable and readable', async () => {
  const { publicJwk } = await c.generateKeyPair();
  const f = await c.publicKeyFingerprint(publicJwk);
  assert.match(f, /^[0-9a-f]{4}( [0-9a-f]{4}){4}$/);
  assert.equal(f, await c.publicKeyFingerprint({ ...publicJwk }));
});

test('quick send: link + password open it; wrong password or link fails; access hash matches', async () => {
  const rec = await c.generateKeyPair();
  const data = new TextEncoder().encode('one file, one time');
  const s = await c.sealSend(data, 'Notice.txt', 'river terminal 700', [{ id: 'recovery', publicJwk: rec.publicJwk }], FAST);
  const access = await c.sendAccess(s.secret, 'river terminal 700', s.salt, s.iterations);
  assert.equal(await c.sha256Hex(new TextEncoder().encode(access)), s.accessHash);
  const wrongAccess = await c.sendAccess(s.secret, 'wrong', s.salt, s.iterations);
  assert.notEqual(await c.sha256Hex(new TextEncoder().encode(wrongAccess)), s.accessHash);
  const out = await c.openSend(s.secret, 'river terminal 700', s.salt, s.iterations, s);
  assert.equal(out.fileName, 'Notice.txt');
  assert.deepEqual(out.data, data);
  await assert.rejects(c.openSend(s.secret, 'wrong', s.salt, s.iterations, s));
  const other = c.b64url(crypto.getRandomValues(new Uint8Array(24)));
  await assert.rejects(c.openSend(other, 'river terminal 700', s.salt, s.iterations, s));
  // The commission can still open it with the recovery key.
  const viaRecovery = await c.openFile(s, 'recovery', rec.privateKey);
  assert.equal(viaRecovery.fileName, 'Notice.txt');
});

test('quick send without a password works from the link alone', async () => {
  const rec = await c.generateKeyPair();
  const s = await c.sealSend(new Uint8Array([9, 9]), 'a.csv', '', [{ id: 'recovery', publicJwk: rec.publicJwk }], FAST);
  const out = await c.openSend(s.secret, '', s.salt, s.iterations, s);
  assert.deepEqual(out.data, new Uint8Array([9, 9]));
});

test('a passkey PRF secret unlocks a copy of the private key, and only that one', async () => {
  const kp = await c.generateKeyPair();
  const prf = crypto.getRandomValues(new Uint8Array(32));
  const rec = await c.wrapPrivateKeyWithPrf(kp.privateKey, prf, 'cred-1');
  const back = await c.unwrapPrivateKeyWithPrf(rec, prf, 'cred-1');
  const fk = await c.newFileKey();
  const entry = await c.wrapFileKey(fk, 'u', kp.publicJwk);
  assert.ok(await c.unwrapFileKey(entry, 'u', back));
  await assert.rejects(c.unwrapPrivateKeyWithPrf(rec, crypto.getRandomValues(new Uint8Array(32)), 'cred-1'));
  await assert.rejects(c.unwrapPrivateKeyWithPrf(rec, prf, 'cred-2'));
});

test('a remembered-computer copy of the private key opens files and its device key cannot be exported', async () => {
  const kp = await c.generateKeyPair();
  const { deviceKey, record, privateKey } = await c.sealPrivateKeyForDevice(kp.privateKey);
  assert.equal(deviceKey.extractable, false); assert.equal(privateKey.extractable, false);
  const back = await c.openPrivateKeyFromDevice(deviceKey, record);
  const fk = await c.newFileKey();
  assert.ok(await c.unwrapFileKey(await c.wrapFileKey(fk, 'u', kp.publicJwk), 'u', back));
  const other = await c.sealPrivateKeyForDevice(kp.privateKey);
  await assert.rejects(c.openPrivateKeyFromDevice(other.deviceKey, record));
});

// ---------- large files, piece by piece ----------
const MiB = 1024 * 1024;
function rand(n) { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536))); return b; }
/** A stream reader handing out `bytes` in random-sized pieces, as a download would. */
function reader(bytes) {
  let at = 0;
  return { async read() {
    if (at >= bytes.length) return { done: true };
    const n = 1 + Math.floor(Math.random() * 200000);
    const value = bytes.slice(at, at + n); at += value.length;
    return { done: false, value };
  } };
}
async function collect(fn) { const parts = []; const r = await fn((b) => { parts.push(b); }); return { r, data: new Uint8Array(await new Blob(parts).arrayBuffer()) }; }

test('streaming SHA-256 matches WebCrypto for every length near a block edge and any split', async () => {
  for (const n of [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000, MiB + 3]) {
    const data = rand(n);
    const want = await c.sha256Hex(data);
    assert.equal(new c.Sha256().update(data).hex(), want, `length ${n}`);
    const h = new c.Sha256();
    for (let i = 0; i < n;) { const k = 1 + Math.floor(Math.random() * 100); h.update(data.subarray(i, i + k)); i += k; }
    assert.equal(h.hex(), want, `split, length ${n}`);
  }
});

test('large-file pieces: encryptBlob and decryptStream match the whole-file format both ways', async () => {
  const key = await c.newFileKey();
  for (const n of [0, 5, MiB, MiB + 1, 2 * MiB, 17 * MiB + 12345]) {
    const data = rand(n);
    const sha = await c.sha256Hex(data);
    const b = await c.encryptBlob(key, new Blob([data]));
    assert.equal(b.sha256, sha);
    const ct = new Uint8Array(await b.ciphertext.arrayBuffer());
    assert.equal(ct.length, 16 + n + Math.max(1, Math.ceil(n / MiB)) * 16);
    assert.deepEqual((await c.decryptFile(key, ct)).data, data, `whole-file decrypt of streamed, ${n}`);
    const whole = await c.encryptFile(key, data);
    for (const src of [ct, whole.ciphertext]) {
      const { r, data: out } = await collect((w) => c.decryptStream(key, reader(src), w));
      assert.equal(r, sha); assert.deepEqual(out, data, `stream decrypt, ${n}`);
    }
  }
});

test('large-file pieces: changed, truncated, extended or reordered downloads are refused', async () => {
  const key = await c.newFileKey();
  const ct = new Uint8Array(await (await c.encryptBlob(key, new Blob([rand(3 * MiB + 100)]))).ciphertext.arrayBuffer());
  const full = MiB + 16;
  const flipped = ct.slice(); flipped[16 + full + 5] ^= 1;
  const truncated = ct.slice(0, 16 + 2 * full);           // drops the last chunk exactly at a boundary
  const extended = new Uint8Array([...ct, 1, 2, 3]);
  const swapped = ct.slice(); swapped.set(ct.subarray(16, 16 + full), 16 + full); swapped.set(ct.subarray(16 + full, 16 + 2 * full), 16);
  for (const bad of [flipped, truncated, extended, swapped]) {
    await assert.rejects(c.decryptStream(key, reader(bad), () => {}), /changed or damaged/);
  }
  await assert.rejects(c.decryptStream(key, reader(new Uint8Array([1, 2, 3])), () => {}), /Not a Secure Transfer file/);
});

test('sealFile and sealSend take a File/Blob; openFileStream and openSendStream read them as they download', async () => {
  const a = await c.generateKeyPair(), rec = await c.generateKeyPair();
  const data = rand(2 * MiB + 7);
  const sealed = await c.sealFile(new Blob([data]), 'Big.csv', [{ id: 'a', publicJwk: a.publicJwk }, { id: 'recovery', publicJwk: rec.publicJwk }]);
  const ct = new Uint8Array(await sealed.ciphertext.arrayBuffer());
  const { r, data: out } = await collect((w) => c.openFileStream({ ...sealed, ciphertext: undefined }, 'a', a.privateKey, reader(ct), w));
  assert.equal(r.fileName, 'Big.csv'); assert.deepEqual(out, data);
  await assert.rejects(c.openFileStream({ ...sealed, sha256: 'f'.repeat(64) }, 'a', a.privateKey, reader(ct), () => {}), /Fingerprint/);
  const s = await c.sealSend(new Blob([data]), 'Big.csv', 'pw', [{ id: 'recovery', publicJwk: rec.publicJwk }], FAST);
  const sct = new Uint8Array(await s.ciphertext.arrayBuffer());
  const got = await collect((w) => c.openSendStream(s.secret, 'pw', s.salt, s.iterations, s, reader(sct), w));
  assert.equal(got.r.fileName, 'Big.csv'); assert.deepEqual(got.data, data);
});
