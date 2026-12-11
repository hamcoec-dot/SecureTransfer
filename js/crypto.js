/**
 * Secure Transfer encryption core. Runs in the browser and in Node 20+ (both have WebCrypto).
 *
 * - Every person has an ECDH P-256 key pair made in their browser. The private key is stored only wrapped
 *   (AES-256-GCM under a PBKDF2-SHA-256 key from their password).
 * - Every file gets a random AES-256-GCM key. The file is encrypted in 1 MiB chunks; each chunk's IV is a
 *   per-file random prefix + chunk counter, and its additional data binds the chunk index and a "last chunk"
 *   flag, so chunks cannot be reordered, dropped or truncated without decryption failing.
 * - The file key is wrapped separately for each reader and for the commission recovery key:
 *   ephemeral ECDH -> HKDF-SHA-256 -> AES-KW.
 * - The file name is encrypted with the file key too. A SHA-256 fingerprint of the plaintext is kept so both
 *   sides can confirm a file arrived unchanged.
 * - Large files (up to a few GB) are read, encrypted, downloaded and decrypted piece by piece (encryptBlob,
 *   decryptStream), in the same format, so they never have to fit in memory at once.
 */
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const PBKDF2_ITERATIONS = 600000;
export const CHUNK_SIZE = 1024 * 1024;
const MAGIC = [0x48, 0x53, 0x54, 0x31]; // "HST1"
const HEADER_LEN = 4 + 8 + 4;           // magic, IV prefix, chunk size
const TAG_LEN = 16;
const WRAP_INFO = 'HCEC Secure Transfer file key v1';

// ---------- encoding helpers ----------
export function toB64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(b64) {
  const s = atob(b64);
  const u8 = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u8[i] = s.charCodeAt(i);
  return u8;
}
function randomBytes(n) { return globalThis.crypto.getRandomValues(new Uint8Array(n)); }
function hex(buf) { return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join(''); }

// ---------- personal key pairs ----------
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

export async function generateKeyPair() {
  const kp = await subtle.generateKey(ECDH, true, ['deriveBits']);
  return { publicJwk: await exportPublic(kp.publicKey), privateKey: kp.privateKey };
}
async function exportPublic(key) {
  const { kty, crv, x, y } = await subtle.exportKey('jwk', key);
  return { kty, crv, x, y };
}
export function importPublic(jwk) {
  return subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, ECDH, true, []);
}
/** Short, human-checkable fingerprint of a public key (to compare over the phone if ever needed). */
export async function publicKeyFingerprint(jwk) {
  const h = await subtle.digest('SHA-256', enc.encode(`${jwk.crv}:${jwk.x}:${jwk.y}`));
  return hex(h).slice(0, 20).match(/.{4}/g).join(' ');
}

async function passwordKey(password, salt, iterations) {
  const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Wrap a private key under a password. Returns a plain object safe to store. */
export async function wrapPrivateKey(privateKey, password, iterations = PBKDF2_ITERATIONS) {
  const salt = randomBytes(16), iv = randomBytes(12);
  const pkcs8 = await subtle.exportKey('pkcs8', privateKey);
  const k = await passwordKey(password, salt, iterations);
  const wrapped = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('private key v1') }, k, pkcs8);
  return { wrapped: toB64(wrapped), salt: toB64(salt), iv: toB64(iv), iterations };
}

/** Unwrap a stored private key. Throws if the password is wrong. */
export async function unwrapPrivateKey(record, password, extractable = false) {
  const k = await passwordKey(password, fromB64(record.salt), record.iterations);
  let pkcs8;
  try {
    pkcs8 = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(record.iv), additionalData: enc.encode('private key v1') },
      k, fromB64(record.wrapped));
  } catch (e) {
    throw new Error('Wrong password for this key.');
  }
  return subtle.importKey('pkcs8', pkcs8, ECDH, extractable, ['deriveBits']);
}

// ---------- passkeys: unlocking the private key without the password ----------
// A passkey's PRF extension gives the browser a secret that only that passkey can reproduce. A copy of the
// private key is wrapped under a key derived from it, so signing in with the passkey also unlocks files.
export const PASSKEY_PRF_SALT = enc.encode('HCEC Secure Transfer passkey PRF v1');
async function prfKey(prfOutput, credentialId) {
  const hk = await subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32),
    info: enc.encode('HCEC Secure Transfer passkey key v1|' + credentialId) }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function wrapPrivateKeyWithPrf(privateKey, prfOutput, credentialId) {
  const iv = randomBytes(12);
  const pkcs8 = await subtle.exportKey('pkcs8', privateKey);
  const wrapped = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('private key passkey v1') },
    await prfKey(prfOutput, credentialId), pkcs8);
  return { wrapped: toB64(wrapped), iv: toB64(iv), v: 1 };
}
export async function unwrapPrivateKeyWithPrf(record, prfOutput, credentialId, extractable = false) {
  let pkcs8;
  try {
    pkcs8 = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(record.iv), additionalData: enc.encode('private key passkey v1') },
      await prfKey(prfOutput, credentialId), fromB64(record.wrapped));
  } catch { throw new Error('This passkey could not unlock your files.'); }
  return subtle.importKey('pkcs8', pkcs8, ECDH, extractable, ['deriveBits']);
}

// ---------- "remember this computer" for passkey sign-ins ----------
// For passkeys without PRF: a random AES key that can never leave this browser (non-extractable, kept in
// IndexedDB) wraps a copy of the private key. A verified passkey sign-in on the same browser then unlocks files.
/** A non-exportable copy of an exportable private key (for use after it has been re-wrapped). */
export async function nonExtractable(privateKey) {
  return subtle.importKey('pkcs8', await subtle.exportKey('pkcs8', privateKey), ECDH, false, ['deriveBits']);
}
export async function sealPrivateKeyForDevice(extractablePrivateKey) {
  const deviceKey = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const iv = randomBytes(12);
  const pkcs8 = await subtle.exportKey('pkcs8', extractablePrivateKey);
  const wrapped = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('private key device v1') }, deviceKey, pkcs8));
  const privateKey = await subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveBits']);
  return { deviceKey, record: { iv, wrapped }, privateKey };
}
export async function openPrivateKeyFromDevice(deviceKey, record) {
  const pkcs8 = await subtle.decrypt({ name: 'AES-GCM', iv: record.iv, additionalData: enc.encode('private key device v1') }, deviceKey, record.wrapped);
  return subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveBits']);
}

// ---------- file keys, wrapped per recipient ----------
export async function newFileKey() {
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

async function kekFor(privateKey, publicKey, salt, recipientId) {
  const bits = await subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const hk = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(`${WRAP_INFO}|${recipientId}`) },
    hk, { name: 'AES-KW', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}

/** Wrap a file key for one recipient (a person's uid, or "recovery"). */
export async function wrapFileKey(fileKey, recipientId, recipientPublicJwk) {
  const eph = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const salt = randomBytes(16);
  const kek = await kekFor(eph.privateKey, await importPublic(recipientPublicJwk), salt, recipientId);
  const wrapped = await subtle.wrapKey('raw', fileKey, kek, 'AES-KW');
  return { epk: await exportPublic(eph.publicKey), salt: toB64(salt), wrapped: toB64(wrapped) };
}

/** Unwrap a file key with the recipient's private key. */
export async function unwrapFileKey(entry, recipientId, privateKey, extractable = false) {
  const kek = await kekFor(privateKey, await importPublic(entry.epk), fromB64(entry.salt), recipientId);
  try {
    return await subtle.unwrapKey('raw', fromB64(entry.wrapped), kek, 'AES-KW',
      { name: 'AES-GCM', length: 256 }, extractable, ['encrypt', 'decrypt']);
  } catch (e) {
    throw new Error('This key cannot open the file.');
  }
}

// ---------- small text (file names, messages, notes) ----------
export async function encryptText(key, text, context) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(context) }, key, enc.encode(text));
  return { iv: toB64(iv), ct: toB64(ct) };
}
export async function decryptText(key, box, context) {
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(box.iv), additionalData: enc.encode(context) },
    key, fromB64(box.ct));
  return dec.decode(pt);
}

// ---------- file contents ----------
function chunkIv(prefix, index) {
  const iv = new Uint8Array(12);
  iv.set(prefix, 0);
  new DataView(iv.buffer).setUint32(8, index);
  return iv;
}
function chunkAad(index, last) {
  const a = new Uint8Array(9);
  a.set(MAGIC, 0);
  new DataView(a.buffer).setUint32(4, index);
  a[8] = last ? 1 : 0;
  return a;
}

/**
 * Encrypt file bytes. `data` is a Uint8Array (or ArrayBuffer). Returns { ciphertext: Uint8Array,
 * sha256: hex of the plaintext }. onProgress(fraction) is optional.
 */
export async function encryptFile(fileKey, data, onProgress) {
  const pt = data instanceof Uint8Array ? data : new Uint8Array(data);
  const count = Math.max(1, Math.ceil(pt.length / CHUNK_SIZE));
  if (count > 0xffffffff) throw new Error('File too large.');
  const prefix = randomBytes(8);
  const out = new Uint8Array(HEADER_LEN + pt.length + count * TAG_LEN);
  out.set(MAGIC, 0);
  out.set(prefix, 4);
  new DataView(out.buffer).setUint32(12, CHUNK_SIZE);
  let w = HEADER_LEN;
  for (let i = 0; i < count; i++) {
    const chunk = pt.subarray(i * CHUNK_SIZE, Math.min(pt.length, (i + 1) * CHUNK_SIZE));
    const ct = new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: chunkIv(prefix, i), additionalData: chunkAad(i, i === count - 1) }, fileKey, chunk));
    out.set(ct, w);
    w += ct.length;
    if (onProgress) onProgress((i + 1) / count);
  }
  const sha256 = hex(await subtle.digest('SHA-256', pt));
  return { ciphertext: out, sha256 };
}

/** Decrypt what encryptFile produced. Throws on any tampering. Returns { data, sha256 }. */
export async function decryptFile(fileKey, ciphertext, onProgress) {
  const ct = ciphertext instanceof Uint8Array ? ciphertext : new Uint8Array(ciphertext);
  if (ct.length < HEADER_LEN + TAG_LEN || MAGIC.some((b, i) => ct[i] !== b)) throw new Error('Not a Secure Transfer file.');
  const prefix = ct.subarray(4, 12);
  const chunkSize = new DataView(ct.buffer, ct.byteOffset).getUint32(12);
  const body = ct.length - HEADER_LEN;
  const full = chunkSize + TAG_LEN;
  const count = Math.max(1, Math.ceil(body / full));
  const out = new Uint8Array(body - count * TAG_LEN);
  let r = HEADER_LEN, w = 0;
  for (let i = 0; i < count; i++) {
    const len = Math.min(full, ct.length - r);
    let pt;
    try {
      pt = new Uint8Array(await subtle.decrypt(
        { name: 'AES-GCM', iv: chunkIv(prefix, i), additionalData: chunkAad(i, i === count - 1) },
        fileKey, ct.subarray(r, r + len)));
    } catch (e) {
      throw new Error('This file was changed or damaged after it was encrypted.');
    }
    out.set(pt, w);
    w += pt.length; r += len;
    if (onProgress) onProgress((i + 1) / count);
  }
  return { data: out, sha256: hex(await subtle.digest('SHA-256', out)) };
}

// ---------- large files: piece by piece, so a file of a few GB never has to fit in memory ----------
// WebCrypto has no incremental SHA-256, so the fingerprint of a streamed file is computed here (FIPS 180-4).
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
export class Sha256 {
  constructor() {
    this.h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    this.w = new Uint32Array(64);
    this.block = new Uint8Array(64);
    this.used = 0;   // bytes waiting in this.block
    this.length = 0; // total bytes hashed
  }
  _compress(b, o) {
    const w = this.w, h = this.h;
    for (let i = 0; i < 16; i++) w[i] = (b[o + 4 * i] << 24) | (b[o + 4 * i + 1] << 16) | (b[o + 4 * i + 2] << 8) | b[o + 4 * i + 3];
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  update(data) {
    let i = 0;
    const n = data.length;
    this.length += n;
    if (this.used) {
      const take = Math.min(64 - this.used, n);
      this.block.set(data.subarray(0, take), this.used);
      this.used += take; i = take;
      if (this.used < 64) return this;
      this._compress(this.block, 0); this.used = 0;
    }
    for (; i + 64 <= n; i += 64) this._compress(data, i);
    if (i < n) { this.block.set(data.subarray(i), 0); this.used = n - i; }
    return this;
  }
  hex() {
    const bits = this.length * 8;
    const pad = new Uint8Array(((this.used < 56 ? 56 : 120) - this.used) + 8);
    pad[0] = 0x80;
    const dv = new DataView(pad.buffer);
    dv.setUint32(pad.length - 8, Math.floor(bits / 2 ** 32));
    dv.setUint32(pad.length - 4, bits >>> 0);
    const len = this.length;
    this.update(pad);
    this.length = len;
    return Array.from(this.h, (x) => x.toString(16).padStart(8, '0')).join('');
  }
}

const READ_SIZE = 16 * CHUNK_SIZE;   // read the original file 16 MiB at a time
const FLUSH_SIZE = 64 * 1024 * 1024; // hand encrypted pieces to the browser's Blob storage (which can use disk)

/** Join pieces into a Blob as they come, so large results don't pile up in memory. */
export function blobBuilder(type = 'application/octet-stream') {
  let acc = null, parts = [], held = 0;
  return {
    add(bytes) {
      parts.push(bytes); held += bytes.length;
      if (held >= FLUSH_SIZE) { acc = new Blob(acc ? [acc, ...parts] : parts, { type }); parts = []; held = 0; }
    },
    done() { return new Blob(acc ? [acc, ...parts] : parts, { type }); },
  };
}

/** Encrypt a Blob/File in the same format as encryptFile, reading and writing piece by piece. Returns
 *  { ciphertext: Blob, sha256 }. */
export async function encryptBlob(fileKey, blob, onProgress) {
  const total = blob.size;
  const count = Math.max(1, Math.ceil(total / CHUNK_SIZE));
  if (count > 0xffffffff) throw new Error('File too large.');
  const prefix = randomBytes(8);
  const header = new Uint8Array(HEADER_LEN);
  header.set(MAGIC, 0); header.set(prefix, 4);
  new DataView(header.buffer).setUint32(12, CHUNK_SIZE);
  const out = blobBuilder();
  out.add(header);
  const hash = new Sha256();
  let buf = new Uint8Array(0), bufStart = 0;
  for (let i = 0; i < count; i++) {
    const s = i * CHUNK_SIZE, e = Math.min(total, s + CHUNK_SIZE);
    if (i === 0 || s >= bufStart + buf.length) {
      bufStart = s;
      buf = new Uint8Array(await blob.slice(s, Math.min(total, s + READ_SIZE)).arrayBuffer());
      hash.update(buf);
    }
    out.add(new Uint8Array(await subtle.encrypt(
      { name: 'AES-GCM', iv: chunkIv(prefix, i), additionalData: chunkAad(i, i === count - 1) }, fileKey,
      buf.subarray(s - bufStart, e - bufStart))));
    if (onProgress) onProgress((i + 1) / count);
  }
  return { ciphertext: out.done(), sha256: hash.hex() };
}

/**
 * Decrypt piece by piece what encryptFile/encryptBlob produced, as it downloads. `reader` is a stream reader
 * ({ read() -> { done, value } }); `write(bytes)` receives the plaintext in order. Throws on any tampering,
 * truncation or extra data. Returns the plaintext's sha256. `total` (the ciphertext length, if known) is
 * only for onProgress.
 */
export async function decryptStream(fileKey, reader, write, onProgress, total = 0) {
  let buf = new Uint8Array(4 * CHUNK_SIZE), len = 0, seen = 0, prefix = null, full = 0, index = 0;
  const hash = new Sha256();
  const bad = () => new Error('This file was changed or damaged after it was encrypted.');
  async function chunk(last) {
    const take = last ? len : full;
    if (take < TAG_LEN) throw bad();
    let pt;
    try {
      pt = new Uint8Array(await subtle.decrypt(
        { name: 'AES-GCM', iv: chunkIv(prefix, index), additionalData: chunkAad(index, last) }, fileKey, buf.subarray(0, take)));
    } catch { throw bad(); }
    buf.copyWithin(0, take, len); len -= take; index++;
    hash.update(pt);
    await write(pt);
  }
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (len + value.length > buf.length) {
      const bigger = new Uint8Array(Math.max(buf.length * 2, len + value.length));
      bigger.set(buf.subarray(0, len)); buf = bigger;
    }
    buf.set(value, len); len += value.length; seen += value.length;
    if (!prefix && len >= HEADER_LEN) {
      if (MAGIC.some((b, i) => buf[i] !== b)) throw new Error('Not a Secure Transfer file.');
      prefix = buf.slice(4, 12);
      const size = new DataView(buf.buffer).getUint32(12);
      if (size < 1 || size > 64 * CHUNK_SIZE) throw new Error('Not a Secure Transfer file.');
      full = size + TAG_LEN;
      buf.copyWithin(0, HEADER_LEN, len); len -= HEADER_LEN;
    }
    // A chunk is processed once more data follows it, so the last one is known when the stream ends.
    while (prefix && len > full) await chunk(false);
    if (onProgress && total) onProgress(Math.min(1, seen / total));
  }
  if (!prefix) throw new Error('Not a Secure Transfer file.');
  await chunk(true);
  return hash.hex();
}

export async function sha256Hex(data) {
  return hex(await subtle.digest('SHA-256', data instanceof Uint8Array ? data : new Uint8Array(data)));
}

// ---------- one call for the common case ----------
/**
 * Encrypt a file for a set of recipients. recipients: [{ id, publicJwk }], must include "recovery".
 * Returns { ciphertext, sha256, name: {iv, ct}, keys: { [id]: wrappedEntry } }.
 */
export async function sealFile(data, fileName, recipients, onProgress) {
  if (!recipients.some((r) => r.id === 'recovery')) throw new Error('The recovery key must be a recipient.');
  const fileKey = await newFileKey();
  const { ciphertext, sha256 } = data instanceof Blob ? await encryptBlob(fileKey, data, onProgress) : await encryptFile(fileKey, data, onProgress);
  const name = await encryptText(fileKey, fileName, 'file name v1');
  const keys = {};
  for (const r of recipients) keys[r.id] = await wrapFileKey(fileKey, r.id, r.publicJwk);
  return { ciphertext, sha256, name, keys };
}

/** Open a sealed file as recipient `id`. Checks the fingerprint. Returns { data, fileName, sha256 }. */
export async function openFile(sealed, id, privateKey, onProgress) {
  const entry = sealed.keys[id];
  if (!entry) throw new Error('This file was not shared with you.');
  const fileKey = await unwrapFileKey(entry, id, privateKey);
  const fileName = await decryptText(fileKey, sealed.name, 'file name v1');
  const { data, sha256 } = await decryptFile(fileKey, sealed.ciphertext, onProgress);
  if (sealed.sha256 && sha256 !== sealed.sha256) throw new Error('Fingerprint does not match.');
  return { data, fileName, sha256 };
}

/** Open a sealed file as it downloads: like openFile, but the ciphertext comes from `reader` and the plaintext
 *  goes to `write` piece by piece. Throws if the fingerprint doesn't match (only after everything was written:
 *  the caller must then throw away what it received). Returns { fileName, sha256 }. */
export async function openFileStream(sealed, id, privateKey, reader, write, onProgress, total) {
  const entry = sealed.keys[id];
  if (!entry) throw new Error('This file was not shared with you.');
  const fileKey = await unwrapFileKey(entry, id, privateKey);
  const fileName = await decryptText(fileKey, sealed.name, 'file name v1');
  const sha256 = await decryptStream(fileKey, reader, write, onProgress, total);
  if (sealed.sha256 && sha256 !== sealed.sha256) throw new Error('Fingerprint does not match.');
  return { fileName, sha256 };
}

// ---------- Quick send (a link, and optionally a password, instead of an account) ----------
// The link's fragment carries a random secret that never reaches the server. With a password, the key also
// depends on PBKDF2(password), so the link alone is not enough. The server only ever sees a hash of an "access"
// value derived from the same inputs, which it checks before handing out the encrypted file.
const SEND_INFO_KEY = 'HCEC Secure Transfer send file key v1';
const SEND_INFO_ACCESS = 'HCEC Secure Transfer send access v1';

export function b64url(bytes) { return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function fromB64url(s) { return fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)); }

// The recipient page derives the same material twice (to prove access, then to decrypt): the slow password step
// runs once and the result is reused for the same link, password and salt.
let lastMaterial = null;
function sendMaterial(secret, password, salt, iterations) {
  const id = [b64url(secret), password, toB64(salt), iterations].join('\n');
  if (lastMaterial?.id !== id) lastMaterial = { id, p: deriveSendMaterial(secret, password, salt, iterations) };
  const p = lastMaterial.p;
  p.catch(() => { if (lastMaterial?.p === p) lastMaterial = null; });
  return p;
}
async function deriveSendMaterial(secret, password, salt, iterations) {
  let ikm = secret;
  if (password) {
    const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const p = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256));
    ikm = new Uint8Array(secret.length + p.length); ikm.set(secret, 0); ikm.set(p, secret.length);
  }
  const hk = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const zero = new Uint8Array(32);
  const fileKey = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: zero, info: enc.encode(SEND_INFO_KEY) }, hk,
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const access = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: zero, info: enc.encode(SEND_INFO_ACCESS) }, hk, 256));
  return { fileKey, access: b64url(access) };
}

/** Prepare a quick send. Returns what to upload/store, and the link secret (goes only in the link). */
export async function sealSend(data, fileName, password, recipients, iterations = PBKDF2_ITERATIONS, onProgress) {
  const secret = randomBytes(24);
  const salt = randomBytes(16);
  const { fileKey, access } = await sendMaterial(secret, password, salt, iterations);
  const { ciphertext, sha256 } = data instanceof Blob ? await encryptBlob(fileKey, data, onProgress) : await encryptFile(fileKey, data, onProgress);
  const name = await encryptText(fileKey, fileName, 'file name v1');
  const keys = {};
  for (const r of recipients) keys[r.id] = await wrapFileKey(fileKey, r.id, r.publicJwk);
  return { ciphertext, sha256, name, keys, secret: b64url(secret), salt: toB64(salt), iterations,
    accessHash: await sha256Hex(enc.encode(access)) };
}

/** Recipient side: the access value to show the server. */
export async function sendAccess(secretB64url, password, saltB64, iterations) {
  return (await sendMaterial(fromB64url(secretB64url), password, fromB64(saltB64), iterations)).access;
}

/** Recipient side: decrypt the downloaded file. */
export async function openSend(secretB64url, password, saltB64, iterations, sealed, onProgress) {
  const { fileKey } = await sendMaterial(fromB64url(secretB64url), password, fromB64(saltB64), iterations);
  const fileName = await decryptText(fileKey, sealed.name, 'file name v1');
  const { data, sha256 } = await decryptFile(fileKey, sealed.ciphertext, onProgress);
  if (sealed.sha256 && sha256 !== sealed.sha256) throw new Error('Fingerprint does not match.');
  return { data, fileName, sha256 };
}

/** Recipient side, as it downloads (see openFileStream). */
export async function openSendStream(secretB64url, password, saltB64, iterations, sealed, reader, write, onProgress, total) {
  const { fileKey } = await sendMaterial(fromB64url(secretB64url), password, fromB64(saltB64), iterations);
  const fileName = await decryptText(fileKey, sealed.name, 'file name v1');
  const sha256 = await decryptStream(fileKey, reader, write, onProgress, total);
  if (sealed.sha256 && sha256 !== sealed.sha256) throw new Error('Fingerprint does not match.');
  return { fileName, sha256 };
}
