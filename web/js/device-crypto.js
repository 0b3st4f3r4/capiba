/* Capiba PWA — Ephemeral Device Cryptography (SHA-256 / SHA-512 / Ed25519 RFC 8032 + Blind Pass)
 *
 * 100% pure-JS implementation with zero external dependencies to run in any browser
 * (including contexts without WebCrypto Ed25519) and produce strictly canonical signatures
 * compatible with `ed25519-dalek::VerifyingKey::verify_strict`.
 */

const DB_NAME = "capiba_device_crypto_db";
const DB_VERSION = 1;
const STORE_KEYS = "ephemeral_keys";
const STORE_PASSES = "eligibility_passes";

const memKeys = new Map();
const memPasses = new Map();

const textEncoder = new TextEncoder();

function toUint8Array(bytesOrString) {
  if (typeof bytesOrString === "string") {
    return textEncoder.encode(bytesOrString);
  }
  if (bytesOrString instanceof Uint8Array) {
    return bytesOrString;
  }
  if (bytesOrString instanceof ArrayBuffer) {
    return new Uint8Array(bytesOrString);
  }
  if (ArrayBuffer.isView(bytesOrString)) {
    return new Uint8Array(bytesOrString.buffer, bytesOrString.byteOffset, bytesOrString.byteLength);
  }
  return textEncoder.encode(String(bytesOrString ?? ""));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex || "").trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Hex inválido.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/* ===========================
 * Pure SHA-256 (FIPS 180-4)
 * =========================== */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(bytesOrString) {
  const msg = toUint8Array(bytesOrString);
  const len = msg.length;
  const bitLenHi = Math.floor((len * 8) / 0x100000000);
  const bitLenLo = (len * 8) >>> 0;
  const padLen = ((len + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(msg);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padLen - 8, bitLenHi, false);
  view.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(bytesOrString) {
  return bytesToHex(sha256Bytes(bytesOrString));
}

export async function hashFileSha256(file) {
  if (!file) {
    throw new Error("Arquivo ausente para cálculo de hash SHA-256.");
  }
  const buf = typeof file.arrayBuffer === "function" ? await file.arrayBuffer() : file;
  if (typeof globalThis !== "undefined" && globalThis.crypto?.subtle?.digest) {
    try {
      const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
      return bytesToHex(new Uint8Array(digest));
    } catch {
      // Fallback to pure-JS SHA-256
    }
  }
  return sha256Hex(new Uint8Array(buf));
}

/* ===========================
 * Pure SHA-512 (FIPS 180-4) (64-bit BigInt) for Ed25519 RFC 8032
 * =========================== */
const MASK64 = 0xffffffffffffffffn;
const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
];

function rotr64(x, n) {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

function sha512Bytes(bytes) {
  const msg = toUint8Array(bytes);
  const len = msg.length;
  const padLen = ((len + 17 + 127) >> 7) << 7;
  const padded = new Uint8Array(padLen);
  padded.set(msg);
  padded[len] = 0x80;
  let bitLen = BigInt(len) * 8n;
  for (let i = 0; i < 16; i += 1) {
    padded[padLen - 1 - i] = Number(bitLen & 0xffn);
    bitLen >>= 8n;
  }

  let h0 = 0x6a09e667f3bcc908n;
  let h1 = 0xbb67ae8584caa73bn;
  let h2 = 0x3c6ef372fe94f82bn;
  let h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n;
  let h5 = 0x9b05688c2b3e6c1fn;
  let h6 = 0x1f83d9abfb41bd6bn;
  let h7 = 0x5be0cd19137e2179n;

  const w = new Array(80);
  for (let offset = 0; offset < padLen; offset += 128) {
    for (let i = 0; i < 16; i += 1) {
      let val = 0n;
      for (let b = 0; b < 8; b += 1) {
        val = (val << 8n) | BigInt(padded[offset + i * 8 + b]);
      }
      w[i] = val;
    }
    for (let i = 16; i < 80; i += 1) {
      const x15 = w[i - 15];
      const x2 = w[i - 2];
      const s0 = rotr64(x15, 1n) ^ rotr64(x15, 8n) ^ (x15 >> 7n);
      const s1 = rotr64(x2, 19n) ^ rotr64(x2, 61n) ^ (x2 >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 80; i += 1) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }

    h0 = (h0 + a) & MASK64;
    h1 = (h1 + b) & MASK64;
    h2 = (h2 + c) & MASK64;
    h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64;
    h5 = (h5 + f) & MASK64;
    h6 = (h6 + g) & MASK64;
    h7 = (h7 + h) & MASK64;
  }

  const out = new Uint8Array(64);
  const words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i += 1) {
    let v = words[i];
    for (let b = 7; b >= 0; b -= 1) {
      out[i * 8 + b] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  return out;
}

/* ===========================
 * Pure Ed25519 (RFC 8032)
 * =========================== */
const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n; // -121665/121666 mod p
const ED_2D = (2n * ED_D) % ED_P;
const ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const ED_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const ED_B = [ED_BX, ED_BY, 1n, (ED_BX * ED_BY) % ED_P];
const ED_ID = [0n, 1n, 1n, 0n];

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, modulus) {
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

function invModP(x) {
  return modPow(x, ED_P - 2n, ED_P);
}

function pointAdd(P, Q) {
  const [X1, Y1, Z1, T1] = P;
  const [X2, Y2, Z2, T2] = Q;
  const A = mod((Y1 - X1) * (Y2 - X2), ED_P);
  const B = mod((Y1 + X1) * (Y2 + X2), ED_P);
  const C = mod(T1 * ED_2D * T2, ED_P);
  const D = mod(Z1 * 2n * Z2, ED_P);
  const E = mod(B - A, ED_P);
  const F = mod(D - C, ED_P);
  const G = mod(D + C, ED_P);
  const H = mod(B + A, ED_P);
  return [
    mod(E * F, ED_P),
    mod(G * H, ED_P),
    mod(F * G, ED_P),
    mod(E * H, ED_P)
  ];
}

function scalarMult(P, k) {
  let acc = ED_ID;
  let addend = P;
  let s = k;
  while (s > 0n) {
    if (s & 1n) acc = pointAdd(acc, addend);
    addend = pointAdd(addend, addend);
    s >>= 1n;
  }
  return acc;
}

function leBytesToBigInt(bytes) {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function bigIntToLeBytes(n, len = 32) {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = 0; i < len; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function encodePoint(P) {
  const [X, Y, Z] = P;
  const zi = invModP(Z);
  const x = mod(X * zi, ED_P);
  const y = mod(Y * zi, ED_P);
  const out = bigIntToLeBytes(y, 32);
  if (x & 1n) {
    out[31] |= 0x80;
  }
  return out;
}

function clampScalarBytes(hashFirst32) {
  const s = new Uint8Array(hashFirst32);
  s[0] &= 248;
  s[31] &= 127;
  s[31] |= 64;
  return leBytesToBigInt(s);
}

export function ed25519PublicKeyFromSeed(seedBytes) {
  const seed = toUint8Array(seedBytes);
  if (seed.length !== 32) {
    throw new Error("Seed Ed25519 deve ter exatamente 32 bytes.");
  }
  const h = sha512Bytes(seed);
  const a = clampScalarBytes(h.subarray(0, 32));
  const A = scalarMult(ED_B, a);
  return encodePoint(A);
}

export function ed25519SignWithSeed(seedBytes, message) {
  const seed = toUint8Array(seedBytes);
  if (seed.length !== 32) {
    throw new Error("Seed Ed25519 deve ter exatamente 32 bytes.");
  }
  const msg = toUint8Array(message);
  const h = sha512Bytes(seed);
  const a = clampScalarBytes(h.subarray(0, 32));
  const prefix = h.subarray(32, 64);
  const Abytes = encodePoint(scalarMult(ED_B, a));

  const rInput = new Uint8Array(32 + msg.length);
  rInput.set(prefix, 0);
  rInput.set(msg, 32);
  const r = mod(leBytesToBigInt(sha512Bytes(rInput)), ED_L);
  const Rbytes = encodePoint(scalarMult(ED_B, r));

  const kInput = new Uint8Array(64 + msg.length);
  kInput.set(Rbytes, 0);
  kInput.set(Abytes, 32);
  kInput.set(msg, 64);
  const k = mod(leBytesToBigInt(sha512Bytes(kInput)), ED_L);

  const S = mod(r + k * a, ED_L);
  const Sbytes = bigIntToLeBytes(S, 32);

  const sig = new Uint8Array(64);
  sig.set(Rbytes, 0);
  sig.set(Sbytes, 32);
  return {
    publicKeyBytes: Abytes,
    publicKeyHex: bytesToHex(Abytes),
    signatureBytes: sig,
    signatureHex: bytesToHex(sig)
  };
}

/* ===========================
 * Ephemeral Key & Territorial Pass Persistence
 * =========================== */
export function currentEpochDay() {
  return Math.floor(Date.now() / 86_400_000);
}

export function generateNonceHex() {
  const bytes = new Uint8Array(32);
  if (typeof globalThis !== "undefined" && globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    throw new Error("crypto.getRandomValues indisponível para gerar nonce seguro.");
  }
  return bytesToHex(bytes);
}

function openCryptoDb() {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || !("indexedDB" in window)) {
      reject(new Error("IndexedDB indisponível."));
      return;
    }
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(STORE_PASSES)) {
        db.createObjectStore(STORE_PASSES, { keyPath: "key" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Falha ao abrir IndexedDB de criptografia."));
  });
}

async function idbGet(storeName, key) {
  try {
    const db = await openCryptoDb();
    return await new Promise((resolve) => {
      const tx = db.transaction(storeName, "readonly");
      const req = tx.objectStore(storeName).get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => resolve(null);
      tx.oncomplete = () => db.close();
    });
  } catch {
    return null;
  }
}

async function idbPut(storeName, record) {
  try {
    const db = await openCryptoDb();
    await new Promise((resolve) => {
      const tx = db.transaction(storeName, "readwrite");
      const req = tx.objectStore(storeName).put(record);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      tx.oncomplete = () => db.close();
    });
  } catch {
    // In-memory fallback already updated
  }
}

async function idbClear(storeName) {
  try {
    const db = await openCryptoDb();
    await new Promise((resolve) => {
      const tx = db.transaction(storeName, "readwrite");
      const req = tx.objectStore(storeName).clear();
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      tx.oncomplete = () => db.close();
    });
  } catch {
    // Ignore IndexedDB failure in unsupported environments
  }
}

function scopedKey(territoryId, epochDay) {
  return `${String(territoryId || "").trim()}|${epochDay}`;
}

export async function getOrCreateEphemeralKeypair(territoryId, epochDay = currentEpochDay()) {
  const tid = String(territoryId || "").trim();
  if (!tid) {
    throw new Error("territoryId é obrigatório para gerar chave efêmera.");
  }
  const key = scopedKey(tid, epochDay);

  if (memKeys.has(key)) {
    return memKeys.get(key);
  }

  const stored = await idbGet(STORE_KEYS, key);
  if (stored && stored.seed_hex && stored.pubkey_hex) {
    const entry = {
      key,
      territory_id: tid,
      epoch_day: epochDay,
      seed_hex: stored.seed_hex,
      pubkey_hex: stored.pubkey_hex
    };
    memKeys.set(key, entry);
    return entry;
  }

  const seed = new Uint8Array(32);
  if (typeof globalThis !== "undefined" && globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(seed);
  } else {
    throw new Error("crypto.getRandomValues indisponível.");
  }
  const pubBytes = ed25519PublicKeyFromSeed(seed);
  const entry = {
    key,
    territory_id: tid,
    epoch_day: epochDay,
    seed_hex: bytesToHex(seed),
    pubkey_hex: bytesToHex(pubBytes),
    created_at: new Date().toISOString()
  };
  memKeys.set(key, entry);
  await idbPut(STORE_KEYS, entry);
  return entry;
}

export async function getCachedEligibilityPass(territoryId, epochDay = currentEpochDay()) {
  const tid = String(territoryId || "").trim();
  const key = scopedKey(tid, epochDay);
  const kp = await getOrCreateEphemeralKeypair(tid, epochDay);

  const mem = memPasses.get(key);
  if (
    mem &&
    mem.territory_id === tid &&
    mem.epoch_day === epochDay &&
    mem.ephemeral_pubkey_hex === kp.pubkey_hex
  ) {
    return mem;
  }

  const stored = await idbGet(STORE_PASSES, key);
  const pass = stored?.pass || null;
  if (
    pass &&
    pass.territory_id === tid &&
    pass.epoch_day === epochDay &&
    pass.ephemeral_pubkey_hex === kp.pubkey_hex
  ) {
    memPasses.set(key, pass);
    return pass;
  }
  return null;
}

export async function getOrCreateEligibilityPass(
  territoryId,
  apiRequestFn,
  epochDay = currentEpochDay(),
  options = {}
) {
  const tid = String(territoryId || "").trim();
  if (!tid) {
    throw new Error("territoryId é obrigatório para obter passe territorial.");
  }
  const kp = await getOrCreateEphemeralKeypair(tid, epochDay);
  const cached = await getCachedEligibilityPass(tid, epochDay);
  const requireCarcara = Boolean(options?.requireCarcara);
  if (cached && (!requireCarcara || Boolean(cached.actor_carcara_enabled))) {
    return cached;
  }
  if (typeof apiRequestFn !== "function") {
    throw new Error("apiRequestFn é obrigatório para solicitar o passe territorial.");
  }

  const res = await apiRequestFn("/api/auth/eligibility-pass", {
    method: "POST",
    body: {
      territory_id: tid,
      ephemeral_pubkey_hex: kp.pubkey_hex,
      epoch_day: epochDay
    }
  });
  const pass = res?.pass || res;
  if (!pass || !pass.ephemeral_pubkey_hex || !pass.signature) {
    throw new Error("Resposta inválida ao emitir passe territorial efêmero.");
  }
  const key = scopedKey(tid, epochDay);
  memPasses.set(key, pass);
  await idbPut(STORE_PASSES, {
    key,
    territory_id: tid,
    epoch_day: epochDay,
    pass,
    cached_at: new Date().toISOString()
  });
  return pass;
}

export async function clearCachedEligibilityPasses() {
  memPasses.clear();
  await idbClear(STORE_PASSES);
}

export async function signMessageHex(territoryId, message, options = {}) {
  const epochDay = options.epochDay ?? currentEpochDay();
  const tid = String(territoryId || "").trim();
  const kp = await getOrCreateEphemeralKeypair(tid, epochDay);
  const seed = hexToBytes(kp.seed_hex);
  const signed = ed25519SignWithSeed(seed, message);
  const nonce = options.nonce || generateNonceHex();

  let eligibilityPass = options.eligibilityPass || (await getCachedEligibilityPass(tid, epochDay));
  if (!eligibilityPass && typeof options.apiRequestFn === "function") {
    eligibilityPass = await getOrCreateEligibilityPass(tid, options.apiRequestFn, epochDay);
  }

  return {
    ephemeral_pubkey_hex: signed.publicKeyHex,
    nonce,
    signature_hex: signed.signatureHex,
    eligibility_pass: eligibilityPass || null
  };
}

/* ===========================
 * Canonical Message Builders (byte-for-byte identical to the Rust backend)
 * =========================== */

export function buildSignalMessage(territoryId, nonce, summary, options = {}) {
  const cleanSummary = String(summary || "").trim();
  const base = `capiba:signal:v1|${territoryId}|${nonce}|${sha256Hex(cleanSummary)}`;
  if (options?.carcaraCollected || options?.carcara_collected) {
    const consentBit =
      options?.carcaraVerbalConsent || options?.carcara_verbal_consent ? "1" : "0";
    return `${base}|carcara=1|consent=${consentBit}`;
  }
  return base;
}

export function buildCorroborateMessage(signalId, nonce) {
  return `capiba:corroborate:v1|${signalId}|${nonce}`;
}

/**
 * Exact format of `capiba_store::algedonia_repo::community_attestation_message`:
 * `"capiba:witness:v1|{signal_id}|{action_kind}|{contested_authority_id_or_empty}|{summary_sha256}|{evidence_hash_or_empty}"`
 */
export function buildCommunityAttestationMessage(
  signalId,
  actionKind,
  contestedAuthorityId,
  summary,
  evidenceHash
) {
  const cleanSummary = String(summary || "").trim();
  const summarySha = sha256Hex(cleanSummary);
  return `capiba:witness:v1|${signalId}|${actionKind}|${contestedAuthorityId || ""}|${summarySha}|${evidenceHash || ""}`;
}

/**
 * Exact format of `capiba_store::capital_repo::s3star_audit_message`:
 * `"capiba:s3star:v1|{territory_id}|{contract_id_or_empty}|{facility_id_or_empty}|{finding_status}|{evidence_hash}|{summary_sha256}"`
 */
export function buildS3StarAuditMessage(
  territoryId,
  contractId,
  facilityId,
  findingStatus,
  summary,
  evidenceHash
) {
  const cleanSummary = String(summary || "").trim();
  const summarySha = sha256Hex(cleanSummary);
  return `capiba:s3star:v1|${territoryId}|${contractId || ""}|${facilityId || ""}|${findingStatus}|${evidenceHash || ""}|${summarySha}`;
}

/**
 * Exact format of `capiba_store::vault_repo::temporal_vault_sealing_message`:
 * `"capiba:vault:v1|{evidence_sha256}|{territory_id_or_empty}|{category}|{nonce}"`
 */
export function buildTemporalVaultSealingMessage(
  evidenceSha256,
  territoryId,
  category,
  nonce
) {
  const normSha = String(evidenceSha256 || "").trim().toLowerCase();
  const cleanTerr = String(territoryId || "").trim();
  const cleanCat = String(category || "").trim();
  const cleanNonce = String(nonce || "").trim();
  return `capiba:vault:v1|${normSha}|${cleanTerr}|${cleanCat}|${cleanNonce}`;
}

/**
 * Exact format of `capiba_store::vault_repo::temporal_vault_sealing_message_v2`:
 * `"capiba:vault:v2|{evidence_sha256}|{territory_id_or_empty}|{category}|{nonce}|{0|1}"`
 */
export function buildTemporalVaultSealingMessageV2(
  evidenceSha256,
  territoryId,
  category,
  nonce,
  protectiveMode = false
) {
  const normSha = String(evidenceSha256 || "").trim().toLowerCase();
  const cleanTerr = String(territoryId || "").trim();
  const cleanCat = String(category || "").trim();
  const cleanNonce = String(nonce || "").trim();
  const protBit = protectiveMode ? "1" : "0";
  return `capiba:vault:v2|${normSha}|${cleanTerr}|${cleanCat}|${cleanNonce}|${protBit}`;
}
