// ML-KEM-1024 (FIPS 203): key generation and decapsulation, plus the SHA-3 functions
// they need. This is the browser's half of the sealed channel (see channel.js).
//
// Browsers do not yet ship ML-KEM everywhere, so it is implemented here. What makes
// that acceptable:
//   - It is only ever used for one-time keys that live for a single handshake, so its
//     running time (JavaScript is not constant-time) gives an attacker nothing to
//     measure twice.
//   - It is never the only protection: the channel also runs X25519 through the
//     browser's own WebCrypto, and everything travels inside TLS.
//   - tests/test_web_js.py checks it against OpenSSL's ML-KEM: the same seed must give
//     the same public key byte for byte, OpenSSL's ciphertexts must decapsulate to
//     OpenSSL's shared secret, and damaged ciphertexts must be rejected identically.
//
// Names follow the standard (Algorithms 7-18) so the two can be read side by side.

const Q = 3329;
const K = 4; // ML-KEM-1024: a 4x4 matrix
const DU = 11;
const DV = 5;

export const PUBLIC_KEY_SIZE = 384 * K + 32; // 1568
export const CIPHERTEXT_SIZE = 32 * (DU * K + DV); // 1568
export const SEED_SIZE = 64;

// --- Keccak-f[1600] and the sponge (FIPS 202) -------------------------------------------

const MASK64 = (1n << 64n) - 1n;
const ROUND_CONSTANTS = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// Rotation offsets for lane (x, y), stored at index x + 5y.
const ROTATIONS = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
].map(BigInt);

function rotateLeft(lane, count) {
  return ((lane << count) | (lane >> (64n - count))) & MASK64;
}

function keccakF(a) {
  const c = new Array(5);
  const b = new Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotateLeft(c[(x + 1) % 5], 1n);
      for (let y = 0; y < 25; y += 5) a[x + y] ^= d;
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotateLeft(a[x + 5 * y], ROTATIONS[x + 5 * y]);
      }
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        a[x + y] = b[x + y] ^ (~b[((x + 1) % 5) + y] & MASK64 & b[((x + 2) % 5) + y]);
      }
    }
    a[0] ^= ROUND_CONSTANTS[round];
  }
}

class Sponge {
  constructor(rate, suffix) {
    this.rate = rate; // in bytes; always a multiple of 8 here
    this.suffix = suffix; // domain separation + first padding bit
    this.state = new Array(25).fill(0n);
    this.block = new Uint8Array(rate);
    this.used = 0;
    this.squeezing = false;
  }

  _absorbBlock() {
    const view = new DataView(this.block.buffer);
    for (let i = 0; i < this.rate / 8; i++) this.state[i] ^= view.getBigUint64(8 * i, true);
    keccakF(this.state);
  }

  _fillBlock() {
    const view = new DataView(this.block.buffer);
    for (let i = 0; i < this.rate / 8; i++) view.setBigUint64(8 * i, this.state[i], true);
    this.used = 0;
  }

  absorb(bytes) {
    for (let i = 0; i < bytes.length; i++) {
      this.block[this.used++] = bytes[i];
      if (this.used === this.rate) {
        this._absorbBlock();
        this.used = 0;
      }
    }
    return this;
  }

  squeeze(length) {
    if (!this.squeezing) {
      this.block.fill(0, this.used);
      this.block[this.used] = this.suffix;
      this.block[this.rate - 1] |= 0x80;
      this._absorbBlock();
      this._fillBlock();
      this.squeezing = true;
    }
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      if (this.used === this.rate) {
        keccakF(this.state);
        this._fillBlock();
      }
      out[i] = this.block[this.used++];
    }
    return out;
  }
}

export const sha3_256 = (data) => new Sponge(136, 0x06).absorb(data).squeeze(32);
export const sha3_512 = (data) => new Sponge(72, 0x06).absorb(data).squeeze(64);
export const shake128 = (data, length) => new Sponge(168, 0x1f).absorb(data).squeeze(length);
export const shake256 = (data, length) => new Sponge(136, 0x1f).absorb(data).squeeze(length);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

// --- polynomials over Z_q[X]/(X^256 + 1) ------------------------------------------------

function bitReverse7(value) {
  let reversed = 0;
  for (let bit = 0; bit < 7; bit++) reversed |= ((value >> bit) & 1) << (6 - bit);
  return reversed;
}

function power(base, exponent) {
  let result = 1;
  for (let i = 0; i < exponent; i++) result = (result * base) % Q;
  return result;
}

// 17 is a primitive 256th root of unity modulo q.
const ZETAS = Int32Array.from({ length: 128 }, (_, i) => power(17, bitReverse7(i)));
const GAMMAS = Int32Array.from({ length: 128 }, (_, i) => power(17, 2 * bitReverse7(i) + 1));

function ntt(f) {
  const out = Int32Array.from(f);
  let i = 1;
  for (let length = 128; length >= 2; length >>= 1) {
    for (let start = 0; start < 256; start += 2 * length) {
      const zeta = ZETAS[i++];
      for (let j = start; j < start + length; j++) {
        const t = (zeta * out[j + length]) % Q;
        out[j + length] = (out[j] - t + Q) % Q;
        out[j] = (out[j] + t) % Q;
      }
    }
  }
  return out;
}

function inverseNtt(f) {
  const out = Int32Array.from(f);
  let i = 127;
  for (let length = 2; length <= 128; length <<= 1) {
    for (let start = 0; start < 256; start += 2 * length) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + length; j++) {
        const t = out[j];
        out[j] = (t + out[j + length]) % Q;
        out[j + length] = (zeta * ((out[j + length] - t + Q) % Q)) % Q;
      }
    }
  }
  for (let j = 0; j < 256; j++) out[j] = (out[j] * 3303) % Q; // 3303 = 128^-1 mod q
  return out;
}

function multiplyNtts(f, g) {
  const out = new Int32Array(256);
  for (let i = 0; i < 128; i++) {
    const a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
    out[2 * i] = (a0 * b0 + ((a1 * b1) % Q) * GAMMAS[i]) % Q;
    out[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
  }
  return out;
}

function add(f, g) {
  const out = new Int32Array(256);
  for (let i = 0; i < 256; i++) out[i] = (f[i] + g[i]) % Q;
  return out;
}

function subtract(f, g) {
  const out = new Int32Array(256);
  for (let i = 0; i < 256; i++) out[i] = (f[i] - g[i] + Q) % Q;
  return out;
}

// Dot product of two vectors of polynomials in the NTT domain.
function dot(left, right) {
  let sum = new Int32Array(256);
  for (let i = 0; i < K; i++) sum = add(sum, multiplyNtts(left[i], right[i]));
  return sum;
}

// --- sampling ---------------------------------------------------------------------------

function sampleNtt(rho, j, i) {
  const xof = new Sponge(168, 0x1f).absorb(rho).absorb([j, i]);
  const out = new Int32Array(256);
  let count = 0;
  while (count < 256) {
    const block = xof.squeeze(168);
    for (let p = 0; p < 168 && count < 256; p += 3) {
      const d1 = block[p] | ((block[p + 1] & 0x0f) << 8);
      const d2 = (block[p + 1] >> 4) | (block[p + 2] << 4);
      if (d1 < Q) out[count++] = d1;
      if (d2 < Q && count < 256) out[count++] = d2;
    }
  }
  return out;
}

function expandMatrix(rho) {
  const matrix = [];
  for (let i = 0; i < K; i++) {
    matrix.push([]);
    for (let j = 0; j < K; j++) matrix[i].push(sampleNtt(rho, j, i));
  }
  return matrix;
}

// Centred binomial distribution with eta = 2 (both eta1 and eta2 for ML-KEM-1024):
// each coefficient is (two random bits added) minus (two more random bits added).
function samplePolyCbd(seed, nonce) {
  const bytes = shake256(concat(seed, [nonce]), 128);
  const out = new Int32Array(256);
  for (let k = 0; k < 128; k++) {
    for (let half = 0; half < 2; half++) {
      const bits = (bytes[k] >> (4 * half)) & 0x0f;
      const x = (bits & 1) + ((bits >> 1) & 1);
      const y = ((bits >> 2) & 1) + ((bits >> 3) & 1);
      out[2 * k + half] = (x - y + Q) % Q;
    }
  }
  return out;
}

// --- encoding ---------------------------------------------------------------------------

function byteEncode(poly, bits) {
  const out = new Uint8Array(32 * bits);
  let accumulator = 0, held = 0, position = 0;
  for (let i = 0; i < 256; i++) {
    accumulator |= poly[i] << held;
    held += bits;
    while (held >= 8) {
      out[position++] = accumulator & 0xff;
      accumulator >>>= 8;
      held -= 8;
    }
  }
  return out;
}

function byteDecode(bytes, bits) {
  const out = new Int32Array(256);
  const mask = (1 << bits) - 1;
  let accumulator = 0, held = 0, position = 0;
  for (let i = 0; i < 256; i++) {
    while (held < bits) {
      accumulator |= bytes[position++] << held;
      held += 8;
    }
    out[i] = accumulator & mask;
    if (bits === 12) out[i] %= Q;
    accumulator >>>= bits;
    held -= bits;
  }
  return out;
}

function compress(poly, bits) {
  const mask = (1 << bits) - 1;
  return poly.map((x) => Math.floor(((x << bits) + 1664) / Q) & mask);
}

function decompress(poly, bits) {
  return poly.map((y) => (y * Q + (1 << (bits - 1))) >> bits);
}

// --- K-PKE (Algorithms 13-15) -----------------------------------------------------------

function pkeKeyGen(d) {
  const g = sha3_512(concat(d, [K]));
  const rho = g.subarray(0, 32), sigma = g.subarray(32);
  const matrix = expandMatrix(rho);
  let nonce = 0;
  const s = [], e = [];
  for (let i = 0; i < K; i++) s.push(ntt(samplePolyCbd(sigma, nonce++)));
  for (let i = 0; i < K; i++) e.push(ntt(samplePolyCbd(sigma, nonce++)));
  const t = matrix.map((row, i) => add(dot(row, s), e[i]));
  return { ek: concat(...t.map((poly) => byteEncode(poly, 12)), rho), s };
}

function pkeEncrypt(ek, message, randomness) {
  const t = [];
  for (let i = 0; i < K; i++) t.push(byteDecode(ek.subarray(384 * i, 384 * (i + 1)), 12));
  const matrix = expandMatrix(ek.subarray(384 * K));
  let nonce = 0;
  const y = [], e1 = [];
  for (let i = 0; i < K; i++) y.push(ntt(samplePolyCbd(randomness, nonce++)));
  for (let i = 0; i < K; i++) e1.push(samplePolyCbd(randomness, nonce++));
  const e2 = samplePolyCbd(randomness, nonce);
  const u = [];
  for (let i = 0; i < K; i++) {
    const column = matrix.map((row) => row[i]); // the transpose
    u.push(add(inverseNtt(dot(column, y)), e1[i]));
  }
  const mu = decompress(byteDecode(message, 1), 1);
  const v = add(add(inverseNtt(dot(t, y)), e2), mu);
  return concat(
    ...u.map((poly) => byteEncode(compress(poly, DU), DU)),
    byteEncode(compress(v, DV), DV),
  );
}

function pkeDecrypt(s, ciphertext) {
  const u = [];
  const size = 32 * DU;
  for (let i = 0; i < K; i++) {
    u.push(ntt(decompress(byteDecode(ciphertext.subarray(size * i, size * (i + 1)), DU), DU)));
  }
  const v = decompress(byteDecode(ciphertext.subarray(size * K), DV), DV);
  const w = subtract(v, inverseNtt(dot(s, u)));
  return byteEncode(compress(w, 1), 1);
}

// --- ML-KEM (Algorithms 16 and 18) ------------------------------------------------------

// Make a key pair from a 64-byte seed (d || z), random unless one is given for testing.
// The secret key is an opaque object: it never needs to leave this page.
export function generateKeyPair(seed = crypto.getRandomValues(new Uint8Array(SEED_SIZE))) {
  if (seed.length !== SEED_SIZE) throw new Error('ML-KEM seed must be 64 bytes');
  const { ek, s } = pkeKeyGen(seed.subarray(0, 32));
  return { publicKey: ek, secretKey: { s, ek, h: sha3_256(ek), z: seed.slice(32) } };
}

export function decapsulate(secretKey, ciphertext) {
  if (ciphertext.length !== CIPHERTEXT_SIZE) throw new Error('wrong ML-KEM ciphertext size');
  const message = pkeDecrypt(secretKey.s, ciphertext);
  const g = sha3_512(concat(message, secretKey.h));
  const key = g.slice(0, 32), randomness = g.subarray(32);
  // Re-encrypt and compare: a ciphertext that was not honestly made for this key
  // yields an unrelated key ("implicit rejection") instead of an error to probe.
  const expected = pkeEncrypt(secretKey.ek, message, randomness);
  let difference = 0;
  for (let i = 0; i < CIPHERTEXT_SIZE; i++) difference |= expected[i] ^ ciphertext[i];
  return difference === 0 ? key : shake256(concat(secretKey.z, ciphertext), 32);
}
