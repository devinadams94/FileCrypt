// The browser's end of the sealed channel. The protocol, and why it exists, is
// described at the top of filecrypt/web/channel.py; this file mirrors that one.
//
// X25519, HKDF, HMAC and AES-GCM come from the browser (WebCrypto). ML-KEM-1024 comes
// from mlkem.js. Keys are created non-extractable and nothing is ever written to
// storage: a channel lives exactly as long as the page.

import { generateKeyPair, decapsulate } from './mlkem.js';

const VERSION = 'filecrypt/web/v1';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function fromBase64(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export class Channel {
  constructor(id, toServer, toClient) {
    this.id = id;
    this._toServer = toServer;
    this._toClient = toClient;
  }

  // `post(path, body)` sends JSON to the server and resolves to its JSON reply.
  static async open(post) {
    const subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error('This page needs a secure context (HTTPS or localhost).');
    let x25519;
    try {
      x25519 = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
    } catch {
      throw new Error('This browser is too old for FileCrypt: it has no X25519 support.');
    }
    const xPublic = new Uint8Array(await subtle.exportKey('raw', x25519.publicKey));
    const kem = generateKeyPair();

    const reply = await post('/api/channel', {
      x25519: toBase64(xPublic),
      ml_kem_1024: toBase64(kem.publicKey),
    });
    const xCiphertext = fromBase64(reply.x25519);
    const kemCiphertext = fromBase64(reply.ml_kem_1024);

    const serverKey = await subtle.importKey('raw', xCiphertext, { name: 'X25519' }, false, []);
    const xSecret = new Uint8Array(
      await subtle.deriveBits({ name: 'X25519', public: serverKey }, x25519.privateKey, 256),
    );
    const kemSecret = decapsulate(kem.secretKey, kemCiphertext);

    // Both secrets feed one key derivation, salted with everything that was exchanged:
    // the result is safe unless X25519 *and* ML-KEM-1024 are both broken.
    const transcript = concat(
      encoder.encode(VERSION), [0], xPublic, kem.publicKey, xCiphertext, kemCiphertext,
    );
    const salt = new Uint8Array(await subtle.digest('SHA-256', transcript));
    const material = await subtle.importKey(
      'raw', concat(xSecret, kemSecret), 'HKDF', false, ['deriveKey'],
    );
    const derive = (label, algorithm, usages) => subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode(`${VERSION}/${label}`) },
      material, algorithm, false, usages,
    );
    const aes = { name: 'AES-GCM', length: 256 };
    const toServer = await derive('client-to-server', aes, ['encrypt']);
    const toClient = await derive('server-to-client', aes, ['decrypt']);
    const confirm = await derive('confirm', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['verify']);

    // The server proves it derived the same keys. This also catches any disagreement
    // between the two ML-KEM implementations before a secret is entrusted to them.
    const proven = await subtle.verify(
      'HMAC', confirm, fromBase64(reply.confirm), encoder.encode(`server:${reply.id}`),
    );
    if (!proven) throw new Error('The server could not prove it holds the session keys.');
    return new Channel(reply.id, toServer, toClient);
  }

  _associatedData(direction, label) {
    return encoder.encode(`${VERSION}|${direction}|${this.id}|${label}`);
  }

  // Seal text for the server, as the value of the field called `label`.
  async seal(label, text) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: this._associatedData('client-to-server', label) },
      this._toServer, encoder.encode(text),
    );
    return toBase64(concat(nonce, new Uint8Array(sealed)));
  }

  // Open text the server sealed for the field called `label`.
  async open(label, sealed) {
    const blob = fromBase64(sealed);
    const opened = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: blob.subarray(0, 12),
        additionalData: this._associatedData('server-to-client', label),
      },
      this._toClient, blob.subarray(12),
    );
    return decoder.decode(opened);
  }
}
