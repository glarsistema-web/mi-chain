'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const CURVE = 'secp256k1';

function canonicalizeValue(value, key, seen) {
  if (value === null) {
    return null;
  }

  const type = typeof value;
  if (type === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  if (type === 'boolean' || type === 'string') {
    return value;
  }
  if (type === 'undefined' || type === 'function' || type === 'symbol') {
    return undefined;
  }
  if (type === 'bigint') {
    throw new TypeError('Cannot serialize BigInt value with stableStringify');
  }

  if (seen.has(value)) {
    throw new TypeError('Converting circular structure to JSON');
  }

  seen.add(value);
  try {
    if (typeof value.toJSON === 'function') {
      return canonicalizeValue(value.toJSON(key), key, seen);
    }

    if (Array.isArray(value)) {
      const normalized = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        const item = canonicalizeValue(value[i], String(i), seen);
        normalized[i] = item === undefined ? null : item;
      }
      return normalized;
    }

    const normalized = Object.create(null);
    const keys = Object.keys(value).sort();
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      const item = canonicalizeValue(value[k], k, seen);
      if (item !== undefined) {
        normalized[k] = item;
      }
    }
    return normalized;
  } finally {
    seen.delete(value);
  }
}

function stableStringify(value) {
  const canonical = canonicalizeValue(value, '', new Set());
  return JSON.stringify(canonical);
}

function payloadToBuffer(data) {
  if (Buffer.isBuffer(data)) {
    return data;
  }
  if (typeof data === 'string') {
    return Buffer.from(data, 'utf8');
  }
  const serialized = stableStringify(data);
  return Buffer.from(serialized === undefined ? 'null' : serialized, 'utf8');
}

function hashData(data) {
  return crypto.createHash('sha256').update(payloadToBuffer(data)).digest('hex');
}

function isValidBase64(str) {
  return str.length > 0 && str.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(str);
}

function assertSecp256k1Key(keyObj, expectedType) {
  if (keyObj.type !== expectedType) {
    throw new Error(`Expected ${expectedType} key, got ${keyObj.type}`);
  }
  if (keyObj.asymmetricKeyType !== 'ec') {
    throw new Error(`Expected EC key (${CURVE}), got ${keyObj.asymmetricKeyType}`);
  }
  const curve = keyObj.asymmetricKeyDetails && keyObj.asymmetricKeyDetails.namedCurve;
  if (curve !== CURVE) {
    throw new Error(`Expected curve ${CURVE}, got ${curve || 'unknown'}`);
  }
}

function parsePublicKey(publicKey) {
  if (publicKey && typeof publicKey === 'object' && publicKey.type === 'public' && typeof publicKey.export === 'function') {
    assertSecp256k1Key(publicKey, 'public');
    return publicKey;
  }

  let keyObj;
  if (Buffer.isBuffer(publicKey)) {
    if (publicKey.length === 0) {
      throw new Error('Invalid public key: empty Buffer');
    }
    if (publicKey.includes('BEGIN ')) {
      keyObj = crypto.createPublicKey({ key: publicKey, format: 'pem' });
    } else {
      keyObj = crypto.createPublicKey({ key: publicKey, format: 'der', type: 'spki' });
    }
  } else if (typeof publicKey === 'string') {
    const trimmed = publicKey.trim();
    if (!trimmed) {
      throw new Error('Invalid public key: empty string');
    }
    if (trimmed.includes('BEGIN ')) {
      keyObj = crypto.createPublicKey({ key: trimmed, format: 'pem' });
    } else {
      const compact = trimmed.replace(/\s+/g, '');
      if (!isValidBase64(compact)) {
        throw new Error('Invalid public key: malformed base64 DER');
      }
      const der = Buffer.from(compact, 'base64');
      keyObj = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    }
  } else {
    throw new TypeError('Public key must be a base64 SPKI DER string, PEM string, or Buffer');
  }

  assertSecp256k1Key(keyObj, 'public');
  return keyObj;
}

function parsePrivateKey(privateKey) {
  if (privateKey && typeof privateKey === 'object' && privateKey.type === 'private' && typeof privateKey.export === 'function') {
    assertSecp256k1Key(privateKey, 'private');
    return privateKey;
  }

  let keyObj;
  if (Buffer.isBuffer(privateKey)) {
    if (privateKey.length === 0) {
      throw new Error('Invalid private key: empty Buffer');
    }
    if (privateKey.includes('BEGIN ')) {
      keyObj = crypto.createPrivateKey({ key: privateKey, format: 'pem' });
    } else {
      keyObj = crypto.createPrivateKey({ key: privateKey, format: 'der', type: 'pkcs8' });
    }
  } else if (typeof privateKey === 'string') {
    const trimmed = privateKey.trim();
    if (!trimmed) {
      throw new Error('Invalid private key: empty string');
    }
    if (trimmed.includes('BEGIN ')) {
      keyObj = crypto.createPrivateKey({ key: trimmed, format: 'pem' });
    } else {
      const compact = trimmed.replace(/\s+/g, '');
      if (!isValidBase64(compact)) {
        throw new Error('Invalid private key: malformed base64 DER');
      }
      const der = Buffer.from(compact, 'base64');
      keyObj = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    }
  } else {
    throw new TypeError('Private key must be a base64 PKCS#8 DER string, PEM string, or Buffer');
  }

  assertSecp256k1Key(keyObj, 'private');
  return keyObj;
}

function exportPublicKeyBase64(keyObj) {
  return keyObj.export({ type: 'spki', format: 'der' }).toString('base64');
}

function exportPrivateKeyBase64(keyObj) {
  return keyObj.export({ type: 'pkcs8', format: 'der' }).toString('base64');
}

function deriveAddress(publicKey) {
  const pubKeyObj = parsePublicKey(publicKey);
  const spkiDer = pubKeyObj.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 40);
}

function deriveNodeId(publicKey) {
  return `node-${deriveAddress(publicKey).slice(0, 16)}`;
}

function validatePublicKey(publicKey) {
  try {
    parsePublicKey(publicKey);
    return true;
  } catch {
    return false;
  }
}

function createHandshakeChallenge() {
  return crypto.randomBytes(32).toString('hex');
}

function generateKeyPair() {
  const { publicKey: spkiDer, privateKey: pkcs8Der } = crypto.generateKeyPairSync('ec', {
    namedCurve: CURVE,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });

  const publicKey = spkiDer.toString('base64');
  const privateKey = pkcs8Der.toString('base64');
  const address = deriveAddress(spkiDer);

  return { publicKey, privateKey, address };
}

function signData(privateKey, payload) {
  const privKeyObj = parsePrivateKey(privateKey);
  const buf = payloadToBuffer(payload);
  const signature = crypto.sign('sha256', buf, { key: privKeyObj, dsaEncoding: 'der' });
  return signature.toString('base64');
}

function verifySignature(publicKey, payload, signature) {
  try {
    if (!publicKey || signature === null || signature === undefined) {
      return false;
    }

    let sigBuf;
    if (Buffer.isBuffer(signature)) {
      sigBuf = signature;
    } else if (typeof signature === 'string') {
      const compact = signature.trim().replace(/\s+/g, '');
      if (!isValidBase64(compact)) {
        return false;
      }
      sigBuf = Buffer.from(compact, 'base64');
    } else {
      return false;
    }

    if (sigBuf.length === 0) {
      return false;
    }

    const pubKeyObj = parsePublicKey(publicKey);
    const buf = payloadToBuffer(payload);
    return crypto.verify('sha256', buf, { key: pubKeyObj, dsaEncoding: 'der' }, sigBuf);
  } catch {
    return false;
  }
}

function getTransactionSigningPayload(tx) {
  if (typeof tx.getSigningPayload === 'function') {
    return tx.getSigningPayload();
  }
  const copy = Object.create(null);
  const keys = Object.keys(tx);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (key !== 'signature' && key !== 'id') {
      copy[key] = tx[key];
    }
  }
  return copy;
}

class Wallet {
  constructor({ privateKey = null, publicKey = null } = {}) {
    if (!privateKey && !publicKey) {
      const keyPair = generateKeyPair();
      this.publicKey = keyPair.publicKey;
      this.privateKey = keyPair.privateKey;
      this.address = keyPair.address;
      return;
    }

    if (privateKey) {
      const privKeyObj = parsePrivateKey(privateKey);
      const derivedPubObj = crypto.createPublicKey(privKeyObj);
      const derivedPubBase64 = exportPublicKeyBase64(derivedPubObj);

      if (publicKey) {
        const providedPubObj = parsePublicKey(publicKey);
        const providedPubBase64 = exportPublicKeyBase64(providedPubObj);
        if (providedPubBase64 !== derivedPubBase64) {
          throw new Error('Provided publicKey does not match privateKey');
        }
      }

      this.privateKey = exportPrivateKeyBase64(privKeyObj);
      this.publicKey = derivedPubBase64;
      this.address = deriveAddress(derivedPubObj);
      return;
    }

    const pubKeyObj = parsePublicKey(publicKey);
    this.privateKey = null;
    this.publicKey = exportPublicKeyBase64(pubKeyObj);
    this.address = deriveAddress(pubKeyObj);
  }

  static generate() {
    return new Wallet();
  }

  static fromPrivateKey(privateKey) {
    if (!privateKey) {
      throw new Error('privateKey is required');
    }
    return new Wallet({ privateKey });
  }

  static fromJSON(json) {
    const data = typeof json === 'string' ? JSON.parse(json) : json;
    if (!data || typeof data !== 'object') {
      throw new TypeError('Wallet JSON must be an object or valid JSON string');
    }
    if (!data.privateKey && !data.publicKey) {
      throw new Error('Wallet JSON must contain privateKey or publicKey');
    }
    const wallet = new Wallet({ privateKey: data.privateKey, publicKey: data.publicKey });
    if (data.address !== undefined && data.address !== null && data.address !== wallet.address) {
      throw new Error('Wallet JSON address does not match derived publicKey address');
    }
    return wallet;
  }

  static loadFromFile(filePath) {
    if (typeof filePath !== 'string' || !filePath.trim()) {
      throw new TypeError('filePath must be a non-empty string');
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    return Wallet.fromJSON(raw);
  }

  static verifyTransaction(tx, publicKey = null) {
    try {
      if (!tx || typeof tx !== 'object') {
        return false;
      }
      const pub = publicKey || tx.publicKey;
      if (typeof pub !== 'string' || !pub.trim()) {
        return false;
      }
      if (typeof tx.from !== 'string' || deriveAddress(pub) !== tx.from) {
        return false;
      }
      const payload = getTransactionSigningPayload(tx);
      return verifySignature(pub, payload, tx.signature);
    } catch {
      return false;
    }
  }

  sign(payload) {
    if (!this.privateKey) {
      throw new Error('Cannot sign: wallet does not contain a private key');
    }
    return signData(this.privateKey, payload);
  }

  verify(payload, signature) {
    return verifySignature(this.publicKey, payload, signature);
  }

  signTransaction(tx) {
    if (!tx || typeof tx !== 'object') {
      throw new TypeError('Transaction must be an object');
    }
    if (!this.privateKey) {
      throw new Error('Cannot sign transaction: wallet does not contain a private key');
    }
    if (!tx.publicKey) {
      tx.publicKey = this.publicKey;
    } else if (exportPublicKeyBase64(parsePublicKey(tx.publicKey)) !== this.publicKey) {
      throw new Error('Transaction publicKey does not match wallet publicKey');
    }
    if (tx.from && tx.from !== this.address) {
      throw new Error('Transaction sender address does not match wallet address');
    }
    if (!tx.from) {
      tx.from = this.address;
    }
    const payload = getTransactionSigningPayload(tx);
    return this.sign(payload);
  }

  toJSON({ includePrivate = false } = {}) {
    const result = {
      address: this.address,
      publicKey: this.publicKey,
    };
    if (includePrivate) {
      result.privateKey = this.privateKey;
    }
    return result;
  }

  saveToFile(filePath) {
    if (typeof filePath !== 'string' || !filePath.trim()) {
      throw new TypeError('filePath must be a non-empty string');
    }
    const resolved = path.resolve(filePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, JSON.stringify(this.toJSON({ includePrivate: true }), null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
    return resolved;
  }
}

module.exports = {
  Wallet,
  generateKeyPair,
  deriveAddress,
  deriveNodeId,
  validatePublicKey,
  createHandshakeChallenge,
  signData,
  verifySignature,
  hashData,
  stableStringify,
  CURVE,
};
