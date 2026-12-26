'use strict';

const crypto = require('crypto');

const ONION_MAX_HOPS = 3;
const ONION_MAX_CELL_BYTES = 512 * 1024;
const ONION_MAX_REPLY_BYTES = 5 * 1024 * 1024;
const HASH64_RE = /^[a-f0-9]{64}$/;
const SAFE_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/;
const NODE_ID_RE = /^node-[a-f0-9]{16}$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

const ALLOWED_ONION_REQUEST_TYPES = Object.freeze(new Set([
  'GET_CHUNK',
  'GET_MANIFEST',
  'GET_DNS',
]));

function isValidBase64(str) {
  if (typeof str !== 'string') return false;
  const compact = str.trim();
  if (!compact || compact.length % 4 !== 0) return false;
  return BASE64_RE.test(compact);
}

function generateOnionKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519', {
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  return {
    publicKey: publicKey.toString('base64'),
    privateKey: privateKey.toString('base64'),
  };
}

function parseOnionPublicKey(pubKey) {
  let derBuf;
  if (Buffer.isBuffer(pubKey)) {
    derBuf = pubKey;
  } else if (isValidBase64(pubKey)) {
    derBuf = Buffer.from(pubKey.trim(), 'base64');
  } else {
    throw new Error('Invalid X25519 onion public key encoding');
  }
  const keyObj = crypto.createPublicKey({ key: derBuf, format: 'der', type: 'spki' });
  if (keyObj.asymmetricKeyType !== 'x25519') {
    throw new Error(`Expected x25519 onion public key, got ${keyObj.asymmetricKeyType}`);
  }
  return { keyObj, derBuf };
}

function parseOnionPrivateKey(privKey) {
  let derBuf;
  if (Buffer.isBuffer(privKey)) {
    derBuf = privKey;
  } else if (isValidBase64(privKey)) {
    derBuf = Buffer.from(privKey.trim(), 'base64');
  } else {
    throw new Error('Invalid X25519 onion private key encoding');
  }
  const keyObj = crypto.createPrivateKey({ key: derBuf, format: 'der', type: 'pkcs8' });
  if (keyObj.asymmetricKeyType !== 'x25519') {
    throw new Error(`Expected x25519 onion private key, got ${keyObj.asymmetricKeyType}`);
  }
  return { keyObj, derBuf };
}

function validateOnionPublicKey(pubKey) {
  try {
    parseOnionPublicKey(pubKey);
    return true;
  } catch (_err) {
    return false;
  }
}

function deriveLayerKeys(sharedSecret, ephPubDer) {
  const reqKey = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      sharedSecret,
      ephPubDer,
      Buffer.from('mi-chain-onion-v1/req', 'utf8'),
      32
    )
  );
  const resKey = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      sharedSecret,
      ephPubDer,
      Buffer.from('mi-chain-onion-v1/res', 'utf8'),
      32
    )
  );
  return { reqKey, resKey };
}

function encryptAesGcmJson(obj, keyBuf, maxBytes) {
  const plaintext = Buffer.from(JSON.stringify(obj), 'utf8');
  if (plaintext.length > maxBytes) {
    throw new Error(`Onion payload exceeds limit (${plaintext.length} > ${maxBytes})`);
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  plaintext.fill(0);
  return {
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
    data: ciphertext.toString('base64'),
  };
}

function decryptAesGcmJson(envelope, keyBuf, maxBytes) {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('Malformed onion envelope');
  }
  if (typeof envelope.iv !== 'string' || !/^[a-f0-9]{24}$/.test(envelope.iv)) {
    throw new Error('Invalid onion IV');
  }
  if (typeof envelope.authTag !== 'string' || !/^[a-f0-9]{32}$/.test(envelope.authTag)) {
    throw new Error('Invalid onion authTag');
  }
  if (!isValidBase64(envelope.data)) {
    throw new Error('Invalid onion ciphertext');
  }
  const ciphertext = Buffer.from(envelope.data, 'base64');
  if (ciphertext.length > maxBytes) {
    throw new Error(`Onion ciphertext exceeds limit (${ciphertext.length} > ${maxBytes})`);
  }
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    keyBuf,
    Buffer.from(envelope.iv, 'hex')
  );
  decipher.setAuthTag(Buffer.from(envelope.authTag, 'hex'));
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  try {
    return JSON.parse(plaintext.toString('utf8'));
  } finally {
    plaintext.fill(0);
  }
}

function validateOnionExitRequest(request) {
  if (!request || typeof request !== 'object' || Array.isArray(request)) {
    return { valid: false, reason: 'Onion exit request must be an object' };
  }
  const type = request.type;
  if (!ALLOWED_ONION_REQUEST_TYPES.has(type)) {
    return { valid: false, reason: `Forbidden onion request type: ${String(type)}` };
  }
  if (type === 'GET_CHUNK') {
    if (typeof request.hash !== 'string' || !HASH64_RE.test(request.hash)) {
      return { valid: false, reason: 'Invalid chunk hash in onion request' };
    }
    return { valid: true, sanitized: { type: 'GET_CHUNK', hash: request.hash } };
  }
  if (type === 'GET_MANIFEST') {
    if (typeof request.contentHash !== 'string' || !HASH64_RE.test(request.contentHash)) {
      return { valid: false, reason: 'Invalid contentHash in onion request' };
    }
    return { valid: true, sanitized: { type: 'GET_MANIFEST', contentHash: request.contentHash } };
  }
  if (type === 'GET_DNS') {
    if (typeof request.name !== 'string') {
      return { valid: false, reason: 'Invalid domain name in onion request' };
    }
    const norm = request.name.trim().toLowerCase();
    if (!SAFE_DOMAIN_RE.test(norm) || norm.includes('..')) {
      return { valid: false, reason: 'Unsafe domain name in onion request' };
    }
    return { valid: true, sanitized: { type: 'GET_DNS', name: norm } };
  }
  return { valid: false, reason: 'Unsupported onion request' };
}

function buildOnionPacket(pathHops, exitRequest, { maxHops = ONION_MAX_HOPS } = {}) {
  if (!Array.isArray(pathHops) || pathHops.length < 1 || pathHops.length > maxHops) {
    throw new Error(`Onion path must contain between 1 and ${maxHops} hops`);
  }
  const reqCheck = validateOnionExitRequest(exitRequest);
  if (!reqCheck.valid) {
    throw new Error(reqCheck.reason);
  }

  const seenNodeIds = new Set();
  const parsedHops = pathHops.map((hop) => {
    if (!hop || typeof hop.nodeId !== 'string' || !hop.nodeId.trim()) {
      throw new Error('Each onion hop must have a valid nodeId');
    }
    if (seenNodeIds.has(hop.nodeId)) {
      throw new Error(`Duplicate nodeId in onion path: ${hop.nodeId}`);
    }
    seenNodeIds.add(hop.nodeId);
    const { keyObj } = parseOnionPublicKey(hop.onionPublicKey);
    return { nodeId: hop.nodeId, keyObj };
  });

  const replyKeys = new Array(parsedHops.length);
  let currentCell = null;

  for (let i = parsedHops.length - 1; i >= 0; i -= 1) {
    const hop = parsedHops[i];
    const eph = crypto.generateKeyPairSync('x25519', {
      publicKeyEncoding: { type: 'spki', format: 'der' },
    });
    const sharedSecret = crypto.diffieHellman({
      privateKey: eph.privateKey,
      publicKey: hop.keyObj,
    });
    const { reqKey, resKey } = deriveLayerKeys(sharedSecret, eph.publicKey);
    sharedSecret.fill(0);

    const innerPayload =
      i === parsedHops.length - 1
        ? {
            kind: 'EXIT',
            request: reqCheck.sanitized,
            nonce: crypto.randomBytes(16).toString('hex'),
          }
        : {
            kind: 'RELAY',
            nextNodeId: parsedHops[i + 1].nodeId,
            cell: currentCell,
          };

    const encrypted = encryptAesGcmJson(innerPayload, reqKey, ONION_MAX_CELL_BYTES);
    reqKey.fill(0);

    currentCell = {
      v: 1,
      ephPub: eph.publicKey.toString('base64'),
      iv: encrypted.iv,
      authTag: encrypted.authTag,
      data: encrypted.data,
    };
    replyKeys[i] = resKey;
  }

  return {
    entryNodeId: parsedHops[0].nodeId,
    cell: currentCell,
    replyKeys,
    pathNodeIds: parsedHops.map((h) => h.nodeId),
  };
}

function peelOnionCell(cell, nodeOnionPrivateKey) {
  if (!cell || typeof cell !== 'object' || cell.v !== 1) {
    throw new Error('Unsupported or malformed onion cell');
  }
  const { keyObj: ephPubObj, derBuf: ephPubDer } = parseOnionPublicKey(cell.ephPub);
  const { keyObj: nodePrivObj } = parseOnionPrivateKey(nodeOnionPrivateKey);

  const sharedSecret = crypto.diffieHellman({
    privateKey: nodePrivObj,
    publicKey: ephPubObj,
  });
  const { reqKey, resKey } = deriveLayerKeys(sharedSecret, ephPubDer);
  sharedSecret.fill(0);

  let decoded;
  try {
    decoded = decryptAesGcmJson(cell, reqKey, ONION_MAX_CELL_BYTES);
  } catch (err) {
    resKey.fill(0);
    throw new Error(`Onion decryption failed: ${err.message}`);
  } finally {
    reqKey.fill(0);
  }

  if (decoded.kind === 'RELAY') {
    if (typeof decoded.nextNodeId !== 'string' || !NODE_ID_RE.test(decoded.nextNodeId)) {
      resKey.fill(0);
      throw new Error('Invalid nextNodeId in onion relay layer');
    }
    if (!decoded.cell || typeof decoded.cell !== 'object') {
      resKey.fill(0);
      throw new Error('Missing inner cell in onion relay layer');
    }
    return {
      kind: 'RELAY',
      nextNodeId: decoded.nextNodeId,
      cell: decoded.cell,
      replyKey: resKey,
    };
  }

  if (decoded.kind === 'EXIT') {
    const check = validateOnionExitRequest(decoded.request);
    if (!check.valid) {
      resKey.fill(0);
      throw new Error(check.reason);
    }
    return {
      kind: 'EXIT',
      request: check.sanitized,
      replyKey: resKey,
    };
  }

  resKey.fill(0);
  throw new Error(`Unknown onion layer kind: ${String(decoded.kind)}`);
}

function wrapOnionReply(payloadObj, replyKey, { isWrapped = false } = {}) {
  try {
    const body = isWrapped ? { wrapped: payloadObj } : { response: payloadObj };
    return encryptAesGcmJson(body, replyKey, ONION_MAX_REPLY_BYTES);
  } finally {
    if (Buffer.isBuffer(replyKey)) {
      replyKey.fill(0);
    }
  }
}

function unwrapOnionReply(replyEnvelope, replyKeys) {
  if (!Array.isArray(replyKeys) || replyKeys.length === 0) {
    throw new Error('replyKeys must be a non-empty array');
  }
  let current = replyEnvelope;
  try {
    for (let i = 0; i < replyKeys.length; i += 1) {
      const key = replyKeys[i];
      const decoded = decryptAesGcmJson(current, key, ONION_MAX_REPLY_BYTES);
      key.fill(0);
      if (i < replyKeys.length - 1) {
        if (!decoded || typeof decoded.wrapped !== 'object') {
          throw new Error(`Missing wrapped layer at hop ${i}`);
        }
        current = decoded.wrapped;
      } else {
        if (!decoded || decoded.response === undefined) {
          throw new Error('Missing final onion response payload');
        }
        return decoded.response;
      }
    }
  } finally {
    for (let i = 0; i < replyKeys.length; i += 1) {
      if (Buffer.isBuffer(replyKeys[i])) {
        replyKeys[i].fill(0);
      }
    }
  }
  throw new Error('Failed to unwrap onion reply');
}

function secureShuffle(items) {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

function selectOnionPath(candidates, targetNodeId = null, { maxHops = ONION_MAX_HOPS, excludeNodeIds = [] } = {}) {
  const excluded = new Set(excludeNodeIds);
  const byId = new Map();
  for (const c of candidates || []) {
    if (!c || typeof c.nodeId !== 'string' || excluded.has(c.nodeId)) continue;
    if (!validateOnionPublicKey(c.onionPublicKey)) continue;
    byId.set(c.nodeId, { nodeId: c.nodeId, onionPublicKey: c.onionPublicKey });
  }

  let exitHop = null;
  if (targetNodeId) {
    exitHop = byId.get(targetNodeId) || null;
    if (!exitHop) return [];
    byId.delete(targetNodeId);
  }

  const shuffled = secureShuffle(Array.from(byId.values()));
  if (exitHop) {
    const relayLimit = Math.max(0, maxHops - 1);
    return [...shuffled.slice(0, relayLimit), exitHop];
  }
  return shuffled.slice(0, maxHops);
}

module.exports = {
  ONION_MAX_HOPS,
  ONION_MAX_CELL_BYTES,
  ONION_MAX_REPLY_BYTES,
  ALLOWED_ONION_REQUEST_TYPES,
  generateOnionKeyPair,
  validateOnionPublicKey,
  buildOnionPacket,
  peelOnionCell,
  wrapOnionReply,
  unwrapOnionReply,
  selectOnionPath,
  validateOnionExitRequest,
};
