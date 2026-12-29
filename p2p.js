'use strict';

const http = require('http');
const crypto = require('crypto');
const EventEmitter = require('events');

const {
  Wallet,
  deriveAddress,
  deriveNodeId,
  validatePublicKey,
  createHandshakeChallenge,
  verifySignature,
} = require('./wallet');
const {
  assertSafeHash,
  sanitizeFileName,
  sha256,
  validateManifest,
} = require('./storage');
const {
  hashData,
} = require('./wallet');
const {
  extractBlockHeader,
  computeMerkleProof,
  isValidVirtualName,
} = require('./blockchain');
const {
  ONION_MAX_HOPS,
  RELAY_MAX_CIPHERTEXT_BYTES,
  generateOnionKeyPair,
  validateOnionPublicKey,
  buildOnionPacket,
  peelOnionCell,
  wrapOnionReply,
  unwrapOnionReply,
  selectOnionPath,
  encryptRelayEnvelope,
  verifyRelayEnvelopeOuter,
  decryptRelayEnvelope,
} = require('./onion');

const PROTOCOL_VERSION = 'p2p-chain/1';
const WS_GUID = '258EAFA5-E914-47DA-95CA-95AB0DC5B95B';
const DEFAULT_MAX_PAYLOAD_BYTES = 5 * 1024 * 1024;
const MAX_SEEN_MESSAGES = 5000;
const MAX_KNOWN_PEERS = 200;
const MAX_KNOWN_NODE_KEYS = 2000;
const MAX_PENDING_RELAYS = 2000;
const RELAY_TTL_MS = 10000;
const DIAL_BACKOFF_MS = 15000;
const MAX_PENDING_PINGS = 20;
const MAX_SEEN_RELAY_ENVELOPES = 5000;
const MAX_RECEIVED_RELAY_MESSAGES = 200;
const MAX_RELAY_FALLBACK_CANDIDATES = 5;
const ONION_ATTESTATION_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const ONION_ATTESTATION_MAX_FUTURE_MS = 5 * 60 * 1000;
const NODE_ID_RE = /^node-[a-f0-9]{16}$/;

const OPCODES = Object.freeze({
  CONTINUATION: 0x00,
  TEXT: 0x01,
  BINARY: 0x02,
  CLOSE: 0x08,
  PING: 0x09,
  PONG: 0x0a,
});

const DEFAULT_RATE_LIMIT = Object.freeze({
  maxMessages: 120,
  maxBytes: 20 * 1024 * 1024,
  windowMs: 10000,
  maxViolations: 5,
});

const ALLOWED_MESSAGE_TYPES = Object.freeze(new Set([
  'HELLO',
  'HELLO_ACK',
  'ERROR',
  'RATE_LIMIT',
  'GET_CHAIN',
  'CHAIN',
  'GET_BLOCK',
  'BLOCK',
  'NEW_TX',
  'NEW_BLOCK',
  'NEW_MANIFEST',
  'GET_MANIFEST',
  'MANIFEST',
  'NEW_CHUNK',
  'GET_CHUNK',
  'CHUNK',
  'PEER_EXCHANGE',
  'GATEWAY_EXCHANGE',
  'ONION_CELL',
  'ONION_REPLY',
  'GET_HEADERS',
  'HEADERS',
  'RESOLVE_NAME',
  'NAME_PROOF',
  'GET_PUBLIC_NAMES',
  'PUBLIC_NAMES',
  'RELAY_SEND',
  'RELAY_ACK',
  'RELAY_DELIVER',
  'RELAY_POLL',
]));

const FORBIDDEN_PAYLOAD_KEYS = Object.freeze(new Set([
  'cmd',
  'command',
  'exec',
  'shell',
  'eval',
  'spawn',
  'script',
  'code',
  'filepath',
  'fullpath',
  'abspath',
  'directory',
  'cwd',
  'homedir',
  'home',
  'username',
  'whoami',
  'env',
  'process',
  'os',
  'osinfo',
  'systeminfo',
  'sysinfo',
  'platform',
  'arch',
  'hostname',
  'networkinterfaces',
  'interfaces',
  'localip',
  'privateip',
  'realip',
  'ipv4',
  'ipv6',
  'ipaddress',
]));

const REGION_RE = /^[a-zA-Z0-9_-]{1,16}$/;
const IPV4_STRICT_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function sanitizeRegion(region) {
  if (typeof region !== 'string') return null;
  const trimmed = region.trim();
  return REGION_RE.test(trimmed) ? trimmed : null;
}

function normalizeForbiddenKey(key) {
  return String(key).toLowerCase().replace(/[_-]/g, '');
}

function expandIPv6Groups(addr) {
  const clean = addr.split('%')[0].toLowerCase();
  const parts = clean.split('::');
  if (parts.length > 2) return null;

  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (!IPV4_STRICT_RE.test(tok) || i !== tokens.length - 1) return null;
        const oct = tok.split('.').map(Number);
        groups.push((oct[0] << 8) | oct[1], (oct[2] << 8) | oct[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        groups.push(parseInt(tok, 16));
      }
    }
    return groups;
  };

  const left = parseSide(parts[0]);
  if (!left) return null;
  if (parts.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(parts[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isPrivateOrLocalIPv4Octets(a, b) {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224 && a <= 239) return true; // 224.0.0.0/4 multicast
  if (a >= 240) return true; // 240.0.0.0/4 & 255.255.255.255
  return false;
}

function isPrivateOrLocalHost(host) {
  if (typeof host !== 'string') return true;
  let norm = host.trim().toLowerCase();
  if (!norm) return true;
  if (norm.startsWith('[') && norm.endsWith(']')) {
    norm = norm.slice(1, -1);
  }
  norm = norm.replace(/\.+$/, '');
  if (!norm) return true;

  if (
    norm === 'localhost' ||
    norm.endsWith('.localhost') ||
    norm.endsWith('.local') ||
    norm.endsWith('.internal')
  ) {
    return true;
  }

  if (norm.includes(':')) {
    const groups = expandIPv6Groups(norm);
    if (!groups) return true;
    const allZero = groups.every((g) => g === 0);
    if (allZero) return true; // ::
    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true; // ::1
    const isMappedV4 =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff;
    if (isMappedV4) {
      const a = (groups[6] >> 8) & 0xff;
      const b = groups[6] & 0xff;
      return isPrivateOrLocalIPv4Octets(a, b);
    }
    if ((groups[0] & 0xfe00) === 0xfc00) return true; // fc00::/7
    if ((groups[0] & 0xffc0) === 0xfe80) return true; // fe80::/10
    if ((groups[0] & 0xff00) === 0xff00) return true; // multicast
    return false;
  }

  if (IPV4_STRICT_RE.test(norm)) {
    const [a, b] = norm.split('.').map(Number);
    return isPrivateOrLocalIPv4Octets(a, b);
  }

  // Block disguised/non-canonical numeric IPv4 literals (e.g. 127.1, 0x7f000001, 2130706433)
  if (/^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+))*$/i.test(norm)) {
    return true;
  }

  return false;
}

function isAuthorizedPeerEndpoint(urlStr, { localMode = false } = {}) {
  if (typeof urlStr !== 'string') return false;
  const trimmed = urlStr.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return false;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_err) {
    return false;
  }

  if (parsed.protocol !== 'ws:') return false;
  if (parsed.username || parsed.password) return false;
  if (parsed.search || parsed.hash) return false;
  if (parsed.pathname !== '' && parsed.pathname !== '/') return false;
  if (!/^\d+$/.test(parsed.port)) return false;
  const port = Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;

  const rawHost = parsed.hostname;
  if (!rawHost) return false;
  const isBracketedV6 = rawHost.startsWith('[') && rawHost.endsWith(']');
  const host = isBracketedV6 ? rawHost.slice(1, -1) : rawHost;
  const isStrictV4 = IPV4_STRICT_RE.test(host);
  const isStrictV6 = isBracketedV6 && host.includes(':') && expandIPv6Groups(host) !== null;
  const isDomain = !isBracketedV6 && !host.includes(':') && /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i.test(host) && !host.includes('..');
  if (!isStrictV4 && !isStrictV6 && !isDomain) return false;

  // Reject disguised numeric/hex IPv4 literals
  if (!isStrictV4 && !isStrictV6 && /^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+))*$/i.test(host)) {
    return false;
  }

  if (!localMode && isPrivateOrLocalHost(host)) {
    return false;
  }
  return true;
}

function isAuthorizedGatewayUrl(urlStr, { localMode = false } = {}) {
  if (typeof urlStr !== 'string') return null;
  const trimmed = urlStr.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) return null;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_err) {
    return null;
  }

  if (parsed.username || parsed.password) return null;
  if (parsed.search || parsed.hash) return null;
  if (parsed.pathname !== '' && parsed.pathname !== '/') return null;

  if (parsed.port) {
    if (!/^\d+$/.test(parsed.port)) return null;
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) return null;
  const isLoopback = host === '127.0.0.1' || host === 'localhost';

  if (parsed.protocol === 'https:') {
    if (!localMode && isPrivateOrLocalHost(host)) {
      return null;
    }
  } else if (parsed.protocol === 'http:') {
    if (!(localMode && isLoopback)) {
      return null;
    }
  } else {
    return null;
  }

  // Reject disguised numeric/hex IPv4 literals
  if (!IPV4_STRICT_RE.test(host) && /^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+))*$/i.test(host)) {
    return null;
  }

  return parsed.origin;
}

function sanitizeGatewayDomain(domain, { localMode = false } = {}) {
  if (typeof domain !== 'string') return null;
  const norm = domain.trim().toLowerCase().replace(/\.+$/, '');
  if (!norm || norm.length > 253) return null;
  if (/\s|[:/?#@]/.test(norm) || norm.includes('..')) return null;
  if (!/^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/.test(norm)) return null;
  if (!localMode && isPrivateOrLocalHost(norm)) return null;
  if (!localMode && IPV4_STRICT_RE.test(norm)) return null;
  return norm;
}

function hasForbiddenKeyRecursive(value, depth = 0, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') return null;
  if (depth > 20) return 'MAX_DEPTH_EXCEEDED';
  if (seen.has(value)) return null;
  seen.add(value);

  if (Array.isArray(value)) {
    for (const item of value) {
      const found = hasForbiddenKeyRecursive(item, depth + 1, seen);
      if (found) return found;
    }
    return null;
  }

  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PAYLOAD_KEYS.has(normalizeForbiddenKey(key))) {
      return key;
    }
    const found = hasForbiddenKeyRecursive(value[key], depth + 1, seen);
    if (found) return found;
  }
  return null;
}

function validateIncomingMessageSecurity(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return { valid: false, reason: 'INVALID_MESSAGE', detail: 'Message must be a JSON object' };
  }
  if (typeof msg.type !== 'string' || !ALLOWED_MESSAGE_TYPES.has(msg.type)) {
    return { valid: false, reason: 'DISALLOWED_MESSAGE_TYPE', detail: 'Message type is not allowed' };
  }

  const payload = msg.payload === undefined ? {} : msg.payload;
  if (payload === null || typeof payload !== 'object') {
    return { valid: false, reason: 'INVALID_PAYLOAD', detail: 'Payload must be an object or array' };
  }

  const forbiddenKey = hasForbiddenKeyRecursive(payload);
  if (forbiddenKey) {
    return {
      valid: false,
      reason: 'FORBIDDEN_PAYLOAD_KEY',
      detail: 'Payload contains a disallowed key',
    };
  }

  if (msg.type === 'GET_CHUNK' || msg.type === 'CHUNK' || msg.type === 'NEW_CHUNK') {
    try {
      assertSafeHash(payload.hash, 'hash');
    } catch (_err) {
      return { valid: false, reason: 'INVALID_CHUNK_HASH', detail: 'Chunk hash must be 64 lowercase hex characters' };
    }
  }

  if (msg.type === 'GET_MANIFEST' || msg.type === 'MANIFEST' || msg.type === 'NEW_MANIFEST') {
    try {
      assertSafeHash(payload.contentHash, 'contentHash');
    } catch (_err) {
      return { valid: false, reason: 'INVALID_CONTENT_HASH', detail: 'contentHash must be 64 lowercase hex characters' };
    }
    if (msg.type === 'MANIFEST' || msg.type === 'NEW_MANIFEST') {
      if (!payload.manifest || typeof payload.manifest !== 'object') {
        return { valid: false, reason: 'INVALID_MANIFEST', detail: 'Manifest object is required' };
      }
      const fName = payload.manifest.fileName;
      if (
        typeof fName !== 'string' ||
        fName.length === 0 ||
        fName.length > 255 ||
        sanitizeFileName(fName) !== fName
      ) {
        return { valid: false, reason: 'INVALID_MANIFEST_FILENAME', detail: 'Manifest fileName is unsafe' };
      }
    }
  }

  if (msg.type === 'GET_BLOCK' && payload.hash !== undefined && payload.hash !== null) {
    try {
      assertSafeHash(payload.hash, 'hash');
    } catch (_err) {
      return { valid: false, reason: 'INVALID_BLOCK_HASH', detail: 'Block hash must be 64 lowercase hex characters' };
    }
  }

  return { valid: true, reason: null, detail: null };
}

function computeAcceptKey(secWebSocketKey) {
  return crypto
    .createHash('sha1')
    .update(String(secWebSocketKey) + WS_GUID, 'utf8')
    .digest('base64');
}

function encodeFrame(payload, { opcode = OPCODES.TEXT, fin = true, masked = false, maskKey = null } = {}) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload ?? ''), 'utf8');
  const len = data.length;

  let headerLen = 2;
  if (len > 65535) {
    headerLen = 10;
  } else if (len > 125) {
    headerLen = 4;
  }

  const maskLen = masked ? 4 : 0;
  const header = Buffer.allocUnsafe(headerLen + maskLen);
  header[0] = (fin ? 0x80 : 0x00) | (opcode & 0x0f);

  const maskBit = masked ? 0x80 : 0x00;
  if (len <= 125) {
    header[1] = maskBit | len;
  } else if (len <= 65535) {
    header[1] = maskBit | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header[1] = maskBit | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  if (!masked) {
    return Buffer.concat([header, data]);
  }

  const key = maskKey
    ? (Buffer.isBuffer(maskKey) ? maskKey : Buffer.from(maskKey))
    : crypto.randomBytes(4);
  if (key.length !== 4) {
    throw new Error('WebSocket maskKey must be exactly 4 bytes');
  }
  key.copy(header, headerLen);

  const maskedPayload = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i += 1) {
    maskedPayload[i] = data[i] ^ key[i & 3];
  }
  return Buffer.concat([header, maskedPayload]);
}

function encodeCloseFrame(code = 1000, reason = '', masked = false) {
  const reasonBuf = Buffer.from(String(reason || ''), 'utf8').subarray(0, 123);
  const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return encodeFrame(payload, { opcode: OPCODES.CLOSE, fin: true, masked });
}

function decodeFrames(buffer, { maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES, expectMasked = null } = {}) {
  const frames = [];
  let offset = 0;
  const bufLen = buffer.length;
  const maxBig = BigInt(maxPayloadBytes);

  while (offset + 2 <= bufLen) {
    const first = buffer[offset];
    const second = buffer[offset + 1];

    const fin = (first & 0x80) !== 0;
    const rsv = (first & 0x70) >> 4;
    const opcode = first & 0x0f;
    const masked = (second & 0x80) !== 0;
    let payloadLen = second & 0x7f;

    if (rsv !== 0) {
      return {
        frames,
        remaining: Buffer.alloc(0),
        error: { code: 1002, reason: 'Non-zero RSV bits not supported' },
      };
    }

    if (expectMasked === true && !masked) {
      return {
        frames,
        remaining: Buffer.alloc(0),
        error: { code: 1002, reason: 'Client frames must be masked' },
      };
    }

    if (expectMasked === false && masked) {
      return {
        frames,
        remaining: Buffer.alloc(0),
        error: { code: 1002, reason: 'Server frames must not be masked' },
      };
    }

    let headerLen = 2;
    if (payloadLen === 126) {
      if (offset + 4 > bufLen) break;
      payloadLen = buffer.readUInt16BE(offset + 2);
      headerLen = 4;
    } else if (payloadLen === 127) {
      if (offset + 10 > bufLen) break;
      const bigLen = buffer.readBigUInt64BE(offset + 2);
      if ((bigLen & 0x8000000000000000n) !== 0n) {
        return {
          frames,
          remaining: Buffer.alloc(0),
          error: { code: 1002, reason: 'Invalid 64-bit frame length MSB' },
        };
      }
      if (bigLen > maxBig) {
        return {
          frames,
          remaining: Buffer.alloc(0),
          error: { code: 1009, reason: `Payload exceeds maxPayloadBytes (${maxPayloadBytes})` },
        };
      }
      payloadLen = Number(bigLen);
      headerLen = 10;
    }

    if (payloadLen > maxPayloadBytes) {
      return {
        frames,
        remaining: Buffer.alloc(0),
        error: { code: 1009, reason: `Payload exceeds maxPayloadBytes (${maxPayloadBytes})` },
      };
    }

    const isControl = opcode >= 0x08;
    if (isControl) {
      if (!fin) {
        return {
          frames,
          remaining: Buffer.alloc(0),
          error: { code: 1002, reason: 'Fragmented control frame' },
        };
      }
      if (payloadLen > 125) {
        return {
          frames,
          remaining: Buffer.alloc(0),
          error: { code: 1002, reason: 'Control frame payload exceeds 125 bytes' },
        };
      }
    }

    const maskLen = masked ? 4 : 0;
    const totalLen = headerLen + maskLen + payloadLen;
    if (offset + totalLen > bufLen) {
      break;
    }

    const payloadStart = offset + headerLen + maskLen;
    let payload;
    if (masked) {
      const maskOffset = offset + headerLen;
      payload = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i += 1) {
        payload[i] = buffer[payloadStart + i] ^ buffer[maskOffset + (i & 3)];
      }
    } else {
      payload = Buffer.from(buffer.subarray(payloadStart, payloadStart + payloadLen));
    }

    frames.push({ fin, rsv, opcode, masked, payload });
    offset += totalLen;
  }

  return {
    frames,
    remaining: offset < bufLen ? Buffer.from(buffer.subarray(offset)) : Buffer.alloc(0),
    error: null,
  };
}

function normalizePeerUrl(target, defaultHost = '127.0.0.1') {
  const fmtHost = defaultHost.includes(':') && !defaultHost.startsWith('[') ? `[${defaultHost}]` : defaultHost;
  if (typeof target === 'number' && Number.isInteger(target) && target > 0 && target <= 65535) {
    return `ws://${fmtHost}:${target}`;
  }
  const raw = String(target || '').trim();
  if (!raw) {
    throw new Error('Invalid peer target');
  }
  if (/^\d+$/.test(raw)) {
    const port = Number(raw);
    if (port < 1 || port > 65535) throw new Error(`Invalid peer port: ${raw}`);
    return `ws://${fmtHost}:${port}`;
  }
  return raw.includes('://') ? raw : `ws://${raw}`;
}

class P2PNode extends EventEmitter {
  constructor({
    host = '127.0.0.1',
    port = 3001,
    wallet = null,
    nodeId = null,
    networkId = 'local-ipv4-testnet',
    blockchain,
    storage,
    rateLimit = {},
    maxPayloadBytes = DEFAULT_MAX_PAYLOAD_BYTES,
    logger = console,
    localMode = false,
    region = null,
    simulatedLatencyMs = 0,
    autoConnectDiscovered = true,
    maxPeers = 16,
    maxRelayTtl = 3,
    pingIntervalMs = 5000,
    peerExchangeIntervalMs = 10000,
    peerTtlMs = 60000,
    publicGatewayUrl = null,
    publicGatewayDomain = null,
    gatewayExchangeIntervalMs = 60000,
    gatewayTtlMs = 5 * 60 * 1000,
    profile = 'pc',
    operationMode = 'full',
    relayCapable = null,
    maxMailboxPerPeer = 50,
    maxMailboxBytesPerPeer = 2 * 1024 * 1024,
    maxMailboxTotalBytes = 10 * 1024 * 1024,
    mailboxTtlMs = 5 * 60 * 1000,
  } = {}) {
    super();

    if (!blockchain) {
      throw new Error('P2PNode requires a blockchain instance');
    }
    if (!storage) {
      throw new Error('P2PNode requires a storage instance');
    }
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`Invalid P2P port: ${port}`);
    }
    if (!Number.isInteger(maxPayloadBytes) || maxPayloadBytes <= 0) {
      throw new Error(`Invalid maxPayloadBytes: ${maxPayloadBytes}`);
    }

    this.host = String(host || '127.0.0.1');
    this.port = port;
    this.wallet = wallet || Wallet.generate();
    this.publicKey = this.wallet.publicKey;
    const derivedNodeId = deriveNodeId(this.publicKey);
    if (nodeId !== null && nodeId !== undefined && String(nodeId) !== derivedNodeId) {
      throw new Error(`nodeId must match deriveNodeId(publicKey) (${derivedNodeId})`);
    }
    this.nodeId = derivedNodeId;
    this.networkId = String(networkId || 'local-ipv4-testnet');
    this.blockchain = blockchain;
    this.storage = storage;
    this.maxPayloadBytes = maxPayloadBytes;
    this.logger = logger || { log() {}, warn() {}, error() {}, info() {} };

    this.localMode = Boolean(localMode);
    this.region = sanitizeRegion(region);
    this.simulatedLatencyMs =
      typeof simulatedLatencyMs === 'number' && Number.isFinite(simulatedLatencyMs) && simulatedLatencyMs >= 0
        ? Math.floor(simulatedLatencyMs)
        : 0;
    this.autoConnectDiscovered = Boolean(autoConnectDiscovered);
    this.maxPeers = Number.isInteger(maxPeers) && maxPeers > 0 ? maxPeers : 16;
    this.maxRelayTtl = Number.isInteger(maxRelayTtl) && maxRelayTtl >= 0 ? maxRelayTtl : 3;
    this.pingIntervalMs = Number.isInteger(pingIntervalMs) && pingIntervalMs > 0 ? pingIntervalMs : 5000;
    this.peerExchangeIntervalMs =
      Number.isInteger(peerExchangeIntervalMs) && peerExchangeIntervalMs > 0 ? peerExchangeIntervalMs : 10000;
    this.peerTtlMs = Number.isInteger(peerTtlMs) && peerTtlMs > 0 ? peerTtlMs : 60000;
    this.gatewayExchangeIntervalMs =
      Number.isInteger(gatewayExchangeIntervalMs) && gatewayExchangeIntervalMs > 0
        ? gatewayExchangeIntervalMs
        : 60000;
    this.gatewayTtlMs = Number.isInteger(gatewayTtlMs) && gatewayTtlMs > 0
      ? gatewayTtlMs
      : 5 * 60 * 1000;

    const normProfile = profile === undefined || profile === null ? 'pc' : String(profile).trim().toLowerCase();
    if (normProfile !== 'pc' && normProfile !== 'mobile') {
      throw new Error(`Invalid profile: expected 'pc' or 'mobile', got ${profile}`);
    }
    const normMode = operationMode === undefined || operationMode === null ? 'full' : String(operationMode).trim().toLowerCase();
    if (normMode !== 'full' && normMode !== 'light') {
      throw new Error(`Invalid operationMode: expected 'full' or 'light', got ${operationMode}`);
    }
    this.profile = normProfile;
    this.operationMode = normMode;
    this._configuredRelayCapable = relayCapable === null || relayCapable === undefined
      ? null
      : Boolean(relayCapable);
    this.relayCapable = this.operationMode === 'full'
      ? (this._configuredRelayCapable !== null ? this._configuredRelayCapable : true)
      : false;

    this.maxMailboxPerPeer = Number.isInteger(maxMailboxPerPeer) && maxMailboxPerPeer > 0 ? maxMailboxPerPeer : 50;
    this.maxMailboxBytesPerPeer = Number.isInteger(maxMailboxBytesPerPeer) && maxMailboxBytesPerPeer > 0
      ? maxMailboxBytesPerPeer
      : 2 * 1024 * 1024;
    this.maxMailboxTotalBytes = Number.isInteger(maxMailboxTotalBytes) && maxMailboxTotalBytes > 0
      ? maxMailboxTotalBytes
      : 10 * 1024 * 1024;
    this.mailboxTtlMs = Number.isInteger(mailboxTtlMs) && mailboxTtlMs > 0
      ? mailboxTtlMs
      : 5 * 60 * 1000;

    if (typeof this.storage.setMode === 'function') {
      this.storage.setMode(this.operationMode);
    }

    if (publicGatewayUrl !== null && publicGatewayUrl !== undefined && String(publicGatewayUrl).trim() !== '') {
      const normalizedGw = isAuthorizedGatewayUrl(String(publicGatewayUrl), { localMode: this.localMode });
      if (!normalizedGw) {
        throw new Error(`Unauthorized or invalid publicGatewayUrl: ${publicGatewayUrl}`);
      }
      this.publicGatewayUrl = normalizedGw;
    } else {
      this.publicGatewayUrl = null;
    }

    if (publicGatewayDomain !== null && publicGatewayDomain !== undefined && String(publicGatewayDomain).trim() !== '') {
      const normalizedDom = sanitizeGatewayDomain(String(publicGatewayDomain), { localMode: this.localMode });
      if (!normalizedDom) {
        throw new Error(`Invalid or unauthorized publicGatewayDomain: ${publicGatewayDomain}`);
      }
      this.publicGatewayDomain = normalizedDom;
    } else {
      this.publicGatewayDomain = null;
    }

    this.rateLimitConfig = {
      maxMessages: Number.isInteger(rateLimit.maxMessages) && rateLimit.maxMessages > 0
        ? rateLimit.maxMessages
        : DEFAULT_RATE_LIMIT.maxMessages,
      maxBytes: Number.isInteger(rateLimit.maxBytes) && rateLimit.maxBytes > 0
        ? rateLimit.maxBytes
        : DEFAULT_RATE_LIMIT.maxBytes,
      windowMs: Number.isInteger(rateLimit.windowMs) && rateLimit.windowMs > 0
        ? rateLimit.windowMs
        : DEFAULT_RATE_LIMIT.windowMs,
      maxViolations: Number.isInteger(rateLimit.maxViolations) && rateLimit.maxViolations > 0
        ? rateLimit.maxViolations
        : DEFAULT_RATE_LIMIT.maxViolations,
    };

    const onionKp = generateOnionKeyPair();
    this.onionPublicKey = onionKp.publicKey;
    this._onionPrivateKey = onionKp.privateKey;
    this._prevOnionPublicKey = null;
    this._prevOnionPrivateKey = null;
    this.onionKeyTimestamp = 0;
    this.onionKeySignature = null;
    this._signOnionKeyAttestation();

    this.server = null;
    this.running = false;
    this.peers = new Map();
    this.knownNodeKeys = new Map();
    this.knownPeers = new Map();
    this.knownGateways = new Map();
    this.dialBackoff = new Map();
    this.pendingRelays = new Map();
    this.pendingOnionRelays = new Map();
    this.pendingOnionWaiters = new Map();
    this.pendingChunkWaiters = new Map();
    this.pendingManifestWaiters = new Map();
    this.pendingNameWaiters = new Map();
    this.pendingRelayAckWaiters = new Map();
    this.pendingRelayResponseWaiters = new Map();
    this.relayMailbox = new Map();
    this._relayMailboxBytes = 0;
    this.seenRelayEnvelopeIds = new Map();
    this.receivedRelayMessages = [];
    this.rateLimits = new Map();
    this.seenMessages = new Map();
    this.activeTimers = new Set();
    this.peerExchangeTimer = null;
    this.gatewayExchangeTimer = null;
    this.nextPeerSeq = 1;

    this.stats = {
      messagesReceived: 0,
      messagesSent: 0,
      bytesReceived: 0,
      bytesSent: 0,
      rateLimitedCount: 0,
      invalidMessages: 0,
      securityBlockedCount: 0,
      rejectedPeerAddresses: 0,
      relayedMessages: 0,
      chunkVerificationFailures: 0,
      onionCircuitsBuilt: 0,
      onionRelayed: 0,
      onionServed: 0,
      onionRejected: 0,
      relayForwarded: 0,
      relayQueued: 0,
      relayDelivered: 0,
      relayRejected: 0,
      relayDroppedReplays: 0,
    };
  }

  _trackTimeout(fn, delayMs) {
    const t = setTimeout(() => {
      this.activeTimers.delete(t);
      if (this.running) {
        fn();
      }
    }, delayMs);
    t.unref();
    this.activeTimers.add(t);
    return t;
  }

  _clearAllTimers() {
    if (this.peerExchangeTimer) {
      clearInterval(this.peerExchangeTimer);
      this.peerExchangeTimer = null;
    }
    if (this.gatewayExchangeTimer) {
      clearInterval(this.gatewayExchangeTimer);
      this.gatewayExchangeTimer = null;
    }
    for (const t of this.activeTimers) {
      clearTimeout(t);
      clearInterval(t);
    }
    this.activeTimers.clear();
  }

  _markSeen(msgId) {
    if (!msgId || typeof msgId !== 'string') return false;
    if (this.seenMessages.has(msgId)) return true;
    this.seenMessages.set(msgId, Date.now());
    if (this.seenMessages.size > MAX_SEEN_MESSAGES) {
      const oldest = this.seenMessages.keys().next().value;
      if (oldest !== undefined) this.seenMessages.delete(oldest);
    }
    return false;
  }

  _getGenesisHash() {
    if (this.blockchain && Array.isArray(this.blockchain.chain) && this.blockchain.chain[0]) {
      return this.blockchain.chain[0].hash;
    }
    return '';
  }

  _getChainHeight() {
    const latest = this.blockchain.getLatestBlock();
    const blockHeight = latest ? latest.index : 0;
    const headerHeight = typeof this.blockchain.getHeaderHeight === 'function'
      ? this.blockchain.getHeaderHeight()
      : 0;
    return Math.max(blockHeight, headerHeight);
  }

  _getHeaderHeight() {
    if (typeof this.blockchain.getHeaderHeight === 'function') {
      return this.blockchain.getHeaderHeight();
    }
    return this._getChainHeight();
  }

  _signOnionKeyAttestation() {
    const now = Date.now();
    this.onionKeyTimestamp = now > this.onionKeyTimestamp ? now : this.onionKeyTimestamp + 1;
    const attestation = {
      type: 'ONION_KEY_ATTESTATION',
      nodeId: this.nodeId,
      publicKey: this.publicKey,
      onionPublicKey: this.onionPublicKey,
      timestamp: this.onionKeyTimestamp,
    };
    this.onionKeySignature = this.wallet.sign(attestation);
    return {
      onionKeyTimestamp: this.onionKeyTimestamp,
      onionKeySignature: this.onionKeySignature,
    };
  }

  _verifyOnionKeyAttestation(entry, now = Date.now()) {
    if (!entry || typeof entry !== 'object') return false;
    if (!validateOnionPublicKey(entry.onionPublicKey)) return false;
    if (
      typeof entry.onionKeyTimestamp !== 'number' ||
      !Number.isFinite(entry.onionKeyTimestamp) ||
      entry.onionKeyTimestamp <= 0
    ) {
      return false;
    }
    if (entry.onionKeyTimestamp > now + ONION_ATTESTATION_MAX_FUTURE_MS) {
      return false;
    }
    if (now - entry.onionKeyTimestamp > ONION_ATTESTATION_MAX_AGE_MS) {
      return false;
    }
    if (typeof entry.onionKeySignature !== 'string' || entry.onionKeySignature.length === 0) {
      return false;
    }
    const attestation = {
      type: 'ONION_KEY_ATTESTATION',
      nodeId: entry.nodeId,
      publicKey: entry.publicKey,
      onionPublicKey: entry.onionPublicKey,
      timestamp: entry.onionKeyTimestamp,
    };
    return verifySignature(entry.publicKey, attestation, entry.onionKeySignature);
  }

  setOperationMode(mode) {
    const normMode = typeof mode === 'string' ? mode.trim().toLowerCase() : '';
    if (normMode !== 'full' && normMode !== 'light') {
      throw new Error(`Invalid operationMode: expected 'full' or 'light', got ${mode}`);
    }
    this.operationMode = normMode;
    this.relayCapable = normMode === 'full'
      ? (this._configuredRelayCapable !== null ? this._configuredRelayCapable : true)
      : false;
    if (this.storage && typeof this.storage.setMode === 'function') {
      this.storage.setMode(normMode);
    }
    this.emit('mode:changed', {
      mode: this.operationMode,
      operationMode: this.operationMode,
      relayCapable: this.relayCapable,
    });
    if (this.running) {
      this._sendPeerExchange();
    }
    return { operationMode: this.operationMode, relayCapable: this.relayCapable };
  }

  _getLocalAdvertisableEndpoint() {
    if (!this.port || this.port <= 0) return null;
    if (!this.localMode && isPrivateOrLocalHost(this.host)) return null;
    if (this.host === '::' || this.host === '0.0.0.0') return null;
    const fmtHost = this.host.includes(':') && !this.host.startsWith('[') ? `[${this.host}]` : this.host;
    const candidate = `ws://${fmtHost}:${this.port}`;
    return isAuthorizedPeerEndpoint(candidate, { localMode: this.localMode }) ? candidate : null;
  }

  rotateOnionKey() {
    const nextKp = generateOnionKeyPair();
    this._prevOnionPublicKey = this.onionPublicKey;
    this._prevOnionPrivateKey = this._onionPrivateKey;
    this.onionPublicKey = nextKp.publicKey;
    this._onionPrivateKey = nextKp.privateKey;
    this._signOnionKeyAttestation();
    if (this.running) {
      this._sendPeerExchange();
    }
    return this.onionPublicKey;
  }

  _getHandshakePayload() {
    const challenge = createHandshakeChallenge();
    const minBlockIntervalMs = Number.isInteger(this.blockchain.minBlockIntervalMs)
      ? this.blockchain.minBlockIntervalMs
      : 0;
    const signingObj = {
      protocol: PROTOCOL_VERSION,
      nodeId: this.nodeId,
      networkId: this.networkId,
      genesisHash: this._getGenesisHash(),
      difficulty: this.blockchain.difficulty,
      minBlockIntervalMs,
      onionPublicKey: this.onionPublicKey,
      challenge,
    };
    const signature = this.wallet.sign(signingObj);
    const endpoint = this._getLocalAdvertisableEndpoint();
    const payload = {
      protocol: PROTOCOL_VERSION,
      nodeId: this.nodeId,
      publicKey: this.publicKey,
      onionPublicKey: this.onionPublicKey,
      onionKeyTimestamp: this.onionKeyTimestamp,
      onionKeySignature: this.onionKeySignature,
      mode: this.operationMode,
      profile: this.profile,
      relayCapable: this.relayCapable,
      natBehind: !endpoint,
      challenge,
      signature,
      networkId: this.networkId,
      chainHeight: this._getChainHeight(),
      genesisHash: signingObj.genesisHash,
      difficulty: this.blockchain.difficulty,
      minBlockIntervalMs,
      region: this.region,
    };
    if (endpoint) {
      payload.endpoint = endpoint;
    }
    return payload;
  }

  _peerSummary(peer) {
    return {
      id: peer.id,
      nodeId: peer.nodeId,
      publicKey: peer.publicKey,
      region: peer.region,
      mode: peer.operationMode,
      operationMode: peer.operationMode,
      profile: peer.profile,
      relayCapable: peer.relayCapable,
      natBehind: peer.natBehind,
      viaRelayNodeIds: Array.isArray(peer.viaRelayNodeIds) ? [...peer.viaRelayNodeIds] : [],
      direction: peer.isClient ? 'outbound' : 'inbound',
      handshaked: peer.handshaked,
      chainHeight: peer.remoteChainHeight,
      rttMs: peer.rttMs !== null ? Number(peer.rttMs.toFixed(3)) : null,
      lastRttMs: peer.lastRttMs !== null ? Number(peer.lastRttMs.toFixed(3)) : null,
      minRttMs: peer.minRttMs !== null ? Number(peer.minRttMs.toFixed(3)) : null,
      pingCount: peer.pingCount,
      connectedAt: peer.connectedAt,
      violations: peer.violations,
    };
  }

  _recordKnownNodeKey(nodeId, publicKey) {
    if (this.knownNodeKeys.has(nodeId)) {
      return this.knownNodeKeys.get(nodeId) === publicKey;
    }
    if (this.knownNodeKeys.size >= MAX_KNOWN_NODE_KEYS) {
      const oldest = this.knownNodeKeys.keys().next().value;
      if (oldest !== undefined) this.knownNodeKeys.delete(oldest);
    }
    this.knownNodeKeys.set(nodeId, publicKey);
    return true;
  }

  _pruneKnownPeers(now = Date.now()) {
    const cutoff = now - this.peerTtlMs;
    for (const [nId, entry] of this.knownPeers.entries()) {
      if (entry.lastSeen < cutoff) {
        this.knownPeers.delete(nId);
      }
    }
    while (this.knownPeers.size > MAX_KNOWN_PEERS) {
      let oldestKey = null;
      let oldestTs = Infinity;
      for (const [k, v] of this.knownPeers.entries()) {
        if (v.lastSeen < oldestTs) {
          oldestTs = v.lastSeen;
          oldestKey = k;
        }
      }
      if (oldestKey === null) break;
      this.knownPeers.delete(oldestKey);
    }
  }

  _prunePendingRelays(now = Date.now()) {
    const cutoff = now - RELAY_TTL_MS;
    for (const [reqId, entry] of this.pendingRelays.entries()) {
      if (entry.createdAt < cutoff) {
        this.pendingRelays.delete(reqId);
      }
    }
    while (this.pendingRelays.size > MAX_PENDING_RELAYS) {
      const oldest = this.pendingRelays.keys().next().value;
      if (oldest === undefined) break;
      this.pendingRelays.delete(oldest);
    }
  }

  _recordRelay(requestId, entry) {
    if (typeof requestId !== 'string' || !requestId) return;
    const now = Date.now();
    this._prunePendingRelays(now);
    this.pendingRelays.set(requestId, { ...entry, createdAt: now });
  }

  _takeRelay(requestId) {
    if (typeof requestId !== 'string' || !requestId) return null;
    const entry = this.pendingRelays.get(requestId);
    if (!entry) return null;
    this.pendingRelays.delete(requestId);
    if (Date.now() - entry.createdAt > RELAY_TTL_MS) return null;
    return entry;
  }

  _sanitizeViaRelayNodeIds(rawIds, subjectNodeId = null) {
    if (!Array.isArray(rawIds)) return [];
    const seen = new Set();
    const out = [];
    for (const id of rawIds) {
      if (typeof id !== 'string') continue;
      const trimmed = id.trim();
      if (!NODE_ID_RE.test(trimmed)) continue;
      if (trimmed === this.nodeId || (subjectNodeId && trimmed === subjectNodeId)) continue;
      if (seen.has(trimmed)) continue;
      seen.add(trimmed);
      out.push(trimmed);
      if (out.length >= 10) break;
    }
    return out;
  }

  _upsertKnownPeer(entry, { allowDirectHandshakeKey = false } = {}) {
    if (!entry || typeof entry.nodeId !== 'string' || entry.nodeId === this.nodeId) return false;
    if (!validatePublicKey(entry.publicKey)) return false;
    if (entry.nodeId !== deriveNodeId(entry.publicKey)) {
      this.stats.securityBlockedCount += 1;
      return false;
    }
    if (!this._recordKnownNodeKey(entry.nodeId, entry.publicKey)) {
      this.stats.securityBlockedCount += 1;
      return false;
    }

    const now = Date.now();
    const existing = this.knownPeers.get(entry.nodeId);

    let acceptedOnionPublicKey = existing ? existing.onionPublicKey : null;
    let acceptedOnionTimestamp = existing ? (existing.onionKeyTimestamp || 0) : 0;
    let acceptedOnionSignature = existing ? (existing.onionKeySignature || null) : null;

    if (entry.onionPublicKey !== null && entry.onionPublicKey !== undefined) {
      if (!validateOnionPublicKey(entry.onionPublicKey)) {
        this.stats.securityBlockedCount += 1;
        this.emit('peer:security_blocked', { nodeId: entry.nodeId, reason: 'INVALID_ONION_KEY' });
        return false;
      }

      const hasAttestation =
        typeof entry.onionKeyTimestamp === 'number' ||
        typeof entry.onionKeySignature === 'string';

      if (hasAttestation) {
        if (!this._verifyOnionKeyAttestation(entry, now)) {
          this.stats.securityBlockedCount += 1;
          this.emit('peer:security_blocked', { nodeId: entry.nodeId, reason: 'INVALID_ONION_KEY_ATTESTATION' });
          return false;
        }
        if (existing && existing.onionKeyTimestamp) {
          if (entry.onionKeyTimestamp < existing.onionKeyTimestamp) {
            this.stats.securityBlockedCount += 1;
            this.emit('peer:security_blocked', { nodeId: entry.nodeId, reason: 'STALE_ONION_KEY_ATTESTATION' });
            return false;
          }
          if (
            entry.onionKeyTimestamp === existing.onionKeyTimestamp &&
            existing.onionPublicKey &&
            entry.onionPublicKey !== existing.onionPublicKey
          ) {
            this.stats.securityBlockedCount += 1;
            this.emit('peer:security_blocked', { nodeId: entry.nodeId, reason: 'EQUIVOCATING_ONION_KEY' });
            return false;
          }
        }
        acceptedOnionPublicKey = entry.onionPublicKey;
        acceptedOnionTimestamp = entry.onionKeyTimestamp;
        acceptedOnionSignature = entry.onionKeySignature;
      } else if (allowDirectHandshakeKey) {
        acceptedOnionPublicKey = entry.onionPublicKey;
      } else {
        this.stats.securityBlockedCount += 1;
        this.emit('peer:security_blocked', { nodeId: entry.nodeId, reason: 'UNSIGNED_ONION_KEY' });
        return false;
      }
    }

    let endpoint = null;
    if (typeof entry.endpoint === 'string' && entry.endpoint.trim()) {
      if (isAuthorizedPeerEndpoint(entry.endpoint, { localMode: this.localMode })) {
        endpoint = entry.endpoint.trim();
      } else {
        this.stats.rejectedPeerAddresses += 1;
      }
    }

    const incomingMode = entry.mode === 'light' || entry.mode === 'full'
      ? entry.mode
      : (entry.operationMode === 'light' || entry.operationMode === 'full' ? entry.operationMode : null);
    const mode = incomingMode || (existing ? existing.mode : 'full');
    const profile = entry.profile === 'mobile' || entry.profile === 'pc'
      ? entry.profile
      : (existing ? existing.profile : 'pc');
    const relayCapable = mode === 'light'
      ? false
      : (typeof entry.relayCapable === 'boolean'
          ? entry.relayCapable
          : (existing && typeof existing.relayCapable === 'boolean' ? existing.relayCapable : true));
    const finalEndpoint = endpoint || (existing ? existing.endpoint : null);
    const natBehind = typeof entry.natBehind === 'boolean'
      ? entry.natBehind
      : (existing && typeof existing.natBehind === 'boolean' ? existing.natBehind : !finalEndpoint);

    const incomingRelays = this._sanitizeViaRelayNodeIds(entry.viaRelayNodeIds, entry.nodeId);
    const mergedRelays = this._sanitizeViaRelayNodeIds(
      [...incomingRelays, ...(existing && Array.isArray(existing.viaRelayNodeIds) ? existing.viaRelayNodeIds : [])],
      entry.nodeId
    );

    const updated = {
      nodeId: entry.nodeId,
      publicKey: entry.publicKey,
      onionPublicKey: acceptedOnionPublicKey,
      onionKeyTimestamp: acceptedOnionTimestamp,
      onionKeySignature: acceptedOnionSignature,
      mode,
      operationMode: mode,
      profile,
      relayCapable,
      natBehind,
      viaRelayNodeIds: mergedRelays,
      chainHeight: Number.isInteger(entry.chainHeight) ? entry.chainHeight : (existing ? existing.chainHeight : 0),
      region: sanitizeRegion(entry.region) || (existing ? existing.region : null),
      rttMs: typeof entry.rttMs === 'number' && Number.isFinite(entry.rttMs) && entry.rttMs >= 0
        ? Number(entry.rttMs.toFixed(3))
        : (existing ? existing.rttMs : null),
      lastSeen: Math.min(now, typeof entry.lastSeen === 'number' && Number.isFinite(entry.lastSeen) ? entry.lastSeen : now),
      endpoint: finalEndpoint,
    };
    this.knownPeers.set(entry.nodeId, updated);
    this._pruneKnownPeers(now);

    if (!existing) {
      this.emit('peer:discovered', { ...updated });
    }
    return true;
  }

  _isConnectedToNodeId(nodeId) {
    for (const p of this.peers.values()) {
      if (!p.closed && p.nodeId === nodeId) return true;
    }
    return false;
  }

  _isConnectedToEndpoint(endpoint) {
    let parsed;
    try {
      parsed = new URL(endpoint);
    } catch (_err) {
      return false;
    }
    const targetPort = Number(parsed.port);
    const targetHost = parsed.hostname;
    for (const p of this.peers.values()) {
      if (p.closed) continue;
      if (p.endpoint === endpoint) return true;
      if (p.remoteAddress === targetHost && (p.remotePort === targetPort || p.listenPort === targetPort)) {
        return true;
      }
    }
    return false;
  }

  _buildPeerExchangePayload(ttl = this.maxRelayTtl, hops = [this.nodeId]) {
    const now = Date.now();
    this._pruneKnownPeers(now);
    const list = [];
    const seenIds = new Set([this.nodeId]);
    const selfIsRelay = this.operationMode === 'full' && this.relayCapable;

    const selfEp = this._getLocalAdvertisableEndpoint();
    const selfEntry = {
      nodeId: this.nodeId,
      publicKey: this.publicKey,
      onionPublicKey: this.onionPublicKey,
      onionKeyTimestamp: this.onionKeyTimestamp,
      onionKeySignature: this.onionKeySignature,
      mode: this.operationMode,
      profile: this.profile,
      relayCapable: this.relayCapable,
      natBehind: !selfEp,
      viaRelayNodeIds: [],
      chainHeight: this._getChainHeight(),
      region: this.region,
      rttMs: 0,
      lastSeen: now,
    };
    if (selfEp) selfEntry.endpoint = selfEp;
    list.push(selfEntry);

    for (const p of this.peers.values()) {
      if (p.closed || !p.handshaked || !p.nodeId || seenIds.has(p.nodeId)) continue;
      seenIds.add(p.nodeId);
      const validEp = p.endpoint && isAuthorizedPeerEndpoint(p.endpoint, { localMode: this.localMode })
        ? p.endpoint
        : null;
      const kp = this.knownPeers.get(p.nodeId);
      const rawRelays = [
        ...(selfIsRelay ? [this.nodeId] : []),
        ...(Array.isArray(p.viaRelayNodeIds) ? p.viaRelayNodeIds : []),
        ...(kp && Array.isArray(kp.viaRelayNodeIds) ? kp.viaRelayNodeIds : []),
      ];
      const viaRelayNodeIds = [];
      const relaySeen = new Set();
      for (const rId of rawRelays) {
        if (typeof rId === 'string' && NODE_ID_RE.test(rId) && rId !== p.nodeId && !relaySeen.has(rId)) {
          relaySeen.add(rId);
          viaRelayNodeIds.push(rId);
          if (viaRelayNodeIds.length >= 10) break;
        }
      }
      const item = {
        nodeId: p.nodeId,
        publicKey: p.publicKey,
        onionPublicKey: p.onionPublicKey || null,
        onionKeyTimestamp: p.onionKeyTimestamp || (kp ? kp.onionKeyTimestamp : 0),
        onionKeySignature: p.onionKeySignature || (kp ? kp.onionKeySignature : null),
        mode: p.operationMode || 'full',
        profile: p.profile || 'pc',
        relayCapable: p.operationMode === 'light' ? false : Boolean(p.relayCapable),
        natBehind: typeof p.natBehind === 'boolean' ? p.natBehind : !validEp,
        viaRelayNodeIds,
        chainHeight: p.remoteChainHeight,
        region: p.region,
        rttMs: p.rttMs !== null ? Number(p.rttMs.toFixed(3)) : null,
        lastSeen: p.lastPongAt || p.connectedAt,
      };
      if (validEp) {
        item.endpoint = validEp;
      }
      list.push(item);
      if (list.length >= 50) break;
    }

    if (list.length < 50) {
      for (const kp of this.knownPeers.values()) {
        if (seenIds.has(kp.nodeId)) continue;
        seenIds.add(kp.nodeId);
        const item = {
          nodeId: kp.nodeId,
          publicKey: kp.publicKey,
          onionPublicKey: kp.onionPublicKey || null,
          onionKeyTimestamp: kp.onionKeyTimestamp || 0,
          onionKeySignature: kp.onionKeySignature || null,
          mode: kp.mode || 'full',
          profile: kp.profile || 'pc',
          relayCapable: kp.mode === 'light' ? false : Boolean(kp.relayCapable),
          natBehind: typeof kp.natBehind === 'boolean' ? kp.natBehind : !kp.endpoint,
          viaRelayNodeIds: Array.isArray(kp.viaRelayNodeIds) ? [...kp.viaRelayNodeIds] : [],
          chainHeight: kp.chainHeight,
          region: kp.region,
          rttMs: kp.rttMs,
          lastSeen: kp.lastSeen,
        };
        if (kp.endpoint && isAuthorizedPeerEndpoint(kp.endpoint, { localMode: this.localMode })) {
          item.endpoint = kp.endpoint;
        }
        list.push(item);
        if (list.length >= 50) break;
      }
    }

    return { peers: list, ttl, hops };
  }

  _sendPeerExchange(peer = null) {
    const payload = this._buildPeerExchangePayload(this.maxRelayTtl, [this.nodeId]);
    if (peer) {
      if (!peer.closed && peer.handshaked) {
        this.sendToPeer(peer, 'PEER_EXCHANGE', payload);
      }
      return;
    }
    this.broadcast('PEER_EXCHANGE', payload);
  }

  _sendPing(peer) {
    if (!peer || peer.closed || peer.closing || !peer.socket || peer.socket.destroyed) return false;
    const token = crypto.randomBytes(8);
    const tokenHex = token.toString('hex');
    if (peer.pendingPings.size >= MAX_PENDING_PINGS) {
      const oldest = peer.pendingPings.keys().next().value;
      if (oldest !== undefined) peer.pendingPings.delete(oldest);
    }
    peer.pendingPings.set(tokenHex, process.hrtime.bigint());
    return this._sendRawFrame(peer, token, OPCODES.PING);
  }

  _startPeerPingTimer(peer) {
    if (peer.pingTimer) return;
    this._sendPing(peer);
    peer.pingTimer = setInterval(() => {
      if (!this.running || peer.closed || peer.closing) {
        clearInterval(peer.pingTimer);
        peer.pingTimer = null;
        return;
      }
      this._sendPing(peer);
    }, this.pingIntervalMs);
    peer.pingTimer.unref();
    this.activeTimers.add(peer.pingTimer);
  }

  _sendResponseWithLatency(peer, type, payload, msgId = null) {
    if (this.simulatedLatencyMs > 0) {
      this._trackTimeout(() => {
        if (!peer.closed && !peer.closing) {
          this.sendToPeer(peer, type, payload, msgId);
        }
      }, this.simulatedLatencyMs);
      return true;
    }
    return this.sendToPeer(peer, type, payload, msgId);
  }

  async start() {
    if (this.running) {
      return { host: this.host, port: this.port, nodeId: this.nodeId };
    }

    this.server = http.createServer((req, res) => {
      res.writeHead(426, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'WebSocket upgrade required', protocol: PROTOCOL_VERSION }));
    });

    this.server.on('upgrade', (req, socket, head) => {
      this._handleUpgrade(req, socket, head);
    });

    this.server.on('clientError', (_err, socket) => {
      if (socket && !socket.destroyed) {
        socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      }
    });

    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        this.server.removeListener('error', onError);
        const addr = this.server.address();
        if (addr && typeof addr === 'object') {
          this.port = addr.port;
        }
        this.running = true;
        resolve();
      };
      this.server.once('error', onError);
      this.server.once('listening', onListening);
      this.server.listen({ port: this.port, host: this.host, ipv6Only: false });
    });

    this.server.on('error', (err) => {
      this.emit('error', err);
    });

    this.peerExchangeTimer = setInterval(() => {
      if (!this.running) return;
      this._pruneKnownPeers();
      this._prunePendingRelays();
      if (this.getPeers().some((p) => p.handshaked)) {
        this._sendPeerExchange();
      }
    }, this.peerExchangeIntervalMs);
    this.peerExchangeTimer.unref();

    this.gatewayExchangeTimer = setInterval(() => {
      if (!this.running) return;
      this._pruneKnownGateways();
      if (this.getPeers().some((p) => p.handshaked) && (this.publicGatewayUrl || this.knownGateways.size > 0)) {
        this._sendGatewayExchange();
      }
    }, this.gatewayExchangeIntervalMs);
    this.gatewayExchangeTimer.unref();

    this.emit('listening', { host: this.host, port: this.port, nodeId: this.nodeId });
    return { host: this.host, port: this.port, nodeId: this.nodeId };
  }

  async stop() {
    this.running = false;
    this._clearAllTimers();

    for (const waiter of this.pendingChunkWaiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('Node shutting down'));
    }
    this.pendingChunkWaiters.clear();

    for (const waiter of this.pendingManifestWaiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('Node shutting down'));
    }
    this.pendingManifestWaiters.clear();

    for (const waiter of this.pendingNameWaiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('Node shutting down'));
    }
    this.pendingNameWaiters.clear();

    for (const waiter of this.pendingRelayAckWaiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('Node shutting down'));
    }
    this.pendingRelayAckWaiters.clear();

    for (const waiter of this.pendingRelayResponseWaiters.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error('Node shutting down'));
    }
    this.pendingRelayResponseWaiters.clear();

    for (const waiter of this.pendingOnionWaiters.values()) {
      clearTimeout(waiter.timer);
      for (const k of waiter.replyKeys) {
        if (Buffer.isBuffer(k)) k.fill(0);
      }
      waiter.reject(new Error('Node shutting down'));
    }
    this.pendingOnionWaiters.clear();

    for (const relay of this.pendingOnionRelays.values()) {
      if (Buffer.isBuffer(relay.replyKey)) relay.replyKey.fill(0);
    }
    this.pendingOnionRelays.clear();

    this.pendingRelays.clear();

    const peers = Array.from(this.peers.values());
    for (const peer of peers) {
      this._closePeer(peer, 1001, 'Node shutting down', true);
    }
    this.peers.clear();

    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise((resolve) => {
        const timer = setTimeout(() => resolve(), 2000);
        timer.unref();
        srv.close(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  _handleUpgrade(req, socket, head) {
    socket.on('error', () => {
      // Prevent unhandled socket errors from crashing the process
    });

    const upgrade = String(req.headers.upgrade || '').toLowerCase();
    const connection = String(req.headers.connection || '').toLowerCase();
    const version = String(req.headers['sec-websocket-version'] || '');
    const key = req.headers['sec-websocket-key'];

    if (
      upgrade !== 'websocket' ||
      !connection.includes('upgrade') ||
      version !== '13' ||
      typeof key !== 'string' ||
      key.trim().length === 0
    ) {
      if (!socket.destroyed) {
        socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        socket.destroy();
      }
      return;
    }

    const accept = computeAcceptKey(key.trim());
    const responseHeaders = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '\r\n',
    ].join('\r\n');

    socket.setNoDelay(true);
    socket.write(responseHeaders);

    const peer = this._createPeer(socket, {
      isClient: false,
      remoteAddress: socket.remoteAddress || '127.0.0.1',
      remotePort: socket.remotePort || 0,
    });

    this.sendToPeer(peer, 'HELLO', this._getHandshakePayload());

    if (head && head.length > 0) {
      this._onSocketData(peer, head);
    }
  }

  _createPeer(socket, { isClient, remoteAddress, remotePort, endpoint = null }) {
    const id = `peer-${this.nextPeerSeq++}`;
    const addr = String(remoteAddress || '127.0.0.1').replace(/^::ffff:/, '');
    const peer = {
      id,
      socket,
      isClient: Boolean(isClient),
      remoteAddress: addr,
      remotePort: Number(remotePort) || 0,
      listenPort: null,
      endpoint,
      nodeId: null,
      publicKey: null,
      onionPublicKey: null,
      onionKeyTimestamp: 0,
      onionKeySignature: null,
      operationMode: 'full',
      profile: 'pc',
      relayCapable: true,
      natBehind: false,
      viaRelayNodeIds: [],
      _pendingHeaderBuffer: null,
      _retryingFullHeaders: false,
      _fullHeaderRequestId: null,
      region: null,
      protocol: null,
      networkId: null,
      genesisHash: null,
      difficulty: null,
      remoteChainHeight: 0,
      handshaked: false,
      receivedHello: false,
      closed: false,
      closing: false,
      violations: 0,
      rateLimitKey: `${addr}:${Number(remotePort) || 0}`,
      connectedAt: Date.now(),
      lastPongAt: null,
      rttMs: null,
      lastRttMs: null,
      minRttMs: null,
      pingCount: 0,
      pendingPings: new Map(),
      pingTimer: null,
      buffer: Buffer.alloc(0),
      fragmentOpcode: null,
      fragmentBuffers: [],
      fragmentBytes: 0,
      handshakeWaiter: null,
    };

    this.peers.set(id, peer);

    socket.on('data', (chunk) => {
      this._onSocketData(peer, chunk);
    });

    socket.on('error', () => {
      this.emit('peer:error', { peerId: peer.id, nodeId: peer.nodeId, error: 'Socket error' });
      this._cleanupPeer(peer, 1006, 'Socket error');
    });

    socket.on('close', () => {
      this._cleanupPeer(peer, 1000, 'Socket closed');
    });

    socket.on('end', () => {
      if (!peer.closed) {
        this._cleanupPeer(peer, 1000, 'Remote ended connection');
      }
    });

    this.emit('peer:connected', this._peerSummary(peer));
    return peer;
  }

  async connectToPeer(target, { timeoutMs = 5000, waitForHandshake = true } = {}) {
    const endpoint = normalizePeerUrl(target, this.host);

    if (!isAuthorizedPeerEndpoint(endpoint, { localMode: this.localMode })) {
      this.stats.rejectedPeerAddresses += 1;
      throw new Error(`Unauthorized peer endpoint: ${endpoint}`);
    }

    const parsed = new URL(endpoint);
    const rawHostname = parsed.hostname;
    const isBracketedV6 = rawHostname.startsWith('[') && rawHostname.endsWith(']');
    const hostname = isBracketedV6 ? rawHostname.slice(1, -1) : rawHostname;
    const port = Number(parsed.port);
    const path = '/';

    const isLocalHost = hostname === this.host || hostname === '127.0.0.1' || hostname === '::1' || hostname === '0.0.0.0' || hostname === '::';
    if (isLocalHost && port === this.port) {
      return null;
    }

    for (const existing of this.peers.values()) {
      if (existing.closed) continue;
      if (
        existing.endpoint === endpoint ||
        (existing.remoteAddress === hostname && (existing.remotePort === port || existing.listenPort === port))
      ) {
        return this._peerSummary(existing);
      }
    }

    const wsKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = computeAcceptKey(wsKey);

    const peer = await new Promise((resolve, reject) => {
      let settled = false;
      const done = (err, value) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve(value);
      };

      const req = http.request({
        hostname,
        port,
        path,
        method: 'GET',
        family: isBracketedV6 ? 6 : 4,
        timeout: timeoutMs,
        headers: {
          Host: `${rawHostname}:${port}`,
          Upgrade: 'websocket',
          Connection: 'Upgrade',
          'Sec-WebSocket-Key': wsKey,
          'Sec-WebSocket-Version': '13',
        },
      });

      req.once('upgrade', (res, socket, head) => {
        if (res.statusCode !== 101) {
          socket.destroy();
          done(new Error(`WebSocket upgrade failed with status ${res.statusCode}`));
          return;
        }
        const upgradeHeader = String(res.headers.upgrade || '').toLowerCase();
        const acceptHeader = String(res.headers['sec-websocket-accept'] || '');
        if (upgradeHeader !== 'websocket' || acceptHeader !== expectedAccept) {
          socket.destroy();
          done(new Error('Invalid Sec-WebSocket-Accept header in server upgrade response'));
          return;
        }

        socket.setNoDelay(true);
        const created = this._createPeer(socket, {
          isClient: true,
          remoteAddress: socket.remoteAddress || hostname,
          remotePort: socket.remotePort || port,
          endpoint,
        });
        created.listenPort = port;

        if (waitForHandshake) {
          const timer = setTimeout(() => {
            if (created.handshakeWaiter) {
              created.handshakeWaiter = null;
              this._closePeer(created, 1002, 'Handshake timeout');
              done(new Error('Handshake timeout'));
            }
          }, timeoutMs);
          timer.unref();

          created.handshakeWaiter = {
            resolve: (summary) => {
              clearTimeout(timer);
              done(null, summary);
            },
            reject: (err) => {
              clearTimeout(timer);
              done(err);
            },
          };
        }

        this.sendToPeer(created, 'HELLO', this._getHandshakePayload());

        if (head && head.length > 0) {
          this._onSocketData(created, head);
        }

        if (!waitForHandshake) {
          done(null, created);
        }
      });

      req.once('response', (res) => {
        res.resume();
        done(new Error(`Peer rejected WebSocket upgrade with HTTP ${res.statusCode}`));
      });

      req.once('timeout', () => {
        req.destroy(new Error('Peer connection timeout'));
      });

      req.once('error', (err) => {
        done(err);
      });

      req.end();
    });

    return waitForHandshake ? peer : this._peerSummary(peer);
  }

  _resolveHandshakeWaiter(peer, err = null) {
    if (!peer.handshakeWaiter) return;
    const waiter = peer.handshakeWaiter;
    peer.handshakeWaiter = null;
    if (err) {
      waiter.reject(err);
    } else {
      waiter.resolve(this._peerSummary(peer));
    }
  }

  _failWaitersForPeer(peerId, reason = 'Peer disconnected') {
    for (const [reqId, waiter] of this.pendingChunkWaiters.entries()) {
      if (waiter.peerId === peerId) {
        this.pendingChunkWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        waiter.reject(new Error(reason));
      }
    }
    for (const [reqId, waiter] of this.pendingManifestWaiters.entries()) {
      if (waiter.peerId === peerId) {
        this.pendingManifestWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        waiter.reject(new Error(reason));
      }
    }
    for (const [reqId, waiter] of this.pendingNameWaiters.entries()) {
      if (waiter.peerId === peerId) {
        this.pendingNameWaiters.delete(reqId);
        clearTimeout(waiter.timer);
        waiter.reject(new Error(reason));
      }
    }
    for (const [msgId, waiter] of this.pendingRelayAckWaiters.entries()) {
      if (waiter.peerId === peerId) {
        this.pendingRelayAckWaiters.delete(msgId);
        clearTimeout(waiter.timer);
        waiter.reject(new Error(reason));
      }
    }
  }

  _sendRawFrame(peer, payload, opcode = OPCODES.TEXT) {
    if (!peer || peer.closed || peer.socket.destroyed) return false;
    try {
      const frame = encodeFrame(payload, { opcode, fin: true, masked: peer.isClient });
      this.stats.bytesSent += frame.length;
      peer.socket.write(frame);
      return true;
    } catch (_err) {
      this._cleanupPeer(peer, 1006, 'Write failed');
      return false;
    }
  }

  _pruneRateLimits(now = Date.now(), excludeDisconnectedKey = null) {
    const cutoff = now - this.rateLimitConfig.windowMs;
    const activeKeys = new Set();
    for (const activePeer of this.peers.values()) {
      if (!activePeer.closed) activeKeys.add(activePeer.rateLimitKey);
    }

    for (const [key, entry] of this.rateLimits.entries()) {
      while (entry.events.length > 0 && entry.events[0].ts <= cutoff) {
        entry.events.shift();
      }
      if (entry.events.length === 0 && (!activeKeys.has(key) || key === excludeDisconnectedKey)) {
        this.rateLimits.delete(key);
      }
    }
  }

  _closePeer(peer, code = 1000, reason = '', immediate = false) {
    if (!peer || peer.closed) return;
    if (!peer.closing && peer.socket && !peer.socket.destroyed) {
      peer.closing = true;
      try {
        const frame = encodeCloseFrame(code, reason, peer.isClient);
        peer.socket.write(frame);
        peer.socket.end();
        if (immediate) {
          if (!peer.socket.destroyed) peer.socket.destroy();
        } else {
          const t = setTimeout(() => {
            if (!peer.socket.destroyed) peer.socket.destroy();
          }, 250);
          t.unref();
        }
      } catch (_err) {
        if (!peer.socket.destroyed) peer.socket.destroy();
      }
    }
    this._cleanupPeer(peer, code, reason, { destroySocket: immediate });
  }

  _cleanupPeer(peer, code = 1000, reason = '', { destroySocket = true } = {}) {
    if (peer.closed) return;
    peer.closed = true;
    if (peer.pingTimer) {
      clearInterval(peer.pingTimer);
      this.activeTimers.delete(peer.pingTimer);
      peer.pingTimer = null;
    }
    peer.pendingPings.clear();
    this.peers.delete(peer.id);
    this._failWaitersForPeer(peer.id, reason || 'Peer disconnected');
    this._pruneRateLimits(Date.now(), peer.rateLimitKey);
    if (peer.handshakeWaiter) {
      this._resolveHandshakeWaiter(peer, new Error(`Connection closed during handshake (${code}: ${reason})`));
    }
    if (destroySocket && peer.socket && !peer.socket.destroyed) {
      peer.socket.destroy();
    }
    this.emit('peer:disconnected', {
      peerId: peer.id,
      nodeId: peer.nodeId,
      closeCode: code,
      reason,
    });
  }

  _onSocketData(peer, chunk) {
    if (peer.closed || !chunk || chunk.length === 0) return;

    this.stats.bytesReceived += chunk.length;

    if (peer.buffer.length + chunk.length > this.maxPayloadBytes * 2) {
      this._closePeer(peer, 1009, 'Buffered data exceeds maxPayloadBytes');
      return;
    }

    peer.buffer = peer.buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([peer.buffer, chunk]);

    const { frames, remaining, error } = decodeFrames(peer.buffer, {
      maxPayloadBytes: this.maxPayloadBytes,
      expectMasked: peer.isClient ? false : true,
    });

    peer.buffer = remaining;

    for (const frame of frames) {
      if (peer.closed || peer.closing) break;
      this._handleFrame(peer, frame);
    }

    if (error && !peer.closed && !peer.closing) {
      this.stats.invalidMessages += 1;
      this._closePeer(peer, error.code, error.reason);
    }
  }

  _handleFrame(peer, frame) {
    switch (frame.opcode) {
      case OPCODES.PING:
        if (this.simulatedLatencyMs > 0) {
          const copy = Buffer.from(frame.payload);
          this._trackTimeout(() => {
            if (!peer.closed && !peer.closing) {
              this._sendRawFrame(peer, copy, OPCODES.PONG);
            }
          }, this.simulatedLatencyMs);
        } else {
          this._sendRawFrame(peer, frame.payload, OPCODES.PONG);
        }
        return;

      case OPCODES.PONG: {
        const tokenHex = frame.payload.toString('hex');
        const sentAt = peer.pendingPings.get(tokenHex);
        if (sentAt !== undefined) {
          peer.pendingPings.delete(tokenHex);
          const sample = Number(process.hrtime.bigint() - sentAt) / 1e6;
          peer.lastRttMs = sample;
          peer.minRttMs = peer.minRttMs === null ? sample : Math.min(peer.minRttMs, sample);
          peer.rttMs = peer.pingCount === 0 ? sample : 0.7 * peer.rttMs + 0.3 * sample;
          peer.pingCount += 1;
          peer.lastPongAt = Date.now();
          if (peer.nodeId && this.knownPeers.has(peer.nodeId)) {
            const kp = this.knownPeers.get(peer.nodeId);
            kp.rttMs = Number(peer.rttMs.toFixed(3));
            kp.lastSeen = peer.lastPongAt;
          }
          this.emit('peer:latency', {
            peerId: peer.id,
            nodeId: peer.nodeId,
            rttMs: Number(peer.rttMs.toFixed(3)),
            sampleMs: Number(sample.toFixed(3)),
          });
        }
        this.emit('peer:pong', { peerId: peer.id, nodeId: peer.nodeId });
        return;
      }

      case OPCODES.CLOSE: {
        let code = 1000;
        let reason = '';
        if (frame.payload.length >= 2) {
          code = frame.payload.readUInt16BE(0);
          reason = frame.payload.subarray(2).toString('utf8');
        }
        this._closePeer(peer, code, reason, true);
        return;
      }

      case OPCODES.TEXT:
      case OPCODES.BINARY:
        if (peer.fragmentOpcode !== null) {
          this.stats.invalidMessages += 1;
          this._closePeer(peer, 1002, 'Unexpected new data frame during fragmentation');
          return;
        }
        if (frame.fin) {
          this._handleDataMessage(peer, frame.opcode, frame.payload);
        } else {
          peer.fragmentOpcode = frame.opcode;
          peer.fragmentBuffers = [frame.payload];
          peer.fragmentBytes = frame.payload.length;
        }
        return;

      case OPCODES.CONTINUATION:
        if (peer.fragmentOpcode === null) {
          this.stats.invalidMessages += 1;
          this._closePeer(peer, 1002, 'Unexpected continuation frame');
          return;
        }
        peer.fragmentBytes += frame.payload.length;
        if (peer.fragmentBytes > this.maxPayloadBytes) {
          this.stats.invalidMessages += 1;
          this._closePeer(peer, 1009, 'Fragmented message exceeds maxPayloadBytes');
          return;
        }
        peer.fragmentBuffers.push(frame.payload);
        if (frame.fin) {
          const fullPayload = Buffer.concat(peer.fragmentBuffers);
          const opcode = peer.fragmentOpcode;
          peer.fragmentOpcode = null;
          peer.fragmentBuffers = [];
          peer.fragmentBytes = 0;
          this._handleDataMessage(peer, opcode, fullPayload);
        }
        return;

      default:
        this.stats.invalidMessages += 1;
        this._closePeer(peer, 1002, `Unsupported opcode ${frame.opcode}`);
    }
  }

  _checkRateLimit(peer, byteLength) {
    const now = Date.now();
    const { maxMessages, maxBytes, windowMs, maxViolations } = this.rateLimitConfig;
    if (this.rateLimits.size > 1000) {
      this._pruneRateLimits(now);
    }

    let entry = this.rateLimits.get(peer.rateLimitKey);
    if (!entry) {
      entry = { events: [], violations: peer.violations };
      this.rateLimits.set(peer.rateLimitKey, entry);
    }

    const cutoff = now - windowMs;
    while (entry.events.length > 0 && entry.events[0].ts <= cutoff) {
      entry.events.shift();
    }

    let windowBytes = 0;
    for (const ev of entry.events) {
      windowBytes += ev.bytes;
    }

    if (entry.events.length + 1 > maxMessages || windowBytes + byteLength > maxBytes) {
      peer.violations += 1;
      entry.violations = peer.violations;
      this.stats.rateLimitedCount += 1;

      const reason = entry.events.length + 1 > maxMessages ? 'MAX_MESSAGES_EXCEEDED' : 'MAX_BYTES_EXCEEDED';
      this.sendToPeer(peer, 'RATE_LIMIT', {
        reason,
        maxMessages,
        maxBytes,
        windowMs,
        violations: peer.violations,
        maxViolations,
      });

      this.emit('peer:rate_limited', {
        peerId: peer.id,
        nodeId: peer.nodeId,
        reason,
        violations: peer.violations,
        maxViolations,
      });

      if (peer.violations >= maxViolations) {
        this._closePeer(peer, 1008, 'Rate limit exceeded');
      }
      return false;
    }

    entry.events.push({ ts: now, bytes: byteLength });
    return true;
  }

  _recordSecurityBlock(peer, reason, detail = 'Message blocked by security policy', extra = {}) {
    this.stats.securityBlockedCount += 1;
    this.stats.invalidMessages += 1;
    peer.violations += 1;
    this.emit('peer:security_blocked', {
      peerId: peer.id,
      nodeId: peer.nodeId,
      reason,
      violations: peer.violations,
    });
    const errPayload = {
      errorType: 'SECURITY_BLOCKED',
      reason,
      message: detail,
    };
    if (extra.requestId && typeof extra.requestId === 'string') {
      errPayload.requestId = extra.requestId;
    }
    this.sendToPeer(peer, 'ERROR', errPayload);
    if (peer.violations >= this.rateLimitConfig.maxViolations) {
      this._closePeer(peer, 1008, 'Security policy violations exceeded');
    }
  }

  _handleDataMessage(peer, opcode, payloadBuf) {
    if (opcode !== OPCODES.TEXT) {
      this.stats.invalidMessages += 1;
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'INVALID_OPCODE',
        reason: 'INVALID_OPCODE',
        message: 'Only JSON text frames are accepted',
      });
      return;
    }

    if (!this._checkRateLimit(peer, payloadBuf.length)) {
      return;
    }

    let msg;
    try {
      msg = JSON.parse(payloadBuf.toString('utf8'));
    } catch (_err) {
      this.stats.invalidMessages += 1;
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'INVALID_JSON',
        reason: 'INVALID_JSON',
        message: 'Malformed JSON payload',
      });
      return;
    }

    const secCheck = validateIncomingMessageSecurity(msg);
    if (!secCheck.valid) {
      const reqId = msg && msg.payload && typeof msg.payload.requestId === 'string'
        ? msg.payload.requestId
        : null;
      this._recordSecurityBlock(peer, secCheck.reason, secCheck.detail, { requestId: reqId });
      return;
    }

    this.stats.messagesReceived += 1;

    if (msg.id && typeof msg.id === 'string') {
      if (this._markSeen(msg.id)) {
        return;
      }
    }

    const { type, payload = {}, id = null } = msg;

    if (type === 'HELLO') {
      this._handleHello(peer, payload);
      return;
    }
    if (type === 'HELLO_ACK') {
      this._handleHelloAck(peer, payload);
      return;
    }
    if (type === 'ERROR') {
      const reqId = payload && typeof payload.requestId === 'string' ? payload.requestId : null;
      if (reqId) {
        const cw = this.pendingChunkWaiters.get(reqId);
        if (cw) {
          this.pendingChunkWaiters.delete(reqId);
          clearTimeout(cw.timer);
          cw.reject(new Error(payload.reason || payload.message || 'Peer error'));
        }
        const mw = this.pendingManifestWaiters.get(reqId);
        if (mw) {
          this.pendingManifestWaiters.delete(reqId);
          clearTimeout(mw.timer);
          mw.reject(new Error(payload.reason || payload.message || 'Peer error'));
        }
        const nw = this.pendingNameWaiters.get(reqId);
        if (nw) {
          this.pendingNameWaiters.delete(reqId);
          clearTimeout(nw.timer);
          nw.reject(new Error(payload.reason || payload.message || 'Peer error'));
        }
      }
      this.emit('peer:error', {
        peerId: peer.id,
        nodeId: peer.nodeId,
        payload: {
          errorType: payload.errorType || 'ERROR',
          reason: payload.reason || null,
          message: typeof payload.message === 'string' ? payload.message : 'Peer error',
          requestId: reqId,
        },
      });
      if (peer.handshakeWaiter) {
        this._resolveHandshakeWaiter(peer, new Error(payload.message || payload.reason || 'Handshake rejected by peer'));
      }
      return;
    }
    if (type === 'RATE_LIMIT') {
      this.emit('peer:rate_limit_notice', { peerId: peer.id, nodeId: peer.nodeId, payload });
      return;
    }

    if (!peer.handshaked) {
      this.stats.invalidMessages += 1;
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'HANDSHAKE_REQUIRED',
        reason: 'HANDSHAKE_REQUIRED',
        message: 'Complete HELLO handshake before sending protocol messages',
      });
      return;
    }

    try {
      this._dispatchProtocolMessage(peer, type, payload, id);
    } catch (_err) {
      this.stats.invalidMessages += 1;
      this.emit('peer:error', { peerId: peer.id, nodeId: peer.nodeId, type, error: 'Message processing error' });
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'MESSAGE_ERROR',
        reason: 'MESSAGE_ERROR',
        message: 'Invalid protocol message payload',
        messageType: type,
      });
    }
  }

  _validateHandshakePayload(peer, payload) {
    if (!payload || typeof payload !== 'object') {
      return { valid: false, reason: 'INVALID_HELLO', message: 'HELLO payload must be an object' };
    }
    if (payload.protocol !== PROTOCOL_VERSION) {
      return {
        valid: false,
        reason: 'PROTOCOL_MISMATCH',
        message: `Protocol mismatch: expected ${PROTOCOL_VERSION}`,
      };
    }
    if (payload.networkId !== this.networkId) {
      return {
        valid: false,
        reason: 'NETWORK_MISMATCH',
        message: 'Network mismatch',
      };
    }
    const localGenesis = this._getGenesisHash();
    if (payload.genesisHash !== localGenesis) {
      return {
        valid: false,
        reason: 'GENESIS_MISMATCH',
        message: 'Genesis block hash mismatch',
      };
    }
    if (!Number.isInteger(payload.difficulty) || payload.difficulty !== this.blockchain.difficulty) {
      return {
        valid: false,
        reason: 'DIFFICULTY_MISMATCH',
        message: 'Difficulty mismatch',
      };
    }
    if (
      Number.isInteger(this.blockchain.minBlockIntervalMs) &&
      Number.isInteger(payload.minBlockIntervalMs) &&
      payload.minBlockIntervalMs !== this.blockchain.minBlockIntervalMs
    ) {
      return {
        valid: false,
        reason: 'BLOCK_INTERVAL_MISMATCH',
        message: 'Minimum block interval mismatch',
      };
    }
    if (typeof payload.nodeId !== 'string' || payload.nodeId.trim().length === 0) {
      return { valid: false, reason: 'INVALID_NODE_ID', message: 'Missing or invalid nodeId' };
    }
    if (!validatePublicKey(payload.publicKey)) {
      return { valid: false, reason: 'INVALID_PUBLIC_KEY', message: 'Invalid secp256k1 publicKey' };
    }
    if (payload.nodeId !== deriveNodeId(payload.publicKey)) {
      this.stats.securityBlockedCount += 1;
      return { valid: false, reason: 'INVALID_NODE_ID', message: 'nodeId does not match deriveNodeId(publicKey)' };
    }
    if (payload.nodeId === this.nodeId) {
      return { valid: false, reason: 'SELF_CONNECTION', message: 'Cannot connect to self' };
    }
    if (typeof payload.challenge !== 'string' || payload.challenge.length < 16) {
      return { valid: false, reason: 'INVALID_CHALLENGE', message: 'Missing or weak handshake challenge' };
    }
    if (typeof payload.signature !== 'string' || payload.signature.length === 0) {
      return { valid: false, reason: 'INVALID_SIGNATURE', message: 'Missing handshake signature' };
    }

    const signedObj = {
      protocol: payload.protocol,
      nodeId: payload.nodeId,
      networkId: payload.networkId,
      genesisHash: payload.genesisHash,
      difficulty: payload.difficulty,
      challenge: payload.challenge,
    };
    if (payload.minBlockIntervalMs !== undefined) {
      signedObj.minBlockIntervalMs = payload.minBlockIntervalMs;
    }
    if (payload.onionPublicKey !== undefined) {
      if (!validateOnionPublicKey(payload.onionPublicKey)) {
        return { valid: false, reason: 'INVALID_ONION_KEY', message: 'Invalid X25519 onionPublicKey' };
      }
      signedObj.onionPublicKey = payload.onionPublicKey;
    }
    if (!verifySignature(payload.publicKey, signedObj, payload.signature)) {
      return { valid: false, reason: 'INVALID_SIGNATURE', message: 'Invalid handshake ECDSA signature' };
    }
    if (
      (payload.onionKeyTimestamp !== undefined || payload.onionKeySignature !== undefined) &&
      !this._verifyOnionKeyAttestation({
        nodeId: payload.nodeId,
        publicKey: payload.publicKey,
        onionPublicKey: payload.onionPublicKey,
        onionKeyTimestamp: payload.onionKeyTimestamp,
        onionKeySignature: payload.onionKeySignature,
      })
    ) {
      this.stats.securityBlockedCount += 1;
      return { valid: false, reason: 'INVALID_ONION_ATTESTATION', message: 'Invalid onion key attestation' };
    }

    if (this.knownNodeKeys.has(payload.nodeId) && this.knownNodeKeys.get(payload.nodeId) !== payload.publicKey) {
      this.stats.securityBlockedCount += 1;
      return { valid: false, reason: 'NODE_KEY_MISMATCH', message: 'nodeId pinned to a different publicKey' };
    }

    return { valid: true };
  }

  _resolveDuplicatePeer(incomingPeer, remoteNodeId) {
    let existing = null;
    for (const other of this.peers.values()) {
      if (other.id !== incomingPeer.id && !other.closed && !other.closing && other.nodeId === remoteNodeId) {
        existing = other;
        break;
      }
    }
    if (!existing) {
      return { keepIncoming: true };
    }

    // Deterministic tie-breaker: node with lexicographically smaller nodeId owns the outbound leg
    const preferredIncomingClient = this.nodeId < remoteNodeId;
    const incomingMatches = incomingPeer.isClient === preferredIncomingClient;
    const existingMatches = existing.isClient === preferredIncomingClient;

    if (incomingMatches && !existingMatches) {
      this.sendToPeer(existing, 'ERROR', {
        errorType: 'DUPLICATE_PEER',
        reason: 'DUPLICATE_PEER',
        message: 'Duplicate connection replaced by canonical leg',
      });
      this._closePeer(existing, 1000, 'DUPLICATE_PEER');
      return { keepIncoming: true };
    }

    return { keepIncoming: false };
  }

  _applyHandshakeMetadata(peer, payload) {
    const oldKey = peer.rateLimitKey;
    peer.nodeId = payload.nodeId;
    peer.publicKey = payload.publicKey;
    peer.onionPublicKey = validateOnionPublicKey(payload.onionPublicKey) ? payload.onionPublicKey : null;
    peer.onionKeyTimestamp = typeof payload.onionKeyTimestamp === 'number' && Number.isFinite(payload.onionKeyTimestamp)
      ? payload.onionKeyTimestamp
      : 0;
    peer.onionKeySignature = typeof payload.onionKeySignature === 'string' ? payload.onionKeySignature : null;
    peer.operationMode = payload.mode === 'light' || payload.mode === 'full' ? payload.mode : 'full';
    peer.profile = payload.profile === 'mobile' || payload.profile === 'pc' ? payload.profile : 'pc';
    peer.relayCapable = peer.operationMode === 'light'
      ? false
      : (typeof payload.relayCapable === 'boolean' ? payload.relayCapable : true);
    peer.region = sanitizeRegion(payload.region);
    peer.protocol = payload.protocol;
    peer.networkId = payload.networkId;
    peer.genesisHash = payload.genesisHash;
    peer.difficulty = payload.difficulty;
    peer.remoteChainHeight = Number.isInteger(payload.chainHeight) ? payload.chainHeight : 0;
    this._recordKnownNodeKey(peer.nodeId, peer.publicKey);

    if (typeof payload.endpoint === 'string' && payload.endpoint.trim()) {
      if (isAuthorizedPeerEndpoint(payload.endpoint, { localMode: this.localMode })) {
        peer.endpoint = payload.endpoint.trim();
        const epUrl = new URL(peer.endpoint);
        peer.listenPort = Number(epUrl.port);
      } else {
        this.stats.rejectedPeerAddresses += 1;
      }
    }
    peer.natBehind = typeof payload.natBehind === 'boolean' ? payload.natBehind : !peer.endpoint;

    this._upsertKnownPeer({
      nodeId: peer.nodeId,
      publicKey: peer.publicKey,
      onionPublicKey: peer.onionPublicKey,
      onionKeyTimestamp: peer.onionKeyTimestamp,
      onionKeySignature: peer.onionKeySignature,
      mode: peer.operationMode,
      profile: peer.profile,
      relayCapable: peer.relayCapable,
      natBehind: peer.natBehind,
      chainHeight: peer.remoteChainHeight,
      region: peer.region,
      rttMs: peer.rttMs,
      lastSeen: Date.now(),
      endpoint: peer.endpoint,
    }, { allowDirectHandshakeKey: true });

    const newKey = `${peer.remoteAddress}:${peer.remotePort}:${peer.nodeId}`;
    if (oldKey !== newKey) {
      const existing = this.rateLimits.get(oldKey);
      if (existing && !this.rateLimits.has(newKey)) {
        this.rateLimits.set(newKey, existing);
        this.rateLimits.delete(oldKey);
      }
      peer.rateLimitKey = newKey;
    }
  }

  _handleHello(peer, payload) {
    const check = this._validateHandshakePayload(peer, payload);
    if (!check.valid) {
      this.stats.invalidMessages += 1;
      this.sendToPeer(peer, 'ERROR', {
        errorType: check.reason,
        reason: check.reason,
        message: check.message,
      });
      this.emit('peer:rejected', { peerId: peer.id, reason: check.reason, message: check.message });
      this._resolveHandshakeWaiter(peer, new Error(check.message));
      this._closePeer(peer, 1008, check.reason);
      return;
    }

    const dup = this._resolveDuplicatePeer(peer, payload.nodeId);
    if (!dup.keepIncoming) {
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'DUPLICATE_PEER',
        reason: 'DUPLICATE_PEER',
        message: 'Already connected to node',
      });
      this._resolveHandshakeWaiter(peer, new Error('DUPLICATE_PEER'));
      this._closePeer(peer, 1000, 'DUPLICATE_PEER');
      return;
    }

    const wasHandshaked = peer.handshaked;
    this._applyHandshakeMetadata(peer, payload);
    peer.receivedHello = true;
    peer.handshaked = true;

    this.sendToPeer(peer, 'HELLO_ACK', this._getHandshakePayload());

    if (!wasHandshaked) {
      this._startPeerPingTimer(peer);
      this.emit('peer:handshake', this._peerSummary(peer));
    }

    if (this.operationMode === 'full' && this.relayCapable) {
      this._drainRelayMailboxForPeer(peer);
      if (!wasHandshaked) {
        this._sendPeerExchange();
      }
    }

    if (this.publicGatewayUrl || this.knownGateways.size > 0) {
      this._sendGatewayExchange(peer);
    }

    if (!wasHandshaked && peer.remoteChainHeight > this._getChainHeight()) {
      if (this.operationMode === 'light') {
        this.requestHeaders(peer.id, { fromIndex: this._getHeaderHeight() + 1, limit: 500 });
      } else if (peer.operationMode !== 'light') {
        this.requestChain(peer.id);
      }
    }
  }

  _handleHelloAck(peer, payload) {
    const check = this._validateHandshakePayload(peer, payload);
    if (!check.valid) {
      this.stats.invalidMessages += 1;
      this.sendToPeer(peer, 'ERROR', {
        errorType: check.reason,
        reason: check.reason,
        message: check.message,
      });
      this.emit('peer:rejected', { peerId: peer.id, reason: check.reason, message: check.message });
      this._resolveHandshakeWaiter(peer, new Error(check.message));
      this._closePeer(peer, 1008, check.reason);
      return;
    }

    const dup = this._resolveDuplicatePeer(peer, payload.nodeId);
    if (!dup.keepIncoming) {
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'DUPLICATE_PEER',
        reason: 'DUPLICATE_PEER',
        message: 'Already connected to node',
      });
      this._resolveHandshakeWaiter(peer, new Error('DUPLICATE_PEER'));
      this._closePeer(peer, 1000, 'DUPLICATE_PEER');
      return;
    }

    const wasHandshaked = peer.handshaked;
    this._applyHandshakeMetadata(peer, payload);
    peer.handshaked = true;

    if (!wasHandshaked) {
      this._startPeerPingTimer(peer);
      this.emit('peer:handshake', this._peerSummary(peer));
    }

    this._sendPeerExchange(peer);
    if (this.operationMode === 'full' && this.relayCapable) {
      this._drainRelayMailboxForPeer(peer);
    }
    if (this.publicGatewayUrl || this.knownGateways.size > 0) {
      this._sendGatewayExchange(peer);
    }
    this._resolveHandshakeWaiter(peer, null);

    if (!wasHandshaked && peer.remoteChainHeight > this._getChainHeight()) {
      if (this.operationMode === 'light') {
        this.requestHeaders(peer.id, { fromIndex: this._getHeaderHeight() + 1, limit: 500 });
      } else if (peer.operationMode !== 'light') {
        this.requestChain(peer.id);
      }
    }
  }

  _normalizeHops(hops) {
    if (!Array.isArray(hops)) return [];
    return hops.filter((h) => typeof h === 'string' && h.length > 0).slice(0, 16);
  }

  _normalizeTtl(ttl) {
    if (Number.isInteger(ttl) && ttl >= 0) {
      return Math.min(ttl, this.maxRelayTtl);
    }
    return this.maxRelayTtl;
  }

  _forwardToOtherPeers(type, payload, excludePeerId, hopsSet) {
    let forwarded = 0;
    for (const other of this.peers.values()) {
      if (other.closed || !other.handshaked || other.id === excludePeerId) continue;
      if (other.nodeId && hopsSet.has(other.nodeId)) continue;
      if (this.sendToPeer(other, type, payload)) {
        forwarded += 1;
      }
    }
    return forwarded;
  }

  _pruneKnownGateways(now = Date.now()) {
    const cutoff = now - this.gatewayTtlMs;
    for (const [nId, entry] of this.knownGateways.entries()) {
      if (!entry || entry.timestamp < cutoff) {
        this.knownGateways.delete(nId);
      }
    }
    while (this.knownGateways.size > 100) {
      let oldestKey = null;
      let oldestTs = Infinity;
      for (const [k, v] of this.knownGateways.entries()) {
        if (v.timestamp < oldestTs) {
          oldestTs = v.timestamp;
          oldestKey = k;
        }
      }
      if (oldestKey === null) break;
      this.knownGateways.delete(oldestKey);
    }
  }

  _buildSelfGatewayEntry() {
    if (!this.publicGatewayUrl) return null;
    const timestamp = Date.now();
    const canonical = {
      type: 'GATEWAY_ANNOUNCE',
      nodeId: this.nodeId,
      publicKey: this.publicKey,
      gatewayUrl: this.publicGatewayUrl,
      gatewayDomain: this.publicGatewayDomain,
      region: this.region,
      timestamp,
    };
    const signature = this.wallet.sign(canonical);
    return {
      nodeId: this.nodeId,
      publicKey: this.publicKey,
      gatewayUrl: this.publicGatewayUrl,
      gatewayDomain: this.publicGatewayDomain,
      region: this.region,
      chainHeight: this._getChainHeight(),
      timestamp,
      signature,
    };
  }

  _buildGatewayExchangePayload(entries = null, ttl = this.maxRelayTtl, hops = [this.nodeId]) {
    this._pruneKnownGateways();
    let list;
    if (Array.isArray(entries)) {
      list = entries.slice(0, 25);
    } else {
      list = [];
      const selfEntry = this._buildSelfGatewayEntry();
      if (selfEntry) list.push(selfEntry);
      for (const entry of this.knownGateways.values()) {
        if (list.length >= 25) break;
        list.push(entry);
      }
    }
    return { gateways: list, ttl, hops };
  }

  _sendGatewayExchange(peer = null) {
    const payload = this._buildGatewayExchangePayload(null, this.maxRelayTtl, [this.nodeId]);
    if (payload.gateways.length === 0) return;
    if (peer) {
      if (!peer.closed && peer.handshaked) {
        this.sendToPeer(peer, 'GATEWAY_EXCHANGE', payload);
      }
      return;
    }
    this.broadcast('GATEWAY_EXCHANGE', payload);
  }

  _dispatchProtocolMessage(peer, type, payload, msgId) {
    switch (type) {
      case 'GATEWAY_EXCHANGE': {
        if (!Array.isArray(payload.gateways)) return;
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);
        const now = Date.now();
        this._pruneKnownGateways(now);

        const slice = payload.gateways.slice(0, 25);
        const updatedEntries = [];

        for (const entry of slice) {
          if (!entry || typeof entry !== 'object') continue;
          if (typeof entry.nodeId !== 'string' || !validatePublicKey(entry.publicKey)) {
            this.stats.securityBlockedCount += 1;
            this.stats.invalidMessages += 1;
            peer.violations += 1;
            continue;
          }
          if (entry.nodeId === this.nodeId) continue;
          if (entry.nodeId !== deriveNodeId(entry.publicKey)) {
            this.stats.securityBlockedCount += 1;
            this.stats.invalidMessages += 1;
            peer.violations += 1;
            this.emit('peer:security_blocked', { peerId: peer.id, nodeId: peer.nodeId, reason: 'GATEWAY_NODE_ID_MISMATCH' });
            continue;
          }
          if (this.knownNodeKeys.has(entry.nodeId) && this.knownNodeKeys.get(entry.nodeId) !== entry.publicKey) {
            this.stats.securityBlockedCount += 1;
            this.stats.invalidMessages += 1;
            peer.violations += 1;
            this.emit('peer:security_blocked', { peerId: peer.id, nodeId: peer.nodeId, reason: 'GATEWAY_KEY_MISMATCH' });
            continue;
          }
          if (
            typeof entry.timestamp !== 'number' ||
            !Number.isFinite(entry.timestamp) ||
            now - entry.timestamp > this.gatewayTtlMs ||
            entry.timestamp > now + 300000
          ) {
            continue;
          }
          const normalizedUrl = isAuthorizedGatewayUrl(entry.gatewayUrl, { localMode: this.localMode });
          if (!normalizedUrl) {
            this.stats.rejectedPeerAddresses += 1;
            this.stats.securityBlockedCount += 1;
            this.emit('peer:security_blocked', { peerId: peer.id, nodeId: peer.nodeId, reason: 'UNAUTHORIZED_GATEWAY_URL' });
            continue;
          }
          let gatewayDomain = null;
          if (entry.gatewayDomain !== null && entry.gatewayDomain !== undefined) {
            const sanitizedDom = sanitizeGatewayDomain(entry.gatewayDomain, { localMode: this.localMode });
            if (!sanitizedDom || sanitizedDom !== entry.gatewayDomain) {
              this.stats.securityBlockedCount += 1;
              continue;
            }
            gatewayDomain = sanitizedDom;
          }
          const region = entry.region !== null && entry.region !== undefined ? sanitizeRegion(entry.region) : null;
          const canonical = {
            type: 'GATEWAY_ANNOUNCE',
            nodeId: entry.nodeId,
            publicKey: entry.publicKey,
            gatewayUrl: entry.gatewayUrl,
            gatewayDomain: entry.gatewayDomain === undefined ? null : entry.gatewayDomain,
            region: entry.region === undefined ? null : entry.region,
            timestamp: entry.timestamp,
          };
          if (typeof entry.signature !== 'string' || !verifySignature(entry.publicKey, canonical, entry.signature)) {
            this.stats.securityBlockedCount += 1;
            this.stats.invalidMessages += 1;
            peer.violations += 1;
            this.emit('peer:security_blocked', { peerId: peer.id, nodeId: peer.nodeId, reason: 'INVALID_GATEWAY_SIGNATURE' });
            continue;
          }

          this._recordKnownNodeKey(entry.nodeId, entry.publicKey);
          const existing = this.knownGateways.get(entry.nodeId);
          if (existing && existing.timestamp >= entry.timestamp) {
            continue;
          }

          const stored = {
            nodeId: entry.nodeId,
            publicKey: entry.publicKey,
            gatewayUrl: normalizedUrl,
            gatewayDomain,
            region,
            chainHeight: Number.isInteger(entry.chainHeight) ? entry.chainHeight : 0,
            timestamp: entry.timestamp,
            signature: entry.signature,
          };
          this.knownGateways.set(entry.nodeId, stored);
          updatedEntries.push(stored);
          this.emit('gateway:discovered', {
            nodeId: stored.nodeId,
            gatewayUrl: stored.gatewayUrl,
            gatewayDomain: stored.gatewayDomain,
            region: stored.region,
            chainHeight: stored.chainHeight,
            timestamp: stored.timestamp,
          });
        }

        this._pruneKnownGateways(now);

        if (peer.violations >= this.rateLimitConfig.maxViolations) {
          this._closePeer(peer, 1008, 'Security policy violations exceeded');
          return;
        }

        if (updatedEntries.length > 0 && ttl > 0) {
          const nextHops = [...hops, this.nodeId];
          this._forwardToOtherPeers(
            'GATEWAY_EXCHANGE',
            this._buildGatewayExchangePayload(updatedEntries, ttl - 1, nextHops),
            peer.id,
            new Set(nextHops)
          );
        }
        return;
      }

      case 'PEER_EXCHANGE': {
        if (!Array.isArray(payload.peers)) return;
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        const slice = payload.peers.slice(0, 100);
        const now = Date.now();
        const selfAdvertised = Boolean(this._getLocalAdvertisableEndpoint());
        for (const entry of slice) {
          if (!entry || typeof entry !== 'object') continue;
          const accepted = this._upsertKnownPeer(entry);
          if (accepted && entry.nodeId === peer.nodeId) {
            const kp = this.knownPeers.get(peer.nodeId);
            if (kp) {
              peer.onionPublicKey = kp.onionPublicKey;
              peer.onionKeyTimestamp = kp.onionKeyTimestamp;
              peer.onionKeySignature = kp.onionKeySignature;
              peer.operationMode = kp.mode;
              peer.profile = kp.profile;
              peer.relayCapable = kp.relayCapable;
              peer.natBehind = kp.natBehind;
              peer.viaRelayNodeIds = kp.viaRelayNodeIds;
            }
          }
          const shouldInitiate = !selfAdvertised || this.nodeId < entry.nodeId;
          if (
            accepted &&
            shouldInitiate &&
            this.autoConnectDiscovered &&
            typeof entry.endpoint === 'string' &&
            isAuthorizedPeerEndpoint(entry.endpoint, { localMode: this.localMode }) &&
            this.getPeers().length < this.maxPeers &&
            !this._isConnectedToNodeId(entry.nodeId) &&
            !this._isConnectedToEndpoint(entry.endpoint)
          ) {
            const backoffUntil = this.dialBackoff.get(entry.endpoint) || 0;
            if (now >= backoffUntil) {
              this.dialBackoff.set(entry.endpoint, Date.now() + DIAL_BACKOFF_MS);
              this.connectToPeer(entry.endpoint).catch((err) => {
                if (err && err.message === 'DUPLICATE_PEER') return;
                this.dialBackoff.set(entry.endpoint, Date.now() + DIAL_BACKOFF_MS);
                if (this.dialBackoff.size > 500) {
                  const oldest = this.dialBackoff.keys().next().value;
                  if (oldest !== undefined) this.dialBackoff.delete(oldest);
                }
              });
            }
          }
        }

        if (ttl > 0) {
          const nextHops = [...hops, this.nodeId];
          const hopsSet = new Set(nextHops);
          this._forwardToOtherPeers(
            'PEER_EXCHANGE',
            this._buildPeerExchangePayload(ttl - 1, nextHops),
            peer.id,
            hopsSet
          );
        }
        return;
      }

      case 'GET_CHAIN': {
        if (this.operationMode === 'light') {
          this.sendToPeer(peer, 'ERROR', {
            errorType: 'LIGHT_NODE_NO_FULL_CHAIN',
            reason: 'LIGHT_NODE_NO_FULL_CHAIN',
            message: 'Light node does not serve full chain blocks',
          });
          return;
        }
        const chainJson = this.blockchain.chain.map((b) => (typeof b.toJSON === 'function' ? b.toJSON() : b));
        this._sendResponseWithLatency(peer, 'CHAIN', { chain: chainJson });
        return;
      }

      case 'CHAIN': {
        if (this.operationMode === 'light') {
          return;
        }
        const chainData = Array.isArray(payload) ? payload : payload && payload.chain;
        if (!Array.isArray(chainData)) {
          throw new Error('CHAIN payload must include a chain array');
        }
        const res = this.blockchain.replaceChain(chainData);
        if (chainData.length > 0) {
          peer.remoteChainHeight = Math.max(peer.remoteChainHeight, chainData.length - 1);
        }
        if (res && res.replaced) {
          this.emit('chain:replaced', {
            peerId: peer.id,
            nodeId: peer.nodeId,
            length: res.length,
            chainHeight: this._getChainHeight(),
          });
          const latest = this.blockchain.getLatestBlock();
          if (latest) {
            const latestJson = typeof latest.toJSON === 'function' ? latest.toJSON() : latest;
            this.broadcast(
              'NEW_BLOCK',
              { block: latestJson, ttl: this.maxRelayTtl, hops: [this.nodeId] },
              peer.id
            );
          }
        }
        return;
      }

      case 'GET_HEADERS': {
        const fromIndex = Number.isInteger(payload.fromIndex) && payload.fromIndex >= 0
          ? payload.fromIndex
          : 0;
        const requestedLimit = Number.isInteger(payload.limit) && payload.limit > 0
          ? Math.min(payload.limit, 500)
          : 500;
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        const allHeaders = Array.isArray(this.blockchain.headers) ? this.blockchain.headers : [];
        const maxBytes = Math.max(4096, Math.floor(this.maxPayloadBytes * 0.8));

        const headers = [];
        let runningBytes = 64;
        const end = Math.min(allHeaders.length, fromIndex + requestedLimit);
        for (let i = fromIndex; i < end; i += 1) {
          const hdr = extractBlockHeader(allHeaders[i]);
          const itemBytes = Buffer.byteLength(JSON.stringify(hdr), 'utf8') + 2;
          if (headers.length > 0 && runningBytes + itemBytes > maxBytes) {
            break;
          }
          headers.push(hdr);
          runningBytes += itemBytes;
        }
        const hasMore = fromIndex + headers.length < allHeaders.length;
        const out = { headers, fromIndex, hasMore };
        if (requestId) out.requestId = requestId;
        this._sendResponseWithLatency(peer, 'HEADERS', out);
        return;
      }

      case 'HEADERS': {
        const hdrs = payload && payload.headers;
        if (!Array.isArray(hdrs)) {
          throw new Error('HEADERS payload must include a headers array');
        }
        const fromIndex = Number.isInteger(payload.fromIndex) && payload.fromIndex >= 0
          ? payload.fromIndex
          : 0;
        const hasMore = Boolean(payload.hasMore);
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;

        if (hdrs.length > 0) {
          const lastHdr = hdrs[hdrs.length - 1];
          if (lastHdr && Number.isInteger(lastHdr.index)) {
            peer.remoteChainHeight = Math.max(peer.remoteChainHeight, lastHdr.index);
          }
        }

        let needFullRestart = false;
        let syncedAny = false;

        if (fromIndex === 0) {
          if (peer._fullHeaderRequestId && requestId && requestId !== peer._fullHeaderRequestId) {
            return;
          }
          peer._pendingHeaderBuffer = [];
          for (const h of hdrs) {
            if (peer._pendingHeaderBuffer.length >= 100000) break;
            peer._pendingHeaderBuffer.push(h);
          }
          if (!hasMore) {
            const candidate = peer._pendingHeaderBuffer;
            peer._pendingHeaderBuffer = null;
            peer._retryingFullHeaders = false;
            peer._fullHeaderRequestId = null;
            const res = this.blockchain.replaceHeaders(candidate);
            if (res && res.replaced) {
              syncedAny = true;
            } else if (res && res.reason && !res.reason.includes('greater cumulative work')) {
              this.stats.securityBlockedCount += 1;
              this.emit('header:rejected', { peerId: peer.id, reason: res.reason });
            }
          }
        } else if (Array.isArray(peer._pendingHeaderBuffer)) {
          if (peer._fullHeaderRequestId && requestId !== peer._fullHeaderRequestId) {
            return;
          }
          if (fromIndex !== peer._pendingHeaderBuffer.length) {
            peer._pendingHeaderBuffer = null;
            peer._retryingFullHeaders = false;
            peer._fullHeaderRequestId = null;
            return;
          }
          for (const h of hdrs) {
            if (peer._pendingHeaderBuffer.length >= 100000) break;
            peer._pendingHeaderBuffer.push(h);
          }
          if (!hasMore) {
            const candidate = peer._pendingHeaderBuffer;
            peer._pendingHeaderBuffer = null;
            peer._retryingFullHeaders = false;
            peer._fullHeaderRequestId = null;
            const res = this.blockchain.replaceHeaders(candidate);
            if (res && res.replaced) {
              syncedAny = true;
            } else if (res && res.reason && !res.reason.includes('greater cumulative work')) {
              this.stats.securityBlockedCount += 1;
              this.emit('header:rejected', { peerId: peer.id, reason: res.reason });
            }
          }
        } else {
          for (const h of hdrs) {
            if (h && h.index <= this._getHeaderHeight()) {
              continue;
            }
            const res = this.blockchain.addHeader(h);
            if (res && res.added) {
              syncedAny = true;
            } else {
              const reason = res && res.reason ? res.reason : 'Header rejected';
              if (
                !peer._retryingFullHeaders &&
                (reason.includes('mismatch') || reason.includes('does not match') || reason.includes('Previous header'))
              ) {
                needFullRestart = true;
              } else {
                this.stats.securityBlockedCount += 1;
                this.emit('header:rejected', { peerId: peer.id, index: h ? h.index : null, reason });
              }
              break;
            }
          }
        }

        if (needFullRestart) {
          peer._retryingFullHeaders = true;
          peer._pendingHeaderBuffer = [];
          peer._fullHeaderRequestId = crypto.randomBytes(16).toString('hex');
          this.requestHeaders(peer.id, { fromIndex: 0, limit: 500, requestId: peer._fullHeaderRequestId });
          return;
        }

        if (syncedAny) {
          this.emit('headers:synced', {
            peerId: peer.id,
            nodeId: peer.nodeId,
            headerHeight: this._getHeaderHeight(),
            hasMore,
          });
        }

        if (hasMore && hdrs.length > 0) {
          this.requestHeaders(peer.id, {
            fromIndex: fromIndex + hdrs.length,
            limit: 500,
            requestId: requestId || crypto.randomBytes(16).toString('hex'),
          });
        }
        return;
      }

      case 'RESOLVE_NAME': {
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        if (this.operationMode === 'light') {
          const errOut = {
            errorType: 'LIGHT_NODE_NO_FULL_CHAIN',
            reason: 'LIGHT_NODE_NO_FULL_CHAIN',
            message: 'Light node does not serve full-chain name proofs',
          };
          if (requestId) errOut.requestId = requestId;
          this.sendToPeer(peer, 'ERROR', errOut);
          return;
        }

        const rawName = typeof payload.name === 'string' ? payload.name.trim().toLowerCase() : '';
        const tipHeight = this._getChainHeight();
        if (!isValidVirtualName(rawName)) {
          const out = { found: false, name: rawName, tipHeight };
          if (requestId) out.requestId = requestId;
          this._sendResponseWithLatency(peer, 'NAME_PROOF', out);
          return;
        }

        const record = this.blockchain.resolveName(rawName);
        if (!record) {
          const out = { found: false, name: rawName, tipHeight };
          if (requestId) out.requestId = requestId;
          this._sendResponseWithLatency(peer, 'NAME_PROOF', out);
          return;
        }

        const block = this.blockchain.chain[record.blockIndex];
        const tx = block && Array.isArray(block.transactions)
          ? block.transactions.find((t) => t && t.id === record.txId)
          : null;
        const mp = block && tx ? computeMerkleProof(block.transactions, record.txId) : null;
        if (!block || !tx || !mp) {
          const out = { found: false, name: rawName, tipHeight };
          if (requestId) out.requestId = requestId;
          this._sendResponseWithLatency(peer, 'NAME_PROOF', out);
          return;
        }

        const out = {
          found: true,
          name: rawName,
          blockIndex: record.blockIndex,
          txIndex: mp.txIndex,
          tx: typeof tx.toJSON === 'function' ? tx.toJSON() : tx,
          merkleProof: mp.proof,
          tipHeight,
        };
        if (requestId) out.requestId = requestId;
        this._sendResponseWithLatency(peer, 'NAME_PROOF', out);
        return;
      }

      case 'GET_PUBLIC_NAMES': {
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        if (this.operationMode === 'light') {
          const errOut = {
            errorType: 'LIGHT_NODE_NO_FULL_CHAIN',
            reason: 'LIGHT_NODE_NO_FULL_CHAIN',
            message: 'Light node does not serve public domain directory',
          };
          if (requestId) errOut.requestId = requestId;
          this.sendToPeer(peer, 'ERROR', errOut);
          return;
        }
        const limit = Number.isInteger(payload.limit) && payload.limit > 0
          ? Math.min(payload.limit, 200)
          : 100;
        const registry = typeof this.blockchain.getNameRegistry === 'function'
          ? this.blockchain.getNameRegistry()
          : {};
        const maxBytes = Math.max(4096, Math.floor(this.maxPayloadBytes * 0.8));
        const entries = [];
        let runningBytes = 128;

        for (const key of Object.keys(registry).sort()) {
          if (entries.length >= limit) break;
          const record = registry[key];
          if (!record || !isValidVirtualName(key)) continue;
          const block = this.blockchain.chain[record.blockIndex];
          const tx = block && Array.isArray(block.transactions)
            ? block.transactions.find((t) => t && t.id === record.txId)
            : null;
          if (!block || !tx) continue;
          const txJson = typeof tx.toJSON === 'function' ? tx.toJSON() : tx;
          const txData = txJson && txJson.data;
          if (!txData || txData.isPublic !== true || typeof txData.publicReadKey !== 'string') {
            continue;
          }
          const mp = computeMerkleProof(block.transactions, record.txId);
          if (!mp) continue;
          const entry = {
            name: key,
            blockIndex: record.blockIndex,
            txIndex: mp.txIndex,
            tx: txJson,
            merkleProof: mp.proof,
          };
          const itemBytes = Buffer.byteLength(JSON.stringify(entry), 'utf8') + 2;
          if (entries.length > 0 && runningBytes + itemBytes > maxBytes) {
            break;
          }
          entries.push(entry);
          runningBytes += itemBytes;
        }

        const out = {
          entries,
          tipHeight: this._getChainHeight(),
        };
        if (requestId) out.requestId = requestId;
        this._sendResponseWithLatency(peer, 'PUBLIC_NAMES', out);
        return;
      }

      case 'PUBLIC_NAMES': {
        return;
      }

      case 'NAME_PROOF': {
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        const waiter = requestId ? this.pendingNameWaiters.get(requestId) : null;
        if (!waiter) return;

        this.pendingNameWaiters.delete(requestId);
        clearTimeout(waiter.timer);

        if (payload.found === false) {
          waiter.resolve({ found: false, tipHeight: payload.tipHeight ?? null });
          return;
        }

        const proofName = typeof payload.name === 'string' ? payload.name.trim().toLowerCase() : '';
        if (!proofName || proofName !== waiter.name) {
          this.stats.securityBlockedCount += 1;
          waiter.reject(new Error('NAME_PROOF domain name mismatch'));
          return;
        }

        const applied = this.blockchain.applyVerifiedNameProof({
          tx: payload.tx,
          blockIndex: payload.blockIndex,
          txIndex: payload.txIndex,
          merkleProof: payload.merkleProof,
        });
        if (!applied || !applied.applied) {
          this.stats.securityBlockedCount += 1;
          waiter.reject(new Error((applied && applied.reason) || 'Invalid NAME_PROOF'));
          return;
        }

        waiter.resolve({ found: true, record: applied.record });
        return;
      }

      case 'GET_BLOCK': {
        if (this.operationMode === 'light') {
          return;
        }
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        let found = null;
        if (Number.isInteger(payload.index) && payload.index >= 0 && payload.index < this.blockchain.chain.length) {
          found = this.blockchain.chain[payload.index];
        } else if (typeof payload.hash === 'string') {
          found = this.blockchain.chain.find((b) => b.hash === payload.hash) || null;
        }

        if (found) {
          const out = {
            block: typeof found.toJSON === 'function' ? found.toJSON() : found,
            originNodeId: this.nodeId,
          };
          if (requestId) out.requestId = requestId;
          this._sendResponseWithLatency(peer, 'BLOCK', out);
          return;
        }

        if (ttl > 0 && requestId) {
          const nextHops = [...hops, this.nodeId];
          const forwarded = this._forwardToOtherPeers(
            'GET_BLOCK',
            { index: payload.index, hash: payload.hash, requestId, ttl: ttl - 1, hops: nextHops },
            peer.id,
            new Set(nextHops)
          );
          if (forwarded > 0) {
            this._recordRelay(requestId, {
              fromPeerId: peer.id,
              type: 'BLOCK',
              expectedHash: typeof payload.hash === 'string' ? payload.hash : null,
            });
          }
        }
        return;
      }

      case 'BLOCK': {
        const blockData = payload && payload.block;
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        if (requestId) {
          const relay = this._takeRelay(requestId);
          if (relay && relay.type === 'BLOCK') {
            if (!relay.expectedHash || (blockData && blockData.hash === relay.expectedHash)) {
              const target = this.peers.get(relay.fromPeerId);
              if (target && !target.closed) {
                this.sendToPeer(target, 'BLOCK', {
                  block: blockData,
                  requestId,
                  originNodeId: payload.originNodeId || peer.nodeId,
                });
                this.stats.relayedMessages += 1;
              }
            }
          }
        }
        if (blockData && typeof blockData === 'object') {
          this.emit('block:fetched', {
            peerId: peer.id,
            originNodeId: payload.originNodeId || peer.nodeId,
            requestId,
            block: blockData,
          });
          if (blockData.index === this._getChainHeight() + 1) {
            this.blockchain.addBlock(blockData);
          }
        }
        return;
      }

      case 'NEW_TX': {
        if (this.operationMode === 'light') {
          return;
        }
        const txData = payload && payload.tx ? payload.tx : payload;
        if (!txData || typeof txData !== 'object') {
          throw new Error('NEW_TX payload must be a transaction object');
        }
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        let addedTx = null;
        try {
          addedTx = this.blockchain.addTransaction(txData);
        } catch (err) {
          this.emit('tx:rejected', { peerId: peer.id, reason: err.message });
          return;
        }
        if (addedTx && addedTx.added !== false) {
          const txJson = typeof addedTx.toJSON === 'function' ? addedTx.toJSON() : txData;
          this.emit('tx:received', { peerId: peer.id, tx: txJson });
          if (ttl > 0) {
            const nextHops = [...hops, this.nodeId];
            this._forwardToOtherPeers(
              'NEW_TX',
              { tx: txJson, ttl: ttl - 1, hops: nextHops },
              peer.id,
              new Set(nextHops)
            );
          }
        }
        return;
      }

      case 'NEW_BLOCK': {
        const blockData = payload && payload.block ? payload.block : payload;
        if (!blockData || typeof blockData !== 'object') {
          throw new Error('NEW_BLOCK payload must be a block object');
        }
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        if (this.operationMode === 'light') {
          const localHeaderHeight = this._getHeaderHeight();
          let header;
          try {
            header = extractBlockHeader(blockData);
          } catch (_err) {
            return;
          }
          const res = this.blockchain.addHeader(header);
          if (res && res.added) {
            peer.remoteChainHeight = Math.max(peer.remoteChainHeight, header.index ?? localHeaderHeight + 1);
            this.emit('header:received', { peerId: peer.id, header: res.header });
          } else if (Number.isInteger(header.index) && header.index > localHeaderHeight + 1) {
            this.requestHeaders(peer.id, { fromIndex: localHeaderHeight + 1, limit: 500 });
          }
          return;
        }

        const localHeight = this._getChainHeight();
        const res = this.blockchain.addBlock(blockData);
        if (res && res.added) {
          peer.remoteChainHeight = Math.max(peer.remoteChainHeight, blockData.index ?? localHeight + 1);
          const blockJson = res.block && typeof res.block.toJSON === 'function' ? res.block.toJSON() : blockData;
          this.emit('block:received', { peerId: peer.id, block: blockJson });
          if (ttl > 0) {
            const nextHops = [...hops, this.nodeId];
            this._forwardToOtherPeers(
              'NEW_BLOCK',
              { block: blockJson, ttl: ttl - 1, hops: nextHops },
              peer.id,
              new Set(nextHops)
            );
          }
        } else {
          this.emit('block:rejected', {
            peerId: peer.id,
            index: blockData.index,
            reason: res ? res.reason : 'Rejected',
          });
          if (Number.isInteger(blockData.index) && blockData.index > localHeight + 1) {
            this.requestChain(peer.id);
          }
        }
        return;
      }

      case 'NEW_MANIFEST':
      case 'MANIFEST': {
        if (!payload || typeof payload !== 'object' || !payload.manifest) {
          return;
        }
        if (type === 'NEW_MANIFEST' && this.operationMode === 'light') {
          return;
        }
        const contentHash = assertSafeHash(payload.contentHash, 'contentHash');
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        const hops = this._normalizeHops(payload.hops);
        if (type === 'NEW_MANIFEST' && hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        const waiter = requestId ? this.pendingManifestWaiters.get(requestId) : null;
        if (this.operationMode === 'light' && (!waiter || waiter.expectedHash !== contentHash)) {
          return;
        }

        const useTemporary = Boolean(this.operationMode === 'light' || (waiter && waiter.temporary));
        const existed = this.storage.hasManifest(contentHash);
        const saved = useTemporary && typeof this.storage.cacheManifest === 'function'
          ? this.storage.cacheManifest(contentHash, payload.manifest)
          : this.storage.saveManifest(payload.manifest, contentHash);
        const isNew = !existed;

        this.emit('manifest:received', {
          peerId: peer.id,
          originNodeId: payload.originNodeId || peer.nodeId,
          requestId,
          contentHash: saved.contentHash,
          manifest: saved.manifest,
          isNew,
        });

        if (requestId) {
          if (waiter && waiter.expectedHash === saved.contentHash) {
            this.pendingManifestWaiters.delete(requestId);
            clearTimeout(waiter.timer);
            waiter.resolve({
              contentHash: saved.contentHash,
              manifest: saved.manifest,
              fromPeerId: peer.id,
              fromNodeId: peer.nodeId,
              originNodeId: payload.originNodeId || peer.nodeId,
            });
            return;
          }
          const relay = this._takeRelay(requestId);
          if (relay && relay.type === 'MANIFEST' && relay.expectedHash === saved.contentHash) {
            const target = this.peers.get(relay.fromPeerId);
            if (target && !target.closed) {
              this.sendToPeer(target, 'MANIFEST', {
                contentHash: saved.contentHash,
                manifest: saved.manifest,
                requestId,
                originNodeId: payload.originNodeId || peer.nodeId,
              });
              this.stats.relayedMessages += 1;
            }
            return;
          }
        }

        if (type === 'NEW_MANIFEST' && isNew && ttl > 0 && this.operationMode === 'full') {
          const nextHops = [...hops, this.nodeId];
          this._forwardToOtherPeers(
            'NEW_MANIFEST',
            { contentHash: saved.contentHash, manifest: saved.manifest, ttl: ttl - 1, hops: nextHops },
            peer.id,
            new Set(nextHops)
          );
        }

        if (type === 'NEW_MANIFEST' && !requestId && this.operationMode === 'full') {
          const missing = this.storage.getMissingChunks(saved.contentHash);
          for (const hash of missing) {
            this.sendToPeer(peer, 'GET_CHUNK', {
              hash,
              requestId: crypto.randomBytes(16).toString('hex'),
              ttl: this.maxRelayTtl,
              hops: [this.nodeId],
            });
          }
        }
        return;
      }

      case 'GET_MANIFEST': {
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        if (this.operationMode === 'light') {
          const errOut = {
            errorType: 'LIGHT_NODE_NO_STORAGE',
            reason: 'LIGHT_NODE_NO_STORAGE',
            message: 'Light node does not serve manifests',
          };
          if (requestId) errOut.requestId = requestId;
          this.sendToPeer(peer, 'ERROR', errOut);
          return;
        }
        const contentHash = assertSafeHash(payload.contentHash, 'contentHash');
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        if (this.storage.hasManifest(contentHash)) {
          const manifest = this.storage.getManifest(contentHash);
          if (manifest) {
            const out = { contentHash, manifest, originNodeId: this.nodeId };
            if (requestId) out.requestId = requestId;
            this._sendResponseWithLatency(peer, 'MANIFEST', out);
          }
          return;
        }

        if (ttl > 0 && requestId) {
          const nextHops = [...hops, this.nodeId];
          const forwarded = this._forwardToOtherPeers(
            'GET_MANIFEST',
            { contentHash, requestId, ttl: ttl - 1, hops: nextHops },
            peer.id,
            new Set(nextHops)
          );
          if (forwarded > 0) {
            this._recordRelay(requestId, {
              fromPeerId: peer.id,
              type: 'MANIFEST',
              expectedHash: contentHash,
            });
          }
        }
        return;
      }

      case 'NEW_CHUNK':
      case 'CHUNK': {
        if (type === 'NEW_CHUNK' && this.operationMode === 'light') {
          return;
        }
        const hash = assertSafeHash(payload.hash, 'hash');
        const data = payload && payload.data;
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        const hops = this._normalizeHops(payload.hops);
        if (type === 'NEW_CHUNK' && hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        if (typeof data !== 'string') {
          throw new Error('Invalid chunk data');
        }
        const buf = Buffer.from(data, 'base64');
        if (sha256(buf) !== hash) {
          this.stats.chunkVerificationFailures += 1;
          this.stats.securityBlockedCount += 1;
          this.stats.invalidMessages += 1;
          peer.violations += 1;
          this.emit('chunk:verification_failed', {
            peerId: peer.id,
            nodeId: peer.nodeId,
            hash,
            requestId,
            reason: 'SHA256_MISMATCH',
            violations: peer.violations,
          });
          if (requestId) {
            const waiter = this.pendingChunkWaiters.get(requestId);
            if (waiter) {
              this.pendingChunkWaiters.delete(requestId);
              clearTimeout(waiter.timer);
              waiter.reject(new Error('Chunk SHA-256 verification failed'));
            }
            this._takeRelay(requestId);
          }
          if (peer.violations >= this.rateLimitConfig.maxViolations) {
            this._closePeer(peer, 1008, 'Security policy violations exceeded');
          }
          return;
        }

        if (type === 'CHUNK' && requestId) {
          const waiter = this.pendingChunkWaiters.get(requestId);
          if (waiter && waiter.expectedHash === hash) {
            this.pendingChunkWaiters.delete(requestId);
            clearTimeout(waiter.timer);
            const useTemporary = Boolean(this.operationMode === 'light' || waiter.temporary);
            const res = this.storage.writeNetworkChunk(hash, buf, {
              requireInManifest: true,
              temporary: useTemporary,
            });
            this.emit('chunk:received', {
              peerId: peer.id,
              originNodeId: payload.originNodeId || peer.nodeId,
              requestId,
              hash,
              size: buf.length,
              stored: Boolean(res && res.stored),
              deduplicated: Boolean(res && res.deduplicated),
            });
            waiter.resolve({
              hash,
              size: buf.length,
              fromPeerId: peer.id,
              fromNodeId: peer.nodeId,
              originNodeId: payload.originNodeId || peer.nodeId,
            });
            return;
          }

          if (this.operationMode === 'light') {
            return;
          }

          const relay = this._takeRelay(requestId);
          if (relay && relay.type === 'CHUNK' && relay.expectedHash === hash) {
            const target = this.peers.get(relay.fromPeerId);
            if (target && !target.closed) {
              this.sendToPeer(target, 'CHUNK', {
                hash,
                data,
                requestId,
                originNodeId: payload.originNodeId || peer.nodeId,
              });
              this.stats.relayedMessages += 1;
            }
            return;
          }
        }

        if (this.operationMode === 'light') {
          return;
        }

        if (!this.storage.isChunkReferencedByManifest(hash)) {
          this.stats.securityBlockedCount += 1;
          this.emit('peer:security_blocked', {
            peerId: peer.id,
            nodeId: peer.nodeId,
            reason: 'CHUNK_NOT_IN_MANIFEST',
          });
          const errPayload = {
            errorType: 'SECURITY_BLOCKED',
            reason: 'CHUNK_NOT_IN_MANIFEST',
            message: 'Chunk is not referenced by any manifest',
          };
          if (requestId) errPayload.requestId = requestId;
          this.sendToPeer(peer, 'ERROR', errPayload);
          return;
        }

        const res = this.storage.writeNetworkChunk(hash, buf, { requireInManifest: true });
        this.emit('chunk:received', {
          peerId: peer.id,
          originNodeId: payload.originNodeId || peer.nodeId,
          requestId,
          hash,
          size: buf.length,
          stored: Boolean(res && res.stored),
          deduplicated: Boolean(res && res.deduplicated),
        });

        if (type === 'NEW_CHUNK' && res && res.stored && !res.deduplicated && ttl > 0) {
          const nextHops = [...hops, this.nodeId];
          this._forwardToOtherPeers(
            'NEW_CHUNK',
            { hash, data, ttl: ttl - 1, hops: nextHops },
            peer.id,
            new Set(nextHops)
          );
        }
        return;
      }

      case 'GET_CHUNK': {
        const requestId = typeof payload.requestId === 'string' ? payload.requestId : null;
        if (this.operationMode === 'light') {
          const errOut = {
            errorType: 'LIGHT_NODE_NO_STORAGE',
            reason: 'LIGHT_NODE_NO_STORAGE',
            message: 'Light node does not serve chunks',
          };
          if (requestId) errOut.requestId = requestId;
          this.sendToPeer(peer, 'ERROR', errOut);
          return;
        }
        const hash = assertSafeHash(payload.hash, 'hash');
        const hops = this._normalizeHops(payload.hops);
        if (hops.includes(this.nodeId)) return;
        const ttl = this._normalizeTtl(payload.ttl);

        const inManifest = this.storage.isChunkReferencedByManifest(hash);
        if (inManifest) {
          const chunkBuf = this.storage.readNetworkChunk(hash, { requireInManifest: true });
          if (chunkBuf) {
            const out = { hash, data: chunkBuf.toString('base64'), originNodeId: this.nodeId };
            if (requestId) out.requestId = requestId;
            this._sendResponseWithLatency(peer, 'CHUNK', out);
            return;
          }
        }

        if (ttl > 0 && requestId) {
          const nextHops = [...hops, this.nodeId];
          const forwarded = this._forwardToOtherPeers(
            'GET_CHUNK',
            { hash, requestId, ttl: ttl - 1, hops: nextHops },
            peer.id,
            new Set(nextHops)
          );
          if (forwarded > 0) {
            this._recordRelay(requestId, {
              fromPeerId: peer.id,
              type: 'CHUNK',
              expectedHash: hash,
            });
            return;
          }
        }

        if (!inManifest) {
          this.stats.securityBlockedCount += 1;
          this.emit('peer:security_blocked', {
            peerId: peer.id,
            nodeId: peer.nodeId,
            reason: 'CHUNK_NOT_IN_MANIFEST',
          });
          const errPayload = {
            errorType: 'CHUNK_NOT_IN_MANIFEST',
            reason: 'CHUNK_NOT_IN_MANIFEST',
            message: 'Requested chunk is not referenced by any manifest',
          };
          if (requestId) errPayload.requestId = requestId;
          this.sendToPeer(peer, 'ERROR', errPayload);
        }
        return;
      }

      case 'ONION_CELL': {
        this._handleOnionCell(peer, payload);
        return;
      }

      case 'ONION_REPLY': {
        this._handleOnionReply(peer, payload);
        return;
      }

      case 'RELAY_SEND': {
        this._handleRelaySend(peer, payload);
        return;
      }

      case 'RELAY_ACK': {
        this._handleRelayAck(peer, payload);
        return;
      }

      case 'RELAY_DELIVER': {
        this._handleRelayDeliver(peer, payload);
        return;
      }

      case 'RELAY_POLL': {
        this._handleRelayPoll(peer, payload);
        return;
      }

      default:
        this._recordSecurityBlock(peer, 'DISALLOWED_MESSAGE_TYPE', 'Message type is not allowed');
    }
  }

  _resolvePeer(peerOrId) {
    if (!peerOrId) return null;
    if (typeof peerOrId === 'string') {
      return this.peers.get(peerOrId) || null;
    }
    return peerOrId;
  }

  sendToPeer(peerOrId, type, payload = {}, msgId = null) {
    const peer = this._resolvePeer(peerOrId);
    if (!peer || peer.closed || peer.socket.destroyed) return false;

    const id = msgId || crypto.randomBytes(16).toString('hex');
    this._markSeen(id);
    const envelope = JSON.stringify({
      type,
      id,
      payload,
      timestamp: Date.now(),
    });

    const ok = this._sendRawFrame(peer, envelope, OPCODES.TEXT);
    if (ok) {
      this.stats.messagesSent += 1;
    }
    return ok;
  }

  broadcast(type, payload = {}, excludePeerId = null, msgId = null) {
    const id = msgId || crypto.randomBytes(16).toString('hex');
    this._markSeen(id);
    const envelope = JSON.stringify({
      type,
      id,
      payload,
      timestamp: Date.now(),
    });
    const payloadBuf = Buffer.from(envelope, 'utf8');

    let count = 0;
    for (const peer of this.peers.values()) {
      if (peer.closed || !peer.handshaked) continue;
      if (excludePeerId && peer.id === excludePeerId) continue;
      if (this._sendRawFrame(peer, payloadBuf, OPCODES.TEXT)) {
        this.stats.messagesSent += 1;
        count += 1;
      }
    }
    return count;
  }

  broadcastTransaction(tx) {
    const txJson = tx && typeof tx.toJSON === 'function' ? tx.toJSON() : tx;
    return this.broadcast('NEW_TX', { tx: txJson, ttl: this.maxRelayTtl, hops: [this.nodeId] });
  }

  broadcastBlock(block) {
    const blockJson = block && typeof block.toJSON === 'function' ? block.toJSON() : block;
    return this.broadcast('NEW_BLOCK', { block: blockJson, ttl: this.maxRelayTtl, hops: [this.nodeId] });
  }

  broadcastManifest(contentHash, manifest) {
    return this.broadcast('NEW_MANIFEST', { contentHash, manifest, ttl: this.maxRelayTtl, hops: [this.nodeId] });
  }

  broadcastChunk(hash, dataBuffer) {
    const buf = Buffer.isBuffer(dataBuffer) ? dataBuffer : Buffer.from(dataBuffer);
    return this.broadcast('NEW_CHUNK', { hash, data: buf.toString('base64'), ttl: this.maxRelayTtl, hops: [this.nodeId] });
  }

  requestChain(peerId = null) {
    if (peerId) {
      return this.sendToPeer(peerId, 'GET_CHAIN', {}) ? 1 : 0;
    }
    return this.broadcast('GET_CHAIN', {});
  }

  requestChainFromFullPeers() {
    let count = 0;
    for (const peer of this.peers.values()) {
      if (peer.closed || !peer.handshaked || peer.operationMode === 'light') continue;
      if (this.sendToPeer(peer, 'GET_CHAIN', {})) {
        count += 1;
      }
    }
    return count;
  }

  requestHeaders(peerId = null, { fromIndex = null, limit = 500, requestId = null } = {}) {
    const start = Number.isInteger(fromIndex) && fromIndex >= 0
      ? fromIndex
      : this._getHeaderHeight() + 1;
    const clampedLimit = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 500) : 500;
    const reqId = typeof requestId === 'string' && requestId ? requestId : crypto.randomBytes(16).toString('hex');
    const payload = { fromIndex: start, limit: clampedLimit, requestId: reqId };
    if (peerId) {
      return this.sendToPeer(peerId, 'GET_HEADERS', payload) ? 1 : 0;
    }
    let count = 0;
    for (const peer of this.peers.values()) {
      if (peer.closed || !peer.handshaked) continue;
      if (this.sendToPeer(peer, 'GET_HEADERS', payload)) {
        count += 1;
      }
    }
    return count;
  }

  requestManifest(contentHash, peerId = null) {
    assertSafeHash(contentHash, 'contentHash');
    const payload = {
      contentHash,
      requestId: crypto.randomBytes(16).toString('hex'),
      ttl: this.maxRelayTtl,
      hops: [this.nodeId],
    };
    if (peerId) {
      return this.sendToPeer(peerId, 'GET_MANIFEST', payload) ? 1 : 0;
    }
    return this.broadcast('GET_MANIFEST', payload);
  }

  requestChunk(hash, peerId = null) {
    assertSafeHash(hash, 'hash');
    const payload = {
      hash,
      requestId: crypto.randomBytes(16).toString('hex'),
      ttl: this.maxRelayTtl,
      hops: [this.nodeId],
    };
    if (peerId) {
      return this.sendToPeer(peerId, 'GET_CHUNK', payload) ? 1 : 0;
    }
    return this.broadcast('GET_CHUNK', payload);
  }

  getPeersByLatency() {
    const list = [];
    for (const p of this.peers.values()) {
      if (!p.closed && p.handshaked) list.push(p);
    }
    list.sort((a, b) => {
      const ra = a.rttMs !== null ? a.rttMs : Infinity;
      const rb = b.rttMs !== null ? b.rttMs : Infinity;
      if (ra !== rb) return ra - rb;
      return String(a.nodeId || '').localeCompare(String(b.nodeId || ''));
    });
    return list;
  }

  _requestManifestFromPeer(peer, contentHash, timeoutMs, { temporary = null } = {}) {
    const requestId = crypto.randomBytes(16).toString('hex');
    const useTemporary = temporary !== null && temporary !== undefined
      ? Boolean(temporary)
      : (this.operationMode === 'light');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingManifestWaiters.delete(requestId)) {
          reject(new Error('Manifest request timeout'));
        }
      }, timeoutMs);
      timer.unref();

      this.pendingManifestWaiters.set(requestId, {
        expectedHash: contentHash,
        peerId: peer.id,
        temporary: useTemporary,
        timer,
        resolve,
        reject,
      });

      const sent = this.sendToPeer(peer, 'GET_MANIFEST', {
        contentHash,
        requestId,
        ttl: this.maxRelayTtl,
        hops: [this.nodeId],
      });
      if (!sent) {
        this.pendingManifestWaiters.delete(requestId);
        clearTimeout(timer);
        reject(new Error('Failed to send GET_MANIFEST'));
      }
    });
  }

  _requestChunkFromPeer(peer, hash, timeoutMs, { temporary = null } = {}) {
    const requestId = crypto.randomBytes(16).toString('hex');
    const useTemporary = temporary !== null && temporary !== undefined
      ? Boolean(temporary)
      : (this.operationMode === 'light');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingChunkWaiters.delete(requestId)) {
          reject(new Error('Chunk request timeout'));
        }
      }, timeoutMs);
      timer.unref();

      this.pendingChunkWaiters.set(requestId, {
        expectedHash: hash,
        peerId: peer.id,
        temporary: useTemporary,
        timer,
        resolve,
        reject,
      });

      const sent = this.sendToPeer(peer, 'GET_CHUNK', {
        hash,
        requestId,
        ttl: this.maxRelayTtl,
        hops: [this.nodeId],
      });
      if (!sent) {
        this.pendingChunkWaiters.delete(requestId);
        clearTimeout(timer);
        reject(new Error('Failed to send GET_CHUNK'));
      }
    });
  }

  _requestNameFromPeer(peer, name, timeoutMs) {
    const requestId = crypto.randomBytes(16).toString('hex');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingNameWaiters.delete(requestId)) {
          reject(new Error('Name resolution request timeout'));
        }
      }, timeoutMs);
      timer.unref();

      this.pendingNameWaiters.set(requestId, {
        name,
        peerId: peer.id,
        timer,
        resolve,
        reject,
      });

      const sent = this.sendToPeer(peer, 'RESOLVE_NAME', {
        name,
        requestId,
      });
      if (!sent) {
        this.pendingNameWaiters.delete(requestId);
        clearTimeout(timer);
        reject(new Error('Failed to send RESOLVE_NAME'));
      }
    });
  }

  _getRelayFallbackCandidates({ requireFull = true, excludeNodeIds = new Set() } = {}) {
    const connectedRelays = new Map();
    for (const p of this.peers.values()) {
      if (p.closed || !p.handshaked || !p.nodeId) continue;
      if (p.operationMode === 'light' || p.relayCapable === false) continue;
      connectedRelays.set(p.nodeId, {
        peer: p,
        rttMs: p.rttMs !== null ? p.rttMs : 50,
      });
    }
    if (connectedRelays.size === 0) return [];

    const candidates = [];
    for (const kp of this.knownPeers.values()) {
      if (!kp || !kp.nodeId || kp.nodeId === this.nodeId) continue;
      if (excludeNodeIds.has(kp.nodeId) || this._isConnectedToNodeId(kp.nodeId)) continue;
      if (requireFull && kp.mode === 'light') continue;
      if (!validateOnionPublicKey(kp.onionPublicKey)) continue;
      if (!Array.isArray(kp.viaRelayNodeIds) || kp.viaRelayNodeIds.length === 0) continue;

      let bestRelay = null;
      let bestCompositeRtt = Infinity;
      const targetRtt = typeof kp.rttMs === 'number' && Number.isFinite(kp.rttMs) ? kp.rttMs : 50;
      for (const rId of kp.viaRelayNodeIds) {
        const rel = connectedRelays.get(rId);
        if (!rel) continue;
        const composite = rel.rttMs + targetRtt;
        if (composite < bestCompositeRtt) {
          bestCompositeRtt = composite;
          bestRelay = rel;
        }
      }
      if (bestRelay) {
        candidates.push({
          targetNodeId: kp.nodeId,
          relayNodeId: bestRelay.peer.nodeId,
          compositeRttMs: bestCompositeRtt,
        });
      }
    }

    candidates.sort((a, b) => {
      if (a.compositeRttMs !== b.compositeRttMs) return a.compositeRttMs - b.compositeRttMs;
      return a.targetNodeId.localeCompare(b.targetNodeId);
    });
    return candidates.slice(0, MAX_RELAY_FALLBACK_CANDIDATES);
  }

  async resolveName(name, { timeoutMs = 10000, perPeerTimeoutMs = 2000 } = {}) {
    if (typeof name !== 'string') return null;
    const norm = name.trim().toLowerCase();
    if (!isValidVirtualName(norm)) return null;

    const deadline = Date.now() + timeoutMs;
    const directCandidates = this.getPeersByLatency().filter((p) => p.operationMode !== 'light');

    for (const peer of directCandidates) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      try {
        const res = await this._requestNameFromPeer(peer, norm, Math.min(perPeerTimeoutMs, remaining));
        if (res && res.found && res.record) {
          return res.record;
        }
      } catch (_err) {
        // Fallback to next peer
      }
    }

    const relayCandidates = this._getRelayFallbackCandidates({ requireFull: true });
    for (const cand of relayCandidates) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      try {
        const res = await this.resolveNameViaRelay(cand.targetNodeId, norm, {
          relayNodeId: cand.relayNodeId,
          timeoutMs: Math.min(perPeerTimeoutMs, remaining),
        });
        if (res && res.found && res.record) {
          return res.record;
        }
      } catch (_err) {
        // Fallback to next relay target
      }
    }

    return null;
  }

  async syncContent(contentHash, { timeoutMs = 15000, perPeerTimeoutMs = 2000, temporary = null } = {}) {
    assertSafeHash(contentHash, 'contentHash');

    const isTemporary = temporary !== null && temporary !== undefined
      ? Boolean(temporary)
      : (this.operationMode === 'light');
    const hasPin = typeof this.storage.pinManifest === 'function' && typeof this.storage.unpinManifest === 'function';
    if (hasPin) {
      this.storage.pinManifest(contentHash);
    }

    try {
      const deadline = Date.now() + timeoutMs;
      const sources = {};
      const peerOrderUsed = [];
      let fallbacksTriggered = 0;
      let fetchedChunks = 0;

      if (!this.storage.hasManifest(contentHash)) {
        const failedDirect = new Set();
        const failedRelay = new Set();
        while (!this.storage.hasManifest(contentHash) && Date.now() < deadline) {
          const directCandidates = this.getPeersByLatency().filter(
            (p) => p.operationMode !== 'light' && !failedDirect.has(p.nodeId)
          );
          for (const peer of directCandidates) {
            if (this.storage.hasManifest(contentHash)) break;
            const remaining = deadline - Date.now();
            if (remaining <= 0) break;
            if (!peerOrderUsed.includes(peer.nodeId)) peerOrderUsed.push(peer.nodeId);
            try {
              await this._requestManifestFromPeer(peer, contentHash, Math.min(perPeerTimeoutMs, remaining), {
                temporary: isTemporary,
              });
              break;
            } catch (_err) {
              failedDirect.add(peer.nodeId);
              fallbacksTriggered += 1;
            }
          }

          if (!this.storage.hasManifest(contentHash) && Date.now() < deadline) {
            const relayCandidates = this._getRelayFallbackCandidates({
              requireFull: true,
              excludeNodeIds: failedRelay,
            });
            for (const cand of relayCandidates) {
              if (this.storage.hasManifest(contentHash)) break;
              const remaining = deadline - Date.now();
              if (remaining <= 0) break;
              if (!peerOrderUsed.includes(cand.targetNodeId)) peerOrderUsed.push(cand.targetNodeId);
              try {
                const res = await this.requestManifestViaRelay(cand.targetNodeId, contentHash, {
                  relayNodeId: cand.relayNodeId,
                  timeoutMs: Math.min(perPeerTimeoutMs, remaining),
                });
                if (isTemporary && typeof this.storage.cacheManifest === 'function') {
                  this.storage.cacheManifest(contentHash, res.manifest);
                } else {
                  this.storage.saveManifest(res.manifest, contentHash);
                }
                break;
              } catch (_err) {
                failedRelay.add(cand.targetNodeId);
                fallbacksTriggered += 1;
              }
            }
          }

          if (!this.storage.hasManifest(contentHash) && Date.now() < deadline) {
            failedDirect.clear();
            failedRelay.clear();
            await new Promise((r) => setTimeout(r, 100));
          }
        }
        if (!this.storage.hasManifest(contentHash)) {
          throw new Error(`Timeout (${timeoutMs}ms) waiting for manifest ${contentHash}`);
        }
      }

      const manifest = this.storage.getManifest(contentHash);
      const missing = this.storage.getMissingChunks(contentHash);

      for (const chunkHash of missing) {
        if (!this.storage.isChunkReferencedByManifest(chunkHash)) continue;
        let obtained = this.storage.hasChunk(chunkHash);
        const failedDirect = new Set();
        const failedRelay = new Set();

        while (!obtained && Date.now() < deadline) {
          const directCandidates = this.getPeersByLatency().filter(
            (p) => p.operationMode !== 'light' && !failedDirect.has(p.nodeId)
          );
          for (const peer of directCandidates) {
            if (this.storage.hasChunk(chunkHash)) {
              obtained = true;
              break;
            }
            const remaining = deadline - Date.now();
            if (remaining <= 0) break;
            if (!peerOrderUsed.includes(peer.nodeId)) peerOrderUsed.push(peer.nodeId);
            try {
              const res = await this._requestChunkFromPeer(peer, chunkHash, Math.min(perPeerTimeoutMs, remaining), {
                temporary: isTemporary,
              });
              sources[chunkHash] = res.originNodeId || res.fromNodeId || peer.nodeId;
              fetchedChunks += 1;
              obtained = true;
              break;
            } catch (_err) {
              failedDirect.add(peer.nodeId);
              fallbacksTriggered += 1;
            }
          }

          if (!obtained && Date.now() < deadline) {
            const relayCandidates = this._getRelayFallbackCandidates({
              requireFull: true,
              excludeNodeIds: failedRelay,
            });
            for (const cand of relayCandidates) {
              if (this.storage.hasChunk(chunkHash)) {
                obtained = true;
                break;
              }
              const remaining = deadline - Date.now();
              if (remaining <= 0) break;
              if (!peerOrderUsed.includes(cand.targetNodeId)) peerOrderUsed.push(cand.targetNodeId);
              try {
                const res = await this.requestChunkViaRelay(cand.targetNodeId, chunkHash, {
                  relayNodeId: cand.relayNodeId,
                  timeoutMs: Math.min(perPeerTimeoutMs, remaining),
                });
                this.storage.writeNetworkChunk(chunkHash, res.buffer, {
                  requireInManifest: true,
                  temporary: isTemporary,
                });
                sources[chunkHash] = cand.targetNodeId;
                fetchedChunks += 1;
                obtained = true;
                break;
              } catch (_err) {
                failedRelay.add(cand.targetNodeId);
                fallbacksTriggered += 1;
              }
            }
          }

          if (!obtained && Date.now() < deadline) {
            failedDirect.clear();
            failedRelay.clear();
            await new Promise((r) => setTimeout(r, 50));
          }
        }
        if (!obtained) {
          throw new Error(`Timeout (${timeoutMs}ms) waiting for chunk ${chunkHash} of ${contentHash}`);
        }
      }

      const verification = this.storage.verifyManifestAndChunks(contentHash);
      if (!verification.valid) {
        throw new Error(`Content verification failed for ${contentHash}: ${verification.errors.join('; ')}`);
      }

      return {
        contentHash,
        manifest,
        totalChunks: manifest.chunks.length,
        fetchedChunks,
        sources,
        peerOrderUsed,
        fallbacksTriggered,
        temporary: isTemporary,
        verified: true,
      };
    } finally {
      if (hasPin) {
        this.storage.unpinManifest(contentHash);
      }
    }
  }

  _prunePendingOnionRelays(now = Date.now()) {
    const cutoff = now - RELAY_TTL_MS;
    for (const [hopId, entry] of this.pendingOnionRelays.entries()) {
      if (entry.createdAt < cutoff) {
        if (Buffer.isBuffer(entry.replyKey)) entry.replyKey.fill(0);
        this.pendingOnionRelays.delete(hopId);
      }
    }
    while (this.pendingOnionRelays.size > 500) {
      const oldest = this.pendingOnionRelays.keys().next().value;
      if (oldest === undefined) break;
      const entry = this.pendingOnionRelays.get(oldest);
      if (entry && Buffer.isBuffer(entry.replyKey)) entry.replyKey.fill(0);
      this.pendingOnionRelays.delete(oldest);
    }
  }

  _executeOnionExitRequest(request) {
    if (request.type === 'GET_CHUNK') {
      const hash = assertSafeHash(request.hash, 'hash');
      if (!this.storage.isChunkReferencedByManifest(hash)) {
        return { ok: false, error: 'CHUNK_NOT_IN_MANIFEST' };
      }
      const chunkBuf = this.storage.readNetworkChunk(hash, { requireInManifest: true });
      if (!chunkBuf) {
        return { ok: false, error: 'CHUNK_NOT_FOUND' };
      }
      return { ok: true, hash, data: chunkBuf.toString('base64') };
    }
    if (request.type === 'GET_MANIFEST') {
      const contentHash = assertSafeHash(request.contentHash, 'contentHash');
      const manifest = this.storage.getManifest(contentHash);
      if (!manifest) {
        return { ok: false, error: 'MANIFEST_NOT_FOUND' };
      }
      return { ok: true, contentHash, manifest };
    }
    if (request.type === 'GET_DNS') {
      const record = this.blockchain.resolveName(request.name);
      if (!record) {
        return { ok: false, error: 'DOMAIN_NOT_FOUND' };
      }
      let isPublic = false;
      let title = null;
      let fileName = null;
      for (const blk of this.blockchain.chain) {
        const tx = (blk.transactions || []).find((t) => t.id === record.txId);
        if (tx && tx.data && typeof tx.data === 'object') {
          isPublic = Boolean(tx.data.isPublic && typeof tx.data.publicReadKey === 'string' && /^[a-f0-9]{64}$/.test(tx.data.publicReadKey));
          title = typeof tx.data.title === 'string' ? tx.data.title : null;
          fileName = typeof tx.data.fileName === 'string' ? sanitizeFileName(tx.data.fileName) : null;
          break;
        }
      }
      return {
        ok: true,
        name: record.name,
        contentHash: record.contentHash,
        blockIndex: record.blockIndex,
        isPublic,
        title,
        fileName,
      };
    }
    return { ok: false, error: 'FORBIDDEN_ONION_REQUEST' };
  }

  _handleOnionCell(peer, payload) {
    const hopId = payload && typeof payload.hopId === 'string' ? payload.hopId : '';
    if (!/^[a-f0-9]{16,64}$/.test(hopId) || !payload.cell) {
      this.stats.onionRejected += 1;
      this.stats.securityBlockedCount += 1;
      return;
    }

    let peeled;
    try {
      peeled = peelOnionCell(payload.cell, this._onionPrivateKey);
    } catch (_firstErr) {
      if (!this._prevOnionPrivateKey) {
        this.stats.onionRejected += 1;
        this.stats.securityBlockedCount += 1;
        return;
      }
      try {
        peeled = peelOnionCell(payload.cell, this._prevOnionPrivateKey);
      } catch (_secondErr) {
        this.stats.onionRejected += 1;
        this.stats.securityBlockedCount += 1;
        return;
      }
    }

    if (peeled.kind === 'RELAY' || peeled.kind === 'EXIT') {
      if (this.operationMode === 'light' || !this.relayCapable) {
        const errReply = wrapOnionReply({ ok: false, error: 'LIGHT_MODE_NO_RELAY' }, peeled.replyKey, { isWrapped: false });
        this.sendToPeer(peer, 'ONION_REPLY', { hopId, reply: errReply });
        this.stats.onionRejected += 1;
        return;
      }
    }

    if (peeled.kind === 'RELAY') {
      let nextPeer = null;
      for (const other of this.peers.values()) {
        if (!other.closed && other.handshaked && other.nodeId === peeled.nextNodeId) {
          nextPeer = other;
          break;
        }
      }
      if (!nextPeer) {
        const errReply = wrapOnionReply({ ok: false, error: 'NEXT_HOP_UNAVAILABLE' }, peeled.replyKey, { isWrapped: false });
        this.sendToPeer(peer, 'ONION_REPLY', { hopId, reply: errReply });
        return;
      }
      const nextHopId = crypto.randomBytes(16).toString('hex');
      this._prunePendingOnionRelays();
      this.pendingOnionRelays.set(nextHopId, {
        fromPeerId: peer.id,
        inboundHopId: hopId,
        replyKey: peeled.replyKey,
        createdAt: Date.now(),
      });
      this.sendToPeer(nextPeer, 'ONION_CELL', { hopId: nextHopId, cell: peeled.cell });
      this.stats.onionRelayed += 1;
      return;
    }

    if (peeled.kind === 'EXIT') {
      let resObj;
      try {
        resObj = this._executeOnionExitRequest(peeled.request);
      } catch (_err) {
        resObj = { ok: false, error: 'ONION_EXIT_ERROR' };
      }
      const encryptedReply = wrapOnionReply(resObj, peeled.replyKey, { isWrapped: false });
      this._sendResponseWithLatency(peer, 'ONION_REPLY', { hopId, reply: encryptedReply });
      this.stats.onionServed += 1;
    }
  }

  _handleOnionReply(peer, payload) {
    const hopId = payload && typeof payload.hopId === 'string' ? payload.hopId : '';
    if (!/^[a-f0-9]{16,64}$/.test(hopId) || !payload.reply) {
      this.stats.onionRejected += 1;
      return;
    }

    const waiter = this.pendingOnionWaiters.get(hopId);
    if (waiter) {
      this.pendingOnionWaiters.delete(hopId);
      clearTimeout(waiter.timer);
      try {
        const response = unwrapOnionReply(payload.reply, waiter.replyKeys);
        waiter.resolve({ response, hops: waiter.pathNodeIds.length, pathNodeIds: waiter.pathNodeIds });
      } catch (err) {
        this.stats.onionRejected += 1;
        waiter.reject(new Error(`Failed to unwrap onion reply: ${err.message}`));
      }
      return;
    }

    this._prunePendingOnionRelays();
    const relay = this.pendingOnionRelays.get(hopId);
    if (relay) {
      this.pendingOnionRelays.delete(hopId);
      const backPeer = this.peers.get(relay.fromPeerId);
      if (backPeer && !backPeer.closed) {
        const wrapped = wrapOnionReply(payload.reply, relay.replyKey, { isWrapped: true });
        this.sendToPeer(backPeer, 'ONION_REPLY', { hopId: relay.inboundHopId, reply: wrapped });
        this.stats.relayedMessages += 1;
      } else if (Buffer.isBuffer(relay.replyKey)) {
        relay.replyKey.fill(0);
      }
    }
  }

  async onionRequest(exitRequest, { targetNodeId = null, maxHops = ONION_MAX_HOPS, timeoutMs = 10000 } = {}) {
    const connected = [];
    for (const p of this.peers.values()) {
      if (
        !p.closed &&
        p.handshaked &&
        p.nodeId &&
        p.operationMode !== 'light' &&
        p.relayCapable !== false &&
        validateOnionPublicKey(p.onionPublicKey)
      ) {
        connected.push({ nodeId: p.nodeId, onionPublicKey: p.onionPublicKey, peer: p });
      }
    }
    if (connected.length === 0) {
      throw new Error('No onion-capable connected peers available');
    }

    const candidatesMap = new Map();
    for (const c of connected) {
      candidatesMap.set(c.nodeId, { nodeId: c.nodeId, onionPublicKey: c.onionPublicKey });
    }
    for (const kp of this.knownPeers.values()) {
      if (
        !candidatesMap.has(kp.nodeId) &&
        kp.mode !== 'light' &&
        kp.relayCapable !== false &&
        validateOnionPublicKey(kp.onionPublicKey)
      ) {
        candidatesMap.set(kp.nodeId, { nodeId: kp.nodeId, onionPublicKey: kp.onionPublicKey });
      }
    }

    const pathHops = selectOnionPath(Array.from(candidatesMap.values()), targetNodeId, {
      maxHops,
      excludeNodeIds: [this.nodeId],
    });
    if (pathHops.length === 0) {
      throw new Error('Unable to construct onion circuit to requested target');
    }

    // Ensure first hop is directly connected (if not, swap a directly connected peer into position 0)
    const connectedById = new Map(connected.map((c) => [c.nodeId, c]));
    let finalPath = pathHops;
    if (!connectedById.has(finalPath[0].nodeId)) {
      const idx = finalPath.findIndex((h) => connectedById.has(h.nodeId));
      if (idx !== -1 && idx < finalPath.length - 1) {
        finalPath = [finalPath[idx], ...finalPath.slice(0, idx), ...finalPath.slice(idx + 1)];
      } else {
        const directEntry = connected[crypto.randomInt(0, connected.length)];
        const rest = finalPath.filter((h) => h.nodeId !== directEntry.nodeId);
        finalPath = [{ nodeId: directEntry.nodeId, onionPublicKey: directEntry.onionPublicKey }, ...rest].slice(0, maxHops);
      }
    }

    const entryPeer = connectedById.get(finalPath[0].nodeId).peer;
    const packet = buildOnionPacket(finalPath, exitRequest, { maxHops });
    const hopId = crypto.randomBytes(16).toString('hex');

    const result = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const w = this.pendingOnionWaiters.get(hopId);
        if (w) {
          this.pendingOnionWaiters.delete(hopId);
          for (const k of w.replyKeys) {
            if (Buffer.isBuffer(k)) k.fill(0);
          }
          reject(new Error(`Onion circuit timeout (${timeoutMs}ms)`));
        }
      }, timeoutMs);
      timer.unref();

      this.pendingOnionWaiters.set(hopId, {
        replyKeys: packet.replyKeys,
        pathNodeIds: packet.pathNodeIds,
        timer,
        resolve,
        reject,
      });

      const sent = this.sendToPeer(entryPeer, 'ONION_CELL', { hopId, cell: packet.cell });
      if (!sent) {
        clearTimeout(timer);
        this.pendingOnionWaiters.delete(hopId);
        for (const k of packet.replyKeys) {
          if (Buffer.isBuffer(k)) k.fill(0);
        }
        reject(new Error('Failed to send onion cell to entry peer'));
      }
    });

    this.stats.onionCircuitsBuilt += 1;
    return result;
  }

  _pruneRelayMailbox(now = Date.now()) {
    for (const [toNodeId, bucket] of this.relayMailbox.entries()) {
      const kept = [];
      for (const item of bucket) {
        if (item.expiresAt > now) {
          kept.push(item);
        } else {
          this._relayMailboxBytes = Math.max(0, this._relayMailboxBytes - item.sizeBytes);
        }
      }
      if (kept.length === 0) {
        this.relayMailbox.delete(toNodeId);
      } else if (kept.length !== bucket.length) {
        this.relayMailbox.set(toNodeId, kept);
      }
    }
  }

  _enqueueRelayMailbox(toNodeId, envelope, expiresAt, sizeBytes) {
    this._pruneRelayMailbox(Date.now());
    const bucket = this.relayMailbox.get(toNodeId) || [];
    for (const existing of bucket) {
      if (existing.envelope && existing.envelope.msgId === envelope.msgId) {
        return { queued: true, deduplicated: true };
      }
    }

    let peerBytes = 0;
    for (const item of bucket) {
      peerBytes += item.sizeBytes;
    }

    if (bucket.length >= this.maxMailboxPerPeer || peerBytes + sizeBytes > this.maxMailboxBytesPerPeer) {
      return { queued: false, reason: 'MAILBOX_PEER_QUOTA_EXCEEDED' };
    }
    if (this._relayMailboxBytes + sizeBytes > this.maxMailboxTotalBytes) {
      return { queued: false, reason: 'MAILBOX_FULL' };
    }

    bucket.push({ envelope, expiresAt, sizeBytes });
    this.relayMailbox.set(toNodeId, bucket);
    this._relayMailboxBytes += sizeBytes;
    return { queued: true, deduplicated: false };
  }

  _drainRelayMailboxForPeer(peer) {
    if (!peer || peer.closed || !peer.handshaked || !peer.nodeId) return 0;
    const now = Date.now();
    this._pruneRelayMailbox(now);
    const bucket = this.relayMailbox.get(peer.nodeId);
    if (!bucket || bucket.length === 0) return 0;

    let drained = 0;
    const remaining = [];
    for (let i = 0; i < bucket.length; i += 1) {
      const item = bucket[i];
      if (item.expiresAt <= now) {
        this._relayMailboxBytes = Math.max(0, this._relayMailboxBytes - item.sizeBytes);
        continue;
      }
      if (this.sendToPeer(peer, 'RELAY_DELIVER', { envelope: item.envelope })) {
        this._relayMailboxBytes = Math.max(0, this._relayMailboxBytes - item.sizeBytes);
        this.stats.relayDelivered += 1;
        this.stats.relayedMessages += 1;
        drained += 1;
      } else {
        for (let j = i; j < bucket.length; j += 1) {
          remaining.push(bucket[j]);
        }
        break;
      }
    }

    if (remaining.length === 0) {
      this.relayMailbox.delete(peer.nodeId);
    } else {
      this.relayMailbox.set(peer.nodeId, remaining);
    }
    return drained;
  }

  _handleRelaySend(peer, payload) {
    const envelope = payload && payload.envelope;
    const msgId = envelope && typeof envelope.msgId === 'string' ? envelope.msgId : null;
    const toNodeId = envelope && typeof envelope.toNodeId === 'string' ? envelope.toNodeId : null;

    if (this.operationMode !== 'full' || !this.relayCapable) {
      this.stats.relayRejected += 1;
      this.sendToPeer(peer, 'RELAY_ACK', {
        msgId,
        toNodeId,
        status: 'rejected',
        reason: 'LIGHT_MODE_NO_RELAY',
      });
      return;
    }

    const outer = verifyRelayEnvelopeOuter(envelope);
    if (!outer.valid) {
      this.stats.relayRejected += 1;
      this.stats.securityBlockedCount += 1;
      this.sendToPeer(peer, 'RELAY_ACK', {
        msgId,
        toNodeId,
        status: 'rejected',
        reason: outer.reason || 'INVALID_RELAY_ENVELOPE',
      });
      return;
    }

    if (!this._recordKnownNodeKey(outer.fromNodeId, outer.fromPublicKey)) {
      this.stats.relayRejected += 1;
      this.stats.securityBlockedCount += 1;
      this.sendToPeer(peer, 'RELAY_ACK', {
        msgId: outer.msgId,
        toNodeId: outer.toNodeId,
        status: 'rejected',
        reason: 'NODE_KEY_MISMATCH',
      });
      return;
    }

    let targetPeer = null;
    for (const p of this.peers.values()) {
      if (!p.closed && p.handshaked && p.nodeId === outer.toNodeId) {
        targetPeer = p;
        break;
      }
    }

    if (targetPeer) {
      const sent = this.sendToPeer(targetPeer, 'RELAY_DELIVER', { envelope });
      if (sent) {
        this.stats.relayForwarded += 1;
        this.stats.relayedMessages += 1;
        this.sendToPeer(peer, 'RELAY_ACK', {
          msgId: outer.msgId,
          toNodeId: outer.toNodeId,
          status: 'delivered',
        });
        return;
      }
    }

    const sizeBytes = Buffer.byteLength(JSON.stringify(envelope), 'utf8');
    const effectiveExpiresAt = Math.min(outer.expiresAt, Date.now() + this.mailboxTtlMs);
    const queued = this._enqueueRelayMailbox(outer.toNodeId, envelope, effectiveExpiresAt, sizeBytes);
    if (!queued.queued) {
      this.stats.relayRejected += 1;
      this.sendToPeer(peer, 'RELAY_ACK', {
        msgId: outer.msgId,
        toNodeId: outer.toNodeId,
        status: 'rejected',
        reason: queued.reason,
      });
      return;
    }

    if (!queued.deduplicated) {
      this.stats.relayQueued += 1;
    }
    this.sendToPeer(peer, 'RELAY_ACK', {
      msgId: outer.msgId,
      toNodeId: outer.toNodeId,
      status: 'queued',
    });
  }

  _handleRelayAck(_peer, payload) {
    const msgId = payload && typeof payload.msgId === 'string' ? payload.msgId : null;
    const status = payload && typeof payload.status === 'string' ? payload.status : null;
    const reason = payload && typeof payload.reason === 'string' ? payload.reason : null;
    const toNodeId = payload && typeof payload.toNodeId === 'string' ? payload.toNodeId : null;

    if (msgId) {
      const waiter = this.pendingRelayAckWaiters.get(msgId);
      if (waiter) {
        this.pendingRelayAckWaiters.delete(msgId);
        clearTimeout(waiter.timer);
        if (status === 'rejected') {
          const err = new Error(reason || 'RELAY_REJECTED');
          err.reason = reason || 'RELAY_REJECTED';
          waiter.reject(err);
        } else {
          waiter.resolve({ msgId, toNodeId, status });
        }
      }
    }

    this.emit('relay:ack', { msgId, toNodeId, status, reason });
  }

  _handleRelayPoll(peer, payload) {
    if (this.operationMode !== 'full' || !this.relayCapable) {
      this.sendToPeer(peer, 'ERROR', {
        errorType: 'LIGHT_MODE_NO_RELAY',
        reason: 'LIGHT_MODE_NO_RELAY',
        message: 'Light node does not provide relay mailbox service',
      });
      return;
    }
    if (payload && typeof payload.toNodeId === 'string' && payload.toNodeId !== peer.nodeId) {
      this._recordSecurityBlock(peer, 'UNAUTHORIZED_MAILBOX_POLL', 'Cannot poll another nodeId mailbox');
      return;
    }
    this._drainRelayMailboxForPeer(peer);
  }

  _pruneSeenRelayEnvelopeIds(now = Date.now()) {
    for (const [id, expiresAt] of this.seenRelayEnvelopeIds.entries()) {
      if (expiresAt <= now) {
        this.seenRelayEnvelopeIds.delete(id);
      }
    }
    while (this.seenRelayEnvelopeIds.size >= MAX_SEEN_RELAY_ENVELOPES) {
      const oldest = this.seenRelayEnvelopeIds.keys().next().value;
      if (oldest === undefined) break;
      this.seenRelayEnvelopeIds.delete(oldest);
    }
  }

  _sendEncryptedRelayReply(relayPeer, toNodeId, targetOnionKey, payloadObj) {
    if (!relayPeer || relayPeer.closed || !validateOnionPublicKey(targetOnionKey)) {
      return false;
    }
    const envelope = encryptRelayEnvelope(payloadObj, targetOnionKey, this.wallet, {
      toNodeId,
      fromOnionPublicKey: this.onionPublicKey,
    });
    return this.sendToPeer(relayPeer, 'RELAY_SEND', { envelope });
  }

  _handleRelayDeliver(peer, payload) {
    const envelope = payload && payload.envelope;
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
      this.stats.securityBlockedCount += 1;
      return;
    }
    if (typeof envelope.msgId !== 'string' || !envelope.msgId) {
      this.stats.securityBlockedCount += 1;
      return;
    }
    if (typeof envelope.fromNodeId !== 'string' || !NODE_ID_RE.test(envelope.fromNodeId)) {
      this.stats.securityBlockedCount += 1;
      return;
    }

    const now = Date.now();
    this._pruneSeenRelayEnvelopeIds(now);
    const replayKey = `${envelope.fromNodeId}:${envelope.msgId}`;
    if (this.seenRelayEnvelopeIds.has(replayKey)) {
      this.stats.relayDroppedReplays += 1;
      return;
    }

    if (envelope.toNodeId !== this.nodeId) {
      this.stats.securityBlockedCount += 1;
      return;
    }

    const pinnedPubKey = this.knownNodeKeys.has(envelope.fromNodeId)
      ? this.knownNodeKeys.get(envelope.fromNodeId)
      : null;

    const dec = decryptRelayEnvelope(envelope, this._onionPrivateKey, {
      prevOnionPrivateKey: this._prevOnionPrivateKey,
      knownPublicKey: pinnedPubKey,
      now,
    });
    if (!dec || !dec.valid) {
      this.stats.securityBlockedCount += 1;
      this.emit('peer:security_blocked', {
        peerId: peer.id,
        nodeId: peer.nodeId,
        reason: 'INVALID_RELAY_ENVELOPE',
        detail: dec ? dec.reason : 'Decryption failed',
      });
      return;
    }

    const expiresAt = typeof envelope.timestamp === 'number' && typeof envelope.ttlMs === 'number'
      ? envelope.timestamp + envelope.ttlMs
      : now + this.mailboxTtlMs;
    this.seenRelayEnvelopeIds.set(replayKey, expiresAt);

    this._recordKnownNodeKey(dec.fromNodeId, dec.fromPublicKey);
    if (dec.fromOnionPublicKey && validateOnionPublicKey(dec.fromOnionPublicKey)) {
      const existingKp = this.knownPeers.get(dec.fromNodeId);
      if (!existingKp) {
        this._upsertKnownPeer({
          nodeId: dec.fromNodeId,
          publicKey: dec.fromPublicKey,
          onionPublicKey: dec.fromOnionPublicKey,
          viaRelayNodeIds: peer.nodeId ? [peer.nodeId] : [],
          lastSeen: now,
        }, { allowDirectHandshakeKey: true });
      } else if (!existingKp.onionPublicKey) {
        existingKp.onionPublicKey = dec.fromOnionPublicKey;
      }
    }

    const inner = dec.payload;
    if (!inner || typeof inner !== 'object') return;

    const kp = this.knownPeers.get(dec.fromNodeId);
    const replyOnionKey = dec.fromOnionPublicKey || (kp && kp.onionPublicKey) || null;

    switch (inner.kind) {
      case 'DIRECT_MSG':
      case 'TEXT': {
        const record = {
          fromNodeId: dec.fromNodeId,
          msgId: dec.msgId,
          timestamp: dec.timestamp,
          body: inner.body,
        };
        this.receivedRelayMessages.push(record);
        if (this.receivedRelayMessages.length > MAX_RECEIVED_RELAY_MESSAGES) {
          this.receivedRelayMessages.shift();
        }
        this.emit('relay:message', { ...record });
        return;
      }

      case 'GET_CHUNK': {
        const requestId = typeof inner.requestId === 'string' ? inner.requestId : null;
        if (!replyOnionKey || !requestId) return;
        if (this.operationMode !== 'full') {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'CHUNK_RES',
            ok: false,
            requestId,
            hash: inner.hash || null,
            error: 'LIGHT_NODE_NO_STORAGE',
          });
          return;
        }
        let hash;
        try {
          hash = assertSafeHash(inner.hash, 'hash');
        } catch (_err) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'CHUNK_RES',
            ok: false,
            requestId,
            hash: inner.hash || null,
            error: 'INVALID_CHUNK_HASH',
          });
          return;
        }
        if (!this.storage.isChunkReferencedByManifest(hash)) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'CHUNK_RES',
            ok: false,
            requestId,
            hash,
            error: 'CHUNK_NOT_IN_MANIFEST',
          });
          return;
        }
        const chunkBuf = this.storage.readNetworkChunk(hash, { requireInManifest: true });
        if (!chunkBuf) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'CHUNK_RES',
            ok: false,
            requestId,
            hash,
            error: 'CHUNK_NOT_FOUND',
          });
          return;
        }
        this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
          kind: 'CHUNK_RES',
          ok: true,
          requestId,
          hash,
          data: chunkBuf.toString('base64'),
        });
        return;
      }

      case 'CHUNK_RES': {
        const requestId = typeof inner.requestId === 'string' ? inner.requestId : null;
        const waiter = requestId ? this.pendingRelayResponseWaiters.get(requestId) : null;
        if (!waiter || waiter.expectedKind !== 'CHUNK_RES' || waiter.fromNodeId !== dec.fromNodeId) {
          return;
        }
        this.pendingRelayResponseWaiters.delete(requestId);
        clearTimeout(waiter.timer);
        if (!inner.ok) {
          waiter.reject(new Error(inner.error || 'CHUNK_UNAVAILABLE'));
          return;
        }
        if (typeof inner.data !== 'string') {
          this.stats.chunkVerificationFailures += 1;
          this.stats.securityBlockedCount += 1;
          waiter.reject(new Error('Invalid relay chunk data'));
          return;
        }
        const buf = Buffer.from(inner.data, 'base64');
        if (sha256(buf) !== waiter.expectedHash) {
          this.stats.chunkVerificationFailures += 1;
          this.stats.securityBlockedCount += 1;
          this.emit('chunk:verification_failed', {
            nodeId: dec.fromNodeId,
            hash: waiter.expectedHash,
            requestId,
            reason: 'SHA256_MISMATCH',
            viaRelay: true,
          });
          waiter.reject(new Error('Relay chunk SHA-256 verification failed'));
          return;
        }
        waiter.resolve({
          hash: waiter.expectedHash,
          buffer: buf,
          size: buf.length,
          fromNodeId: dec.fromNodeId,
        });
        return;
      }

      case 'GET_MANIFEST': {
        const requestId = typeof inner.requestId === 'string' ? inner.requestId : null;
        if (!replyOnionKey || !requestId) return;
        if (this.operationMode !== 'full') {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'MANIFEST_RES',
            ok: false,
            requestId,
            contentHash: inner.contentHash || null,
            error: 'LIGHT_NODE_NO_STORAGE',
          });
          return;
        }
        let contentHash;
        try {
          contentHash = assertSafeHash(inner.contentHash, 'contentHash');
        } catch (_err) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'MANIFEST_RES',
            ok: false,
            requestId,
            contentHash: inner.contentHash || null,
            error: 'INVALID_CONTENT_HASH',
          });
          return;
        }
        const manifest = this.storage.getManifest(contentHash);
        if (!manifest) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'MANIFEST_RES',
            ok: false,
            requestId,
            contentHash,
            error: 'MANIFEST_NOT_FOUND',
          });
          return;
        }
        this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
          kind: 'MANIFEST_RES',
          ok: true,
          requestId,
          contentHash,
          manifest,
        });
        return;
      }

      case 'MANIFEST_RES': {
        const requestId = typeof inner.requestId === 'string' ? inner.requestId : null;
        const waiter = requestId ? this.pendingRelayResponseWaiters.get(requestId) : null;
        if (!waiter || waiter.expectedKind !== 'MANIFEST_RES' || waiter.fromNodeId !== dec.fromNodeId) {
          return;
        }
        this.pendingRelayResponseWaiters.delete(requestId);
        clearTimeout(waiter.timer);
        if (!inner.ok) {
          waiter.reject(new Error(inner.error || 'MANIFEST_UNAVAILABLE'));
          return;
        }
        try {
          validateManifest(inner.manifest);
          if (hashData(inner.manifest) !== waiter.expectedHash) {
            throw new Error('Manifest contentHash mismatch');
          }
        } catch (err) {
          this.stats.securityBlockedCount += 1;
          waiter.reject(new Error(`Relay manifest verification failed: ${err.message}`));
          return;
        }
        waiter.resolve({
          contentHash: waiter.expectedHash,
          manifest: inner.manifest,
          fromNodeId: dec.fromNodeId,
        });
        return;
      }

      case 'GET_NAME': {
        const requestId = typeof inner.requestId === 'string' ? inner.requestId : null;
        const rawName = typeof inner.name === 'string' ? inner.name.trim().toLowerCase() : '';
        if (!replyOnionKey || !requestId) return;
        if (this.operationMode !== 'full') {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'NAME_RES',
            ok: false,
            requestId,
            name: rawName,
            error: 'LIGHT_NODE_NO_FULL_CHAIN',
          });
          return;
        }
        const tipHeight = this._getChainHeight();
        if (!isValidVirtualName(rawName)) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'NAME_RES',
            ok: true,
            found: false,
            requestId,
            name: rawName,
            tipHeight,
          });
          return;
        }
        const record = this.blockchain.resolveName(rawName);
        if (!record) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'NAME_RES',
            ok: true,
            found: false,
            requestId,
            name: rawName,
            tipHeight,
          });
          return;
        }
        const block = this.blockchain.chain[record.blockIndex];
        const tx = block && Array.isArray(block.transactions)
          ? block.transactions.find((t) => t && t.id === record.txId)
          : null;
        const mp = block && tx ? computeMerkleProof(block.transactions, record.txId) : null;
        if (!block || !tx || !mp) {
          this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
            kind: 'NAME_RES',
            ok: true,
            found: false,
            requestId,
            name: rawName,
            tipHeight,
          });
          return;
        }
        this._sendEncryptedRelayReply(peer, dec.fromNodeId, replyOnionKey, {
          kind: 'NAME_RES',
          ok: true,
          found: true,
          requestId,
          name: rawName,
          blockIndex: record.blockIndex,
          txIndex: mp.txIndex,
          tx: typeof tx.toJSON === 'function' ? tx.toJSON() : tx,
          merkleProof: mp.proof,
          tipHeight,
        });
        return;
      }

      case 'NAME_RES': {
        const requestId = typeof inner.requestId === 'string' ? inner.requestId : null;
        const waiter = requestId ? this.pendingRelayResponseWaiters.get(requestId) : null;
        if (!waiter || waiter.expectedKind !== 'NAME_RES' || waiter.fromNodeId !== dec.fromNodeId) {
          return;
        }
        this.pendingRelayResponseWaiters.delete(requestId);
        clearTimeout(waiter.timer);
        if (!inner.ok) {
          waiter.reject(new Error(inner.error || 'NAME_RESOLUTION_FAILED'));
          return;
        }
        if (inner.found === false) {
          waiter.resolve({ found: false, tipHeight: inner.tipHeight ?? null });
          return;
        }
        const proofName = typeof inner.name === 'string' ? inner.name.trim().toLowerCase() : '';
        if (!proofName || proofName !== waiter.expectedName) {
          this.stats.securityBlockedCount += 1;
          waiter.reject(new Error('Relay NAME_RES domain name mismatch'));
          return;
        }
        const applied = this.blockchain.applyVerifiedNameProof({
          tx: inner.tx,
          blockIndex: inner.blockIndex,
          txIndex: inner.txIndex,
          merkleProof: inner.merkleProof,
        });
        if (!applied || !applied.applied) {
          this.stats.securityBlockedCount += 1;
          waiter.reject(new Error((applied && applied.reason) || 'Invalid relay NAME_RES proof'));
          return;
        }
        waiter.resolve({ found: true, record: applied.record });
        return;
      }

      default:
        break;
    }
  }

  _getTargetOnionKey(toNodeId) {
    for (const p of this.peers.values()) {
      if (!p.closed && p.handshaked && p.nodeId === toNodeId && validateOnionPublicKey(p.onionPublicKey)) {
        return p.onionPublicKey;
      }
    }
    const kp = this.knownPeers.get(toNodeId);
    if (kp && validateOnionPublicKey(kp.onionPublicKey)) {
      return kp.onionPublicKey;
    }
    return null;
  }

  _selectRelayPeerForTarget(toNodeId, relayNodeId = null) {
    if (relayNodeId) {
      for (const p of this.peers.values()) {
        if (!p.closed && p.handshaked && p.nodeId === relayNodeId && p.operationMode !== 'light' && p.relayCapable !== false) {
          return p;
        }
      }
      return null;
    }

    const kp = this.knownPeers.get(toNodeId);
    const viaList = kp && Array.isArray(kp.viaRelayNodeIds) ? kp.viaRelayNodeIds : [];
    const connectedRelays = [];
    for (const p of this.peers.values()) {
      if (!p.closed && p.handshaked && p.operationMode !== 'light' && p.relayCapable !== false) {
        connectedRelays.push(p);
      }
    }
    connectedRelays.sort((a, b) => (a.rttMs ?? Infinity) - (b.rttMs ?? Infinity));

    if (viaList.length > 0) {
      const preferred = connectedRelays.find((p) => viaList.includes(p.nodeId));
      if (preferred) return preferred;
    }
    return connectedRelays[0] || null;
  }

  async sendEncryptedViaRelay(
    toNodeId,
    bodyOrPayload,
    { relayNodeId = null, timeoutMs = 10000, ttlMs = 300000 } = {}
  ) {
    if (typeof toNodeId !== 'string' || !NODE_ID_RE.test(toNodeId)) {
      throw new Error('Invalid target toNodeId');
    }
    const targetOnionKey = this._getTargetOnionKey(toNodeId);
    if (!targetOnionKey) {
      throw new Error(`No verified onionPublicKey available for ${toNodeId}`);
    }
    const relayPeer = this._selectRelayPeerForTarget(toNodeId, relayNodeId);
    if (!relayPeer) {
      throw new Error(`No connected relay-capable peer available for ${toNodeId}`);
    }

    const innerPayload =
      bodyOrPayload && typeof bodyOrPayload === 'object' && !Array.isArray(bodyOrPayload) && typeof bodyOrPayload.kind === 'string'
        ? bodyOrPayload
        : { kind: 'DIRECT_MSG', body: bodyOrPayload };

    const envelope = encryptRelayEnvelope(innerPayload, targetOnionKey, this.wallet, {
      toNodeId,
      fromOnionPublicKey: this.onionPublicKey,
      ttlMs,
    });

    const ack = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingRelayAckWaiters.delete(envelope.msgId)) {
          reject(new Error(`Relay ACK timeout (${timeoutMs}ms)`));
        }
      }, timeoutMs);
      timer.unref();

      this.pendingRelayAckWaiters.set(envelope.msgId, {
        peerId: relayPeer.id,
        timer,
        resolve,
        reject,
      });

      const sent = this.sendToPeer(relayPeer, 'RELAY_SEND', { envelope });
      if (!sent) {
        this.pendingRelayAckWaiters.delete(envelope.msgId);
        clearTimeout(timer);
        reject(new Error('Failed to send RELAY_SEND to relay peer'));
      }
    });

    return {
      msgId: envelope.msgId,
      toNodeId,
      relayNodeId: relayPeer.nodeId,
      status: ack.status,
    };
  }

  _sendRelayRequestAndWait({ toNodeId, relayNodeId = null, timeoutMs = 10000, expectedKind, expectedHash = null, expectedName = null, makePayload }) {
    const requestId = crypto.randomBytes(16).toString('hex');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pendingRelayResponseWaiters.delete(requestId)) {
          reject(new Error(`Relay ${expectedKind} timeout (${timeoutMs}ms)`));
        }
      }, timeoutMs);
      timer.unref();

      this.pendingRelayResponseWaiters.set(requestId, {
        expectedKind,
        fromNodeId: toNodeId,
        expectedHash,
        expectedName,
        timer,
        resolve,
        reject,
      });

      this.sendEncryptedViaRelay(toNodeId, makePayload(requestId), { relayNodeId, timeoutMs }).catch((err) => {
        if (this.pendingRelayResponseWaiters.delete(requestId)) {
          clearTimeout(timer);
          reject(err);
        }
      });
    });
  }

  async requestChunkViaRelay(toNodeId, hash, { relayNodeId = null, timeoutMs = 10000 } = {}) {
    assertSafeHash(hash, 'hash');
    return this._sendRelayRequestAndWait({
      toNodeId,
      relayNodeId,
      timeoutMs,
      expectedKind: 'CHUNK_RES',
      expectedHash: hash,
      makePayload: (requestId) => ({ kind: 'GET_CHUNK', requestId, hash }),
    });
  }

  async requestManifestViaRelay(toNodeId, contentHash, { relayNodeId = null, timeoutMs = 10000 } = {}) {
    assertSafeHash(contentHash, 'contentHash');
    return this._sendRelayRequestAndWait({
      toNodeId,
      relayNodeId,
      timeoutMs,
      expectedKind: 'MANIFEST_RES',
      expectedHash: contentHash,
      makePayload: (requestId) => ({ kind: 'GET_MANIFEST', requestId, contentHash }),
    });
  }

  async resolveNameViaRelay(toNodeId, name, { relayNodeId = null, timeoutMs = 10000 } = {}) {
    if (typeof name !== 'string') {
      throw new Error('Domain name must be a string');
    }
    const norm = name.trim().toLowerCase();
    if (!isValidVirtualName(norm)) {
      throw new Error(`Invalid virtual domain name: ${name}`);
    }
    return this._sendRelayRequestAndWait({
      toNodeId,
      relayNodeId,
      timeoutMs,
      expectedKind: 'NAME_RES',
      expectedName: norm,
      makePayload: (requestId) => ({ kind: 'GET_NAME', requestId, name: norm }),
    });
  }

  pollRelayMailbox(relayNodeId = null) {
    let sent = 0;
    for (const p of this.peers.values()) {
      if (p.closed || !p.handshaked) continue;
      if (relayNodeId && p.nodeId !== relayNodeId) continue;
      if (!relayNodeId && (p.operationMode === 'light' || p.relayCapable === false)) continue;
      if (this.sendToPeer(p, 'RELAY_POLL', {})) {
        sent += 1;
      }
    }
    return sent;
  }

  getReceivedRelayMessages() {
    return this.receivedRelayMessages.map((m) => ({ ...m }));
  }

  getRelayStatus() {
    this._pruneRelayMailbox(Date.now());
    let mailboxMessages = 0;
    for (const bucket of this.relayMailbox.values()) {
      mailboxMessages += bucket.length;
    }
    return {
      profile: this.profile,
      operationMode: this.operationMode,
      relayCapable: this.relayCapable,
      mailboxPeers: this.relayMailbox.size,
      mailboxMessages,
      mailboxBytes: this._relayMailboxBytes,
      maxMailboxPerPeer: this.maxMailboxPerPeer,
      maxMailboxBytesPerPeer: this.maxMailboxBytesPerPeer,
      maxMailboxTotalBytes: this.maxMailboxTotalBytes,
      mailboxTtlMs: this.mailboxTtlMs,
      seenRelayEnvelopes: this.seenRelayEnvelopeIds.size,
      receivedMessageCount: this.receivedRelayMessages.length,
      relayForwarded: this.stats.relayForwarded,
      relayQueued: this.stats.relayQueued,
      relayDelivered: this.stats.relayDelivered,
      relayRejected: this.stats.relayRejected,
      relayDroppedReplays: this.stats.relayDroppedReplays,
    };
  }

  getPeers() {
    const list = [];
    for (const peer of this.peers.values()) {
      if (!peer.closed) {
        list.push(this._peerSummary(peer));
      }
    }
    return list;
  }

  getActiveMinerAddresses(selfAddress = null) {
    const seen = new Set();
    const out = [];
    const pushAddr = (addr) => {
      if (typeof addr !== 'string') return;
      const norm = addr.trim().toLowerCase();
      if (/^[a-f0-9]{40}$/.test(norm) && !seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    };
    if (selfAddress) {
      pushAddr(selfAddress);
    } else if (this.wallet && this.wallet.address) {
      pushAddr(this.wallet.address);
    }
    for (const peer of this.peers.values()) {
      if (peer.closed || !peer.handshaked) continue;
      if (peer.operationMode !== 'full') continue;
      if (!peer.publicKey) continue;
      try {
        pushAddr(deriveAddress(peer.publicKey));
      } catch (_err) {
        // Ignore malformed peer keys
      }
    }
    return out;
  }

  getKnownPeers() {
    this._pruneKnownPeers();
    const list = [];
    for (const kp of this.knownPeers.values()) {
      const item = {
        nodeId: kp.nodeId,
        publicKey: kp.publicKey,
        onionPublicKey: kp.onionPublicKey || null,
        onionKeyTimestamp: kp.onionKeyTimestamp || 0,
        onionKeySignature: kp.onionKeySignature || null,
        mode: kp.mode || 'full',
        operationMode: kp.mode || 'full',
        profile: kp.profile || 'pc',
        relayCapable: kp.mode === 'light' ? false : Boolean(kp.relayCapable),
        natBehind: typeof kp.natBehind === 'boolean' ? kp.natBehind : !kp.endpoint,
        viaRelayNodeIds: Array.isArray(kp.viaRelayNodeIds) ? [...kp.viaRelayNodeIds] : [],
        chainHeight: kp.chainHeight,
        region: kp.region,
        rttMs: kp.rttMs,
        lastSeen: kp.lastSeen,
      };
      if (kp.endpoint && isAuthorizedPeerEndpoint(kp.endpoint, { localMode: this.localMode })) {
        item.endpoint = kp.endpoint;
      }
      list.push(item);
    }
    return list;
  }

  getKnownGateways({ includeSelf = true } = {}) {
    this._pruneKnownGateways();
    const list = [];
    if (includeSelf && this.publicGatewayUrl) {
      list.push({
        nodeId: this.nodeId,
        gatewayUrl: this.publicGatewayUrl,
        gatewayDomain: this.publicGatewayDomain,
        region: this.region,
        chainHeight: this._getChainHeight(),
        timestamp: Date.now(),
        isSelf: true,
      });
    }
    for (const gw of this.knownGateways.values()) {
      list.push({
        nodeId: gw.nodeId,
        gatewayUrl: gw.gatewayUrl,
        gatewayDomain: gw.gatewayDomain,
        region: gw.region,
        chainHeight: gw.chainHeight,
        timestamp: gw.timestamp,
        isSelf: false,
      });
    }
    return list;
  }

  getStats() {
    this._pruneKnownPeers();
    this._pruneKnownGateways();
    this._pruneRelayMailbox();
    return {
      nodeId: this.nodeId,
      publicKey: this.publicKey,
      profile: this.profile,
      operationMode: this.operationMode,
      relayCapable: this.relayCapable,
      region: this.region,
      localMode: this.localMode,
      port: this.port,
      peerCount: this.getPeers().length,
      knownPeerCount: this.knownPeers.size,
      knownGatewayCount: this.knownGateways.size,
      messagesReceived: this.stats.messagesReceived,
      messagesSent: this.stats.messagesSent,
      bytesReceived: this.stats.bytesReceived,
      bytesSent: this.stats.bytesSent,
      rateLimitedCount: this.stats.rateLimitedCount,
      invalidMessages: this.stats.invalidMessages,
      securityBlockedCount: this.stats.securityBlockedCount,
      rejectedPeerAddresses: this.stats.rejectedPeerAddresses,
      relayedMessages: this.stats.relayedMessages,
      chunkVerificationFailures: this.stats.chunkVerificationFailures,
      onionCircuitsBuilt: this.stats.onionCircuitsBuilt,
      onionRelayed: this.stats.onionRelayed,
      onionServed: this.stats.onionServed,
      onionRejected: this.stats.onionRejected,
      relayForwarded: this.stats.relayForwarded,
      relayQueued: this.stats.relayQueued,
      relayDelivered: this.stats.relayDelivered,
      relayRejected: this.stats.relayRejected,
      relayDroppedReplays: this.stats.relayDroppedReplays,
      onionPublicKey: this.onionPublicKey,
      chainHeight: this._getChainHeight(),
      headerHeight: this._getHeaderHeight(),
    };
  }
}

module.exports = {
  P2PNode,
  encodeFrame,
  decodeFrames,
  PROTOCOL_VERSION,
  isPrivateOrLocalHost,
  isAuthorizedPeerEndpoint,
  isAuthorizedGatewayUrl,
  validateIncomingMessageSecurity,
  ALLOWED_MESSAGE_TYPES,
};
