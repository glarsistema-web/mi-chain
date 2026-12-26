'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const crypto = require('crypto');
const EventEmitter = require('events');

const {
  Wallet,
  deriveNodeId,
  validatePublicKey,
  createHandshakeChallenge,
  verifySignature,
} = require('./wallet');
const {
  encodeFrame,
  decodeFrames,
  isPrivateOrLocalHost,
} = require('./p2p');

const DEFAULT_MAX_TUNNEL_BYTES = 5 * 1024 * 1024;
const ALLOWED_RESPONSE_HEADERS = Object.freeze([
  'content-type',
  'content-length',
  'content-disposition',
  'x-chain-domain',
  'x-content-hash',
]);
const ALLOWED_RESPONSE_HEADERS_SET = Object.freeze(new Set(ALLOWED_RESPONSE_HEADERS));

const FORCED_SECURITY_HEADERS = Object.freeze({
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin',
  'cross-origin-opener-policy': 'same-origin',
  'cache-control': 'no-store',
});

const FORCED_HTML_CSP =
  "default-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; img-src data:; style-src 'unsafe-inline'; sandbox";

const REQUIRED_CSP_DIRECTIVES = Object.freeze([
  ['default-src', "'none'"],
  ['script-src', "'none'"],
  ['connect-src', "'none'"],
  ['object-src', "'none'"],
  ['frame-src', "'none'"],
  ['form-action', "'none'"],
  ['base-uri', "'none'"],
  ['frame-ancestors', "'none'"],
  ['sandbox', ''],
]);

const WS_GUID = '258EAFA5-E914-47DA-95CA-95AB0DC5B95B';
const OPCODES = Object.freeze({
  CONTINUATION: 0x00,
  TEXT: 0x01,
  BINARY: 0x02,
  CLOSE: 0x08,
  PING: 0x09,
  PONG: 0x0a,
});

const SAFE_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/;
const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const REGION_RE = /^[a-zA-Z0-9_-]{1,16}$/;
const IPV4_STRICT_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const DISGUISED_NUMERIC_HOST_RE = /^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+))*$/i;
const REQUEST_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const MAX_AUTH_SKEW_MS = 5 * 60 * 1000;
const AUTH_TIMEOUT_MS = 10 * 1000;
const MAX_KNOWN_NODE_KEYS = 2000;
const MAX_RATE_LIMIT_ENTRIES = 2000;
const MAX_PENDING_PINGS = 20;
const MAX_HEADER_VALUE_LEN = 2048;

function sanitizeRegion(region) {
  if (typeof region !== 'string') return null;
  const trimmed = region.trim();
  return REGION_RE.test(trimmed) ? trimmed : null;
}

function sanitizeHeaderValue(value) {
  if (value === undefined || value === null) return null;
  const str = Array.isArray(value) ? value.join(', ') : String(value);
  if (/[\x00-\x1f\x7f]/.test(str)) return null;
  const trimmed = str.trim();
  if (!trimmed || trimmed.length > MAX_HEADER_VALUE_LEN) return null;
  return trimmed;
}

function sanitizeSafeHost(rawHost, { relayDomain = null } = {}) {
  if (typeof rawHost !== 'string') return '';
  let trimmed = rawHost.trim().toLowerCase();
  if (!trimmed || /[\s\x00-\x1f\x7f/\\@?#]/.test(trimmed)) return '';

  // Strip optional numeric port suffix (IPv4/domain only; reject IPv6 brackets)
  if (trimmed.startsWith('[')) return '';
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx !== -1) {
    if (trimmed.indexOf(':', colonIdx + 1) !== -1) return '';
    const portPart = trimmed.slice(colonIdx + 1);
    if (!/^\d+$/.test(portPart)) return '';
    const portNum = Number(portPart);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return '';
    trimmed = trimmed.slice(0, colonIdx);
  }

  trimmed = trimmed.replace(/\.+$/, '');
  if (!trimmed || trimmed.includes('..') || !SAFE_HOST_RE.test(trimmed)) {
    return '';
  }

  if (trimmed.endsWith('.chain') && SAFE_DOMAIN_RE.test(trimmed)) {
    return trimmed;
  }

  if (relayDomain) {
    if (trimmed === relayDomain || trimmed.endsWith(`.${relayDomain}`)) {
      return trimmed;
    }
    return '';
  }

  return trimmed;
}

function isStricterOrEqualCsp(candidate) {
  if (typeof candidate !== 'string') return false;
  const clean = candidate.trim();
  if (!clean || clean.length > 1024 || /[\x00-\x1f\x7f]/.test(clean)) return false;

  const directives = new Map();
  const parts = clean.split(';');
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i].trim();
    if (!part) continue;
    const tokens = part.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const val = tokens.slice(1).map((t) => t.toLowerCase()).join(' ');
    if (directives.has(name)) {
      return false;
    }
    directives.set(name, val);
  }

  for (let i = 0; i < REQUIRED_CSP_DIRECTIVES.length; i += 1) {
    const [reqName, reqVal] = REQUIRED_CSP_DIRECTIVES[i];
    if (!directives.has(reqName) || directives.get(reqName) !== reqVal) {
      return false;
    }
  }

  const requiredNames = new Set(REQUIRED_CSP_DIRECTIVES.map(([name]) => name));
  for (const [name, val] of directives.entries()) {
    if (requiredNames.has(name)) continue;
    if (name === 'img-src') {
      if (val !== "'none'" && val !== 'data:') return false;
    } else if (name === 'style-src') {
      if (val !== "'none'" && val !== "'unsafe-inline'") return false;
    } else if (name === 'upgrade-insecure-requests' || name === 'block-all-mixed-content') {
      if (val !== '') return false;
    } else {
      return false;
    }
  }

  return true;
}

function isHtmlOrVerResponse(cleanPath, contentType) {
  if (typeof cleanPath === 'string' && cleanPath.startsWith('/ver/')) {
    return true;
  }
  if (typeof contentType === 'string') {
    const ct = contentType.toLowerCase();
    if (
      ct.includes('text/html') ||
      ct.includes('application/xhtml+xml') ||
      ct.includes('image/svg+xml')
    ) {
      return true;
    }
  }
  return false;
}

function sanitizeResponseHeaders(rawHeaders, { cleanPath = '', bodyLength = 0, method = 'GET' } = {}) {
  const result = {};
  let candidateCsp = null;

  if (rawHeaders && typeof rawHeaders === 'object' && !Array.isArray(rawHeaders)) {
    const keys = Object.keys(rawHeaders);
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      const lower = String(k).toLowerCase();
      if (lower === 'content-security-policy') {
        candidateCsp = sanitizeHeaderValue(rawHeaders[k]);
        continue;
      }
      if (!ALLOWED_RESPONSE_HEADERS_SET.has(lower)) {
        continue;
      }
      const val = sanitizeHeaderValue(rawHeaders[k]);
      if (val !== null) {
        result[lower] = val;
      }
    }
  }

  // Validate or normalize content-length accurately
  if (method === 'HEAD' && bodyLength === 0 && result['content-length'] !== undefined) {
    if (!/^\d+$/.test(result['content-length'])) {
      result['content-length'] = '0';
    }
  } else {
    result['content-length'] = String(bodyLength);
  }

  // Force Zero-Trust security headers so tunneled nodes can never strip/override them
  for (const [hdr, val] of Object.entries(FORCED_SECURITY_HEADERS)) {
    result[hdr] = val;
  }

  if (isHtmlOrVerResponse(cleanPath, result['content-type'])) {
    result['content-security-policy'] = isStricterOrEqualCsp(candidateCsp)
      ? candidateCsp
      : FORCED_HTML_CSP;
  }

  return result;
}

function sanitizeClientForwardHeaders(rawHeaders) {
  const result = {};
  if (!rawHeaders || typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) {
    return result;
  }
  const keys = Object.keys(rawHeaders);
  for (let i = 0; i < keys.length; i += 1) {
    const k = keys[i];
    const lower = String(k).toLowerCase();
    if (!ALLOWED_RESPONSE_HEADERS_SET.has(lower)) {
      continue;
    }
    const val = sanitizeHeaderValue(rawHeaders[k]);
    if (val !== null) {
      result[lower] = val;
    }
  }
  return result;
}

function isAuthorizedRelayUrl(urlStr, { localMode = false } = {}) {
  if (typeof urlStr !== 'string') return null;
  const trimmed = urlStr.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f\\?#]/.test(trimmed)) return null;

  const schemeMatch = /^(wss?):\/\/([^/]+)(\/.*)?$/i.exec(trimmed);
  if (!schemeMatch) return null;

  const rawAuthority = schemeMatch[2];
  if (rawAuthority.includes('@')) {
    return null;
  }

  let rawHost = rawAuthority;
  let rawPort = '';
  if (rawAuthority.startsWith('[')) {
    const closeIdx = rawAuthority.indexOf(']');
    if (closeIdx === -1) return null;
    rawHost = rawAuthority.slice(0, closeIdx + 1);
    const after = rawAuthority.slice(closeIdx + 1);
    if (after) {
      if (!after.startsWith(':')) return null;
      rawPort = after.slice(1);
      if (!/^\d+$/.test(rawPort)) return null;
      const pNum = Number(rawPort);
      if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return null;
    }
  } else {
    const colonIdx = rawAuthority.indexOf(':');
    if (colonIdx !== -1) {
      if (rawAuthority.indexOf(':', colonIdx + 1) !== -1) return null;
      rawHost = rawAuthority.slice(0, colonIdx);
      rawPort = rawAuthority.slice(colonIdx + 1);
      if (!/^\d+$/.test(rawPort)) return null;
      const pNum = Number(rawPort);
      if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return null;
    }
  }

  const rawHostLower = rawHost.toLowerCase().replace(/\.+$/, '');
  if (!rawHostLower || rawHostLower.includes('..')) return null;

  const isRawStrictV4 = IPV4_STRICT_RE.test(rawHostLower);
  if (!isRawStrictV4 && DISGUISED_NUMERIC_HOST_RE.test(rawHostLower)) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_err) {
    return null;
  }

  if (parsed.username || parsed.password) return null;
  if (parsed.search || parsed.hash) return null;

  if (parsed.port) {
    if (!/^\d+$/.test(parsed.port)) return null;
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  }

  const rawParsedHost = parsed.hostname.toLowerCase();
  const isBracketedV6 = rawParsedHost.startsWith('[') && rawParsedHost.endsWith(']');
  const host = (isBracketedV6 ? rawParsedHost.slice(1, -1) : rawParsedHost).replace(/\.+$/, '');
  if (!host || host.includes('..')) return null;
  if (isBracketedV6) {
    if (!host.includes(':')) return null;
  } else {
    if (host.includes(':')) return null;
    if (!IPV4_STRICT_RE.test(host) && !SAFE_HOST_RE.test(host)) return null;
    if (!IPV4_STRICT_RE.test(host) && DISGUISED_NUMERIC_HOST_RE.test(host)) return null;
  }

  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (parsed.protocol === 'wss:') {
    if (!localMode && isPrivateOrLocalHost(host)) {
      return null;
    }
  } else if (parsed.protocol === 'ws:') {
    if (!(localMode && isLoopback)) {
      return null;
    }
  } else {
    return null;
  }

  const pathname = parsed.pathname;
  if (pathname !== '' && pathname !== '/' && pathname !== '/tunnel') {
    return null;
  }

  return `${parsed.protocol}//${parsed.host}/tunnel`;
}

function isAllowedTunnelPath(rawUrlPath) {
  if (typeof rawUrlPath !== 'string' || rawUrlPath.length === 0 || rawUrlPath.length > 2048) {
    return { allowed: false, reason: 'INVALID_PATH' };
  }
  if (/[\x00-\x1f\x7f\\]/.test(rawUrlPath)) {
    return { allowed: false, reason: 'INVALID_CHARS' };
  }
  if (rawUrlPath.includes('://') || !rawUrlPath.startsWith('/') || rawUrlPath.startsWith('//')) {
    return { allowed: false, reason: 'INVALID_PATH_SCHEME' };
  }
  if (rawUrlPath.includes('#')) {
    return { allowed: false, reason: 'FRAGMENT_NOT_ALLOWED' };
  }

  const lowerRaw = rawUrlPath.toLowerCase();
  if (
    lowerRaw.includes('%00') ||
    lowerRaw.includes('%5c') ||
    lowerRaw.includes('%2f') ||
    lowerRaw.includes('%2e') ||
    rawUrlPath.includes('..')
  ) {
    return { allowed: false, reason: 'PATH_TRAVERSAL' };
  }

  const qIdx = rawUrlPath.indexOf('?');
  const rawPathname = qIdx === -1 ? rawUrlPath : rawUrlPath.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : rawUrlPath.slice(qIdx + 1);

  if (rawQuery) {
    if (/(?:^|&)key(?:=|&|$)/i.test(rawQuery)) {
      return { allowed: false, reason: 'PRIVATE_KEY_QUERY_FORBIDDEN' };
    }
    try {
      const params = new URLSearchParams(rawQuery);
      for (const paramName of params.keys()) {
        if (paramName.toLowerCase() === 'key') {
          return { allowed: false, reason: 'PRIVATE_KEY_QUERY_FORBIDDEN' };
        }
      }
    } catch (_err) {
      return { allowed: false, reason: 'INVALID_QUERY' };
    }
  }

  let decodedPathname;
  try {
    decodedPathname = decodeURIComponent(rawPathname);
  } catch (_err) {
    return { allowed: false, reason: 'INVALID_ENCODING' };
  }

  if (
    /[\x00-\x1f\x7f\\]/.test(decodedPathname) ||
    decodedPathname.includes('..') ||
    decodedPathname.includes('//') ||
    !decodedPathname.startsWith('/')
  ) {
    return { allowed: false, reason: 'PATH_TRAVERSAL' };
  }

  if (decodedPathname === '/' || decodedPathname === '/health' || decodedPathname === '/dns') {
    return { allowed: true, cleanPath: decodedPathname };
  }

  const match = /^\/(dns|ver)\/([^/]+)$/.exec(decodedPathname);
  if (!match) {
    return { allowed: false, reason: 'DISALLOWED_PATH' };
  }

  const prefix = match[1];
  const domain = match[2].toLowerCase();
  if (!SAFE_DOMAIN_RE.test(domain) || domain.includes('..')) {
    return { allowed: false, reason: 'INVALID_DOMAIN' };
  }

  return { allowed: true, cleanPath: `/${prefix}/${domain}` };
}

function computeAcceptKey(secWebSocketKey) {
  return crypto
    .createHash('sha1')
    .update(String(secWebSocketKey) + WS_GUID, 'utf8')
    .digest('base64');
}

function encodeCloseFrame(code = 1000, reason = '', masked = false) {
  const reasonBuf = Buffer.from(String(reason || ''), 'utf8').subarray(0, 123);
  const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return encodeFrame(payload, { opcode: OPCODES.CLOSE, fin: true, masked });
}

function isStrictBase64(str) {
  if (typeof str !== 'string') return false;
  if (str.length === 0) return true;
  if (str.length % 4 !== 0) return false;
  return /^[A-Za-z0-9+/]+={0,2}$/.test(str);
}

function decodeBase64Limited(str, maxBytes) {
  if (str === undefined || str === null || str === '') {
    return { ok: true, buffer: Buffer.alloc(0) };
  }
  if (typeof str !== 'string') {
    return { ok: false, reason: 'INVALID_BASE64_TYPE' };
  }
  const maxEncodedLen = Math.ceil(maxBytes / 3) * 4;
  if (str.length > maxEncodedLen) {
    return { ok: false, reason: 'RESPONSE_TOO_LARGE' };
  }
  if (!isStrictBase64(str)) {
    return { ok: false, reason: 'INVALID_BASE64' };
  }
  const buffer = Buffer.from(str, 'base64');
  if (buffer.length > maxBytes) {
    return { ok: false, reason: 'RESPONSE_TOO_LARGE' };
  }
  return { ok: true, buffer };
}

function processWsFrames(state, frames, maxPayloadBytes, callbacks) {
  for (let i = 0; i < frames.length; i += 1) {
    const frame = frames[i];
    const { fin, opcode, payload } = frame;

    if (opcode === OPCODES.PING) {
      if (callbacks.onPing) callbacks.onPing(payload);
      continue;
    }
    if (opcode === OPCODES.PONG) {
      if (callbacks.onPong) callbacks.onPong(payload);
      continue;
    }
    if (opcode === OPCODES.CLOSE) {
      if (callbacks.onClose) callbacks.onClose(payload);
      return false;
    }

    if (opcode === OPCODES.CONTINUATION) {
      if (!state.fragState) {
        callbacks.onProtocolError(1002, 'Unexpected continuation frame');
        return false;
      }
      if (state.fragState.totalBytes + payload.length > maxPayloadBytes) {
        callbacks.onProtocolError(1009, 'Fragmented message exceeds maxPayloadBytes');
        return false;
      }
      state.fragState.chunks.push(payload);
      state.fragState.totalBytes += payload.length;
      if (fin) {
        const full = Buffer.concat(state.fragState.chunks, state.fragState.totalBytes);
        const origOpcode = state.fragState.opcode;
        state.fragState = null;
        if (origOpcode === OPCODES.TEXT) {
          callbacks.onText(full.toString('utf8'));
        } else {
          callbacks.onProtocolError(1003, 'Binary frames are not supported');
          return false;
        }
      }
      continue;
    }

    if (opcode === OPCODES.TEXT || opcode === OPCODES.BINARY) {
      if (state.fragState) {
        callbacks.onProtocolError(1002, 'Interleaved data frame during fragmentation');
        return false;
      }
      if (!fin) {
        if (opcode === OPCODES.BINARY) {
          callbacks.onProtocolError(1003, 'Binary frames are not supported');
          return false;
        }
        state.fragState = {
          opcode,
          chunks: [payload],
          totalBytes: payload.length,
        };
      } else if (opcode === OPCODES.TEXT) {
        callbacks.onText(payload.toString('utf8'));
      } else {
        callbacks.onProtocolError(1003, 'Binary frames are not supported');
        return false;
      }
      continue;
    }

    callbacks.onProtocolError(1002, `Unsupported opcode: ${opcode}`);
    return false;
  }
  return true;
}

class TunnelRelayServer extends EventEmitter {
  constructor({
    host = '127.0.0.1',
    port = 4400,
    relayDomain = null,
    region = null,
    localMode = false,
    maxTunnels = 100,
    maxPendingPerTunnel = 50,
    requestTimeoutMs = 10000,
    maxResponseBytes = DEFAULT_MAX_TUNNEL_BYTES,
    pingIntervalMs = 5000,
    tlsKeyPath = null,
    tlsCertPath = null,
    rateLimit = { maxRequests: 120, windowMs: 10000 },
    logger = console,
  } = {}) {
    super();

    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`Invalid relay port: ${port}`);
    }
    if (!Number.isInteger(maxTunnels) || maxTunnels < 1) {
      throw new Error(`Invalid maxTunnels: ${maxTunnels}`);
    }
    if (!Number.isInteger(maxPendingPerTunnel) || maxPendingPerTunnel < 1) {
      throw new Error(`Invalid maxPendingPerTunnel: ${maxPendingPerTunnel}`);
    }
    if (!Number.isInteger(requestTimeoutMs) || requestTimeoutMs < 1) {
      throw new Error(`Invalid requestTimeoutMs: ${requestTimeoutMs}`);
    }
    if (!Number.isInteger(maxResponseBytes) || maxResponseBytes < 1) {
      throw new Error(`Invalid maxResponseBytes: ${maxResponseBytes}`);
    }
    if (!Number.isInteger(pingIntervalMs) || pingIntervalMs < 1) {
      throw new Error(`Invalid pingIntervalMs: ${pingIntervalMs}`);
    }
    if ((tlsKeyPath && !tlsCertPath) || (!tlsKeyPath && tlsCertPath)) {
      throw new Error('Both tlsKeyPath and tlsCertPath must be provided together');
    }

    this.host = String(host || '127.0.0.1');
    this.port = port;
    this.localMode = Boolean(localMode);
    this.region = sanitizeRegion(region);
    this.maxTunnels = maxTunnels;
    this.maxPendingPerTunnel = maxPendingPerTunnel;
    this.requestTimeoutMs = requestTimeoutMs;
    this.maxResponseBytes = maxResponseBytes;
    this.wsMaxPayloadBytes = Math.ceil((maxResponseBytes * 4) / 3) + 64 * 1024;
    this.pingIntervalMs = pingIntervalMs;
    this.tlsKeyPath = tlsKeyPath || null;
    this.tlsCertPath = tlsCertPath || null;
    this.logger = logger || { log() {}, warn() {}, error() {}, info() {} };

    if (relayDomain !== null && relayDomain !== undefined && String(relayDomain).trim() !== '') {
      const norm = String(relayDomain).trim().toLowerCase().replace(/\.+$/, '');
      if (!norm || norm.includes('..') || !SAFE_HOST_RE.test(norm)) {
        throw new Error(`Invalid relayDomain: ${relayDomain}`);
      }
      if (!this.localMode && isPrivateOrLocalHost(norm)) {
        throw new Error(`Private/local relayDomain not allowed outside localMode: ${relayDomain}`);
      }
      this.relayDomain = norm;
    } else {
      this.relayDomain = null;
    }

    const rl = rateLimit && typeof rateLimit === 'object' ? rateLimit : {};
    this.rateLimitConfig = {
      maxRequests: Number.isInteger(rl.maxRequests) && rl.maxRequests > 0 ? rl.maxRequests : 120,
      windowMs: Number.isInteger(rl.windowMs) && rl.windowMs > 0 ? rl.windowMs : 10000,
    };

    this.server = null;
    this.running = false;
    this.tunnels = new Map(); // nodeId -> tunnel
    this.allTunnels = new Set(); // includes unauthenticated pending sockets
    this.httpSockets = new Set();
    this.knownNodeKeys = new Map(); // nodeId -> publicKey
    this.rateLimits = new Map(); // ip -> number[]
    this.activeTimers = new Set();
    this.nextTunnelSeq = 1;

    this.stats = {
      totalRequests: 0,
      proxiedRequests: 0,
      failoverCount: 0,
      rateLimitedCount: 0,
      blockedPaths: 0,
      blockedMethods: 0,
      securityBlockedCount: 0,
      invalidMessages: 0,
      rejectedRegistrations: 0,
      badResponses: 0,
      bytesProxied: 0,
    };
  }

  _trackTimeout(fn, delayMs) {
    const t = setTimeout(() => {
      this.activeTimers.delete(t);
      fn();
    }, delayMs);
    t.unref();
    this.activeTimers.add(t);
    return t;
  }

  _clearTimer(t) {
    if (!t) return;
    clearTimeout(t);
    clearInterval(t);
    this.activeTimers.delete(t);
  }

  _checkRateLimit(clientIp) {
    const key = typeof clientIp === 'string' && clientIp ? clientIp : 'unknown';
    const now = Date.now();
    const cutoff = now - this.rateLimitConfig.windowMs;

    if (this.rateLimits.size > MAX_RATE_LIMIT_ENTRIES) {
      for (const [ip, hits] of this.rateLimits.entries()) {
        const recent = hits.filter((ts) => ts > cutoff);
        if (recent.length === 0) {
          this.rateLimits.delete(ip);
        } else {
          this.rateLimits.set(ip, recent);
        }
      }
      while (this.rateLimits.size >= MAX_RATE_LIMIT_ENTRIES) {
        const oldest = this.rateLimits.keys().next().value;
        if (oldest === undefined) break;
        this.rateLimits.delete(oldest);
      }
    }

    const existing = this.rateLimits.get(key) || [];
    const recent = existing.filter((ts) => ts > cutoff);
    if (recent.length >= this.rateLimitConfig.maxRequests) {
      this.rateLimits.set(key, recent);
      this.stats.rateLimitedCount += 1;
      return false;
    }
    recent.push(now);
    this.rateLimits.set(key, recent);
    return true;
  }

  _writeHttpResponse(res, status, headers, bodyBuf, { isHead = false } = {}) {
    if (res.writableEnded || res.destroyed) return;
    const outHeaders = { ...headers };
    if (isHead) {
      if (outHeaders['content-length'] === undefined) {
        outHeaders['content-length'] = String(bodyBuf ? bodyBuf.length : 0);
      }
      res.writeHead(status, outHeaders);
      res.end();
      return;
    }
    if (bodyBuf && bodyBuf.length > 0) {
      outHeaders['content-length'] = String(bodyBuf.length);
      res.writeHead(status, outHeaders);
      res.end(bodyBuf);
    } else {
      outHeaders['content-length'] = '0';
      res.writeHead(status, outHeaders);
      res.end();
    }
  }

  _writeErrorResponse(res, status, message, { extraHeaders = {}, isHead = false } = {}) {
    const body = Buffer.from(JSON.stringify({ error: message }), 'utf8');
    const headers = {
      'content-type': 'application/json; charset=utf-8',
      'content-length': String(body.length),
      ...FORCED_SECURITY_HEADERS,
      ...extraHeaders,
    };
    this._writeHttpResponse(res, status, headers, body, { isHead });
  }

  _sendFrame(tunnel, payload, opcode = OPCODES.TEXT) {
    if (!tunnel || tunnel.closed || tunnel.closing || !tunnel.socket || tunnel.socket.destroyed) {
      return false;
    }
    try {
      const frame = encodeFrame(payload, { opcode, fin: true, masked: false });
      tunnel.socket.write(frame);
      return true;
    } catch (_err) {
      this._closeTunnel(tunnel, 1011, 'Write error');
      return false;
    }
  }

  _sendJson(tunnel, obj) {
    return this._sendFrame(tunnel, JSON.stringify(obj), OPCODES.TEXT);
  }

  _sendPing(tunnel) {
    if (!tunnel || tunnel.closed || tunnel.closing) return false;
    const token = crypto.randomBytes(8);
    const tokenHex = token.toString('hex');
    if (tunnel.pendingPings.size >= MAX_PENDING_PINGS) {
      const oldest = tunnel.pendingPings.keys().next().value;
      if (oldest !== undefined) tunnel.pendingPings.delete(oldest);
    }
    tunnel.pendingPings.set(tokenHex, process.hrtime.bigint());
    return this._sendFrame(tunnel, token, OPCODES.PING);
  }

  _failTunnelPending(tunnel, errCode, errMsg) {
    for (const [reqId, waiter] of tunnel.pending.entries()) {
      this._clearTimer(waiter.timer);
      tunnel.pending.delete(reqId);
      waiter.reject(Object.assign(new Error(errMsg), { code: errCode }));
    }
  }

  _closeTunnel(tunnel, code = 1000, reason = '', { sendClose = true } = {}) {
    if (!tunnel || tunnel.closed) return;
    tunnel.closing = true;
    tunnel.closed = true;

    this._clearTimer(tunnel.authTimer);
    tunnel.authTimer = null;
    this._clearTimer(tunnel.pingTimer);
    tunnel.pingTimer = null;

    this.allTunnels.delete(tunnel);
    if (tunnel.nodeId && this.tunnels.get(tunnel.nodeId) === tunnel) {
      this.tunnels.delete(tunnel.nodeId);
    }

    this._failTunnelPending(tunnel, 'TUNNEL_CLOSED', reason || 'Tunnel disconnected');

    if (tunnel.socket && !tunnel.socket.destroyed) {
      if (sendClose) {
        try {
          tunnel.socket.write(encodeCloseFrame(code, reason, false));
        } catch (_err) {
          // ignore write error during close
        }
      }
      tunnel.socket.end();
      tunnel.socket.destroy();
    }

    if (tunnel.authenticated) {
      this.emit('tunnel:disconnected', { nodeId: tunnel.nodeId, region: tunnel.region, code, reason });
    }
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

  _handleTunnelRegister(tunnel, msg) {
    if (
      !msg ||
      typeof msg.nodeId !== 'string' ||
      typeof msg.publicKey !== 'string' ||
      typeof msg.nonce !== 'string' ||
      typeof msg.timestamp !== 'number' ||
      !Number.isFinite(msg.timestamp) ||
      typeof msg.signature !== 'string'
    ) {
      this.stats.rejectedRegistrations += 1;
      this._closeTunnel(tunnel, 1008, 'Malformed TUNNEL_REGISTER');
      return;
    }

    const region = msg.region === undefined || msg.region === null ? null : msg.region;
    if (region !== null && (typeof region !== 'string' || !REGION_RE.test(region))) {
      this.stats.rejectedRegistrations += 1;
      this._closeTunnel(tunnel, 1008, 'Invalid region');
      return;
    }

    const expectedNonceBuf = Buffer.from(tunnel.challengeNonce, 'utf8');
    const actualNonceBuf = Buffer.from(msg.nonce, 'utf8');
    if (
      expectedNonceBuf.length !== actualNonceBuf.length ||
      !crypto.timingSafeEqual(expectedNonceBuf, actualNonceBuf)
    ) {
      this.stats.rejectedRegistrations += 1;
      this.stats.securityBlockedCount += 1;
      this._closeTunnel(tunnel, 1008, 'Challenge nonce mismatch');
      return;
    }

    if (Math.abs(Date.now() - msg.timestamp) > MAX_AUTH_SKEW_MS) {
      this.stats.rejectedRegistrations += 1;
      this._closeTunnel(tunnel, 1008, 'Timestamp outside allowed skew');
      return;
    }

    if (!validatePublicKey(msg.publicKey)) {
      this.stats.rejectedRegistrations += 1;
      this.stats.securityBlockedCount += 1;
      this._closeTunnel(tunnel, 1008, 'Invalid public key');
      return;
    }

    let derivedId;
    try {
      derivedId = deriveNodeId(msg.publicKey);
    } catch (_err) {
      this.stats.rejectedRegistrations += 1;
      this.stats.securityBlockedCount += 1;
      this._closeTunnel(tunnel, 1008, 'Failed to derive nodeId');
      return;
    }

    if (msg.nodeId !== derivedId) {
      this.stats.rejectedRegistrations += 1;
      this.stats.securityBlockedCount += 1;
      this._closeTunnel(tunnel, 1008, 'nodeId does not match publicKey');
      return;
    }

    if (this.knownNodeKeys.has(msg.nodeId) && this.knownNodeKeys.get(msg.nodeId) !== msg.publicKey) {
      this.stats.rejectedRegistrations += 1;
      this.stats.securityBlockedCount += 1;
      this._closeTunnel(tunnel, 1008, 'Public key mismatch for known nodeId');
      return;
    }

    const signingObj = {
      type: 'TUNNEL_REGISTER',
      nodeId: msg.nodeId,
      publicKey: msg.publicKey,
      region,
      nonce: msg.nonce,
      timestamp: msg.timestamp,
    };
    if (!verifySignature(msg.publicKey, signingObj, msg.signature)) {
      this.stats.rejectedRegistrations += 1;
      this.stats.securityBlockedCount += 1;
      this._closeTunnel(tunnel, 1008, 'Invalid signature');
      return;
    }

    const existing = this.tunnels.get(msg.nodeId);
    if (!existing && this.tunnels.size >= this.maxTunnels) {
      this.stats.rejectedRegistrations += 1;
      this._closeTunnel(tunnel, 1013, 'Max tunnels reached');
      return;
    }

    this._recordKnownNodeKey(msg.nodeId, msg.publicKey);
    this._clearTimer(tunnel.authTimer);
    tunnel.authTimer = null;

    tunnel.nodeId = msg.nodeId;
    tunnel.publicKey = msg.publicKey;
    tunnel.region = region;
    tunnel.authenticated = true;
    tunnel.connectedAt = Date.now();

    // Deterministic replacement of stale socket for the same authenticated nodeId
    this.tunnels.set(msg.nodeId, tunnel);
    if (existing && existing !== tunnel && !existing.closed) {
      this._closeTunnel(existing, 1000, 'Replaced by newer tunnel connection');
    }

    this._sendJson(tunnel, {
      type: 'TUNNEL_READY',
      nodeId: tunnel.nodeId,
      relayRegion: this.region,
      maxResponseBytes: this.maxResponseBytes,
    });

    // Measure RTT immediately and periodically
    this._sendPing(tunnel);
    tunnel.pingTimer = setInterval(() => {
      if (!this.running || tunnel.closed || tunnel.closing) {
        this._clearTimer(tunnel.pingTimer);
        tunnel.pingTimer = null;
        return;
      }
      this._sendPing(tunnel);
    }, this.pingIntervalMs);
    tunnel.pingTimer.unref();
    this.activeTimers.add(tunnel.pingTimer);

    this.emit('tunnel:connected', { nodeId: tunnel.nodeId, region: tunnel.region });
  }

  _handleTunnelHttpRes(tunnel, msg) {
    if (!msg || typeof msg.requestId !== 'string' || !REQUEST_ID_RE.test(msg.requestId)) {
      this.stats.invalidMessages += 1;
      return;
    }

    const waiter = tunnel.pending.get(msg.requestId);
    if (!waiter) return;

    tunnel.pending.delete(msg.requestId);
    this._clearTimer(waiter.timer);

    const status = Number.isInteger(msg.status) && msg.status >= 200 && msg.status <= 599
      ? msg.status
      : 502;

    const decoded = decodeBase64Limited(msg.bodyBase64, this.maxResponseBytes);
    if (!decoded.ok) {
      this.stats.badResponses += 1;
      waiter.reject(Object.assign(new Error(decoded.reason), { code: 'BAD_RESPONSE' }));
      return;
    }

    const bodyBytes = decoded.buffer;
    const headers = sanitizeResponseHeaders(msg.headers, {
      cleanPath: waiter.cleanPath,
      bodyLength: bodyBytes.length,
      method: waiter.method,
    });

    waiter.resolve({ status, headers, body: bodyBytes });
  }

  _handleTunnelText(tunnel, text) {
    let msg;
    try {
      msg = JSON.parse(text);
    } catch (_err) {
      this.stats.invalidMessages += 1;
      if (!tunnel.authenticated) {
        this._closeTunnel(tunnel, 1008, 'Invalid JSON');
      }
      return;
    }

    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || typeof msg.type !== 'string') {
      this.stats.invalidMessages += 1;
      if (!tunnel.authenticated) {
        this._closeTunnel(tunnel, 1008, 'Invalid message envelope');
      }
      return;
    }

    if (!tunnel.authenticated) {
      if (msg.type !== 'TUNNEL_REGISTER') {
        this.stats.securityBlockedCount += 1;
        this._closeTunnel(tunnel, 1008, 'Authentication required');
        return;
      }
      this._handleTunnelRegister(tunnel, msg);
      return;
    }

    if (msg.type === 'TUNNEL_HTTP_RES') {
      this._handleTunnelHttpRes(tunnel, msg);
      return;
    }

    this.stats.invalidMessages += 1;
  }

  _handleUpgrade(req, socket, head) {
    const rawUrl = typeof req.url === 'string' ? req.url : '';
    let upgradePath = '';
    if (rawUrl.startsWith('/') && !rawUrl.includes('?') && !rawUrl.includes('#')) {
      upgradePath = rawUrl;
    }
    if (upgradePath !== '/tunnel') {
      socket.end('HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }

    const upgradeHdr = String(req.headers.upgrade || '').toLowerCase();
    const connHdr = String(req.headers.connection || '').toLowerCase();
    const wsVersion = String(req.headers['sec-websocket-version'] || '');
    const wsKey = req.headers['sec-websocket-key'];
    if (
      upgradeHdr !== 'websocket' ||
      !connHdr.includes('upgrade') ||
      wsVersion !== '13' ||
      typeof wsKey !== 'string' ||
      !wsKey.trim()
    ) {
      socket.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }

    if (this.allTunnels.size >= this.maxTunnels * 2) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      return;
    }

    const acceptKey = computeAcceptKey(wsKey.trim());
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${acceptKey}\r\n\r\n`
    );
    socket.setNoDelay(true);

    const tunnel = {
      id: this.nextTunnelSeq++,
      socket,
      nodeId: null,
      publicKey: null,
      region: null,
      authenticated: false,
      closed: false,
      closing: false,
      connectedAt: Date.now(),
      challengeNonce: createHandshakeChallenge(),
      buffer: Buffer.alloc(0),
      fragState: null,
      pending: new Map(),
      pendingPings: new Map(),
      rttMs: null,
      lastRttMs: null,
      minRttMs: null,
      authTimer: null,
      pingTimer: null,
    };

    this.allTunnels.add(tunnel);

    tunnel.authTimer = this._trackTimeout(() => {
      if (!tunnel.closed && !tunnel.authenticated) {
        this.stats.rejectedRegistrations += 1;
        this._closeTunnel(tunnel, 1008, 'Authentication timeout');
      }
    }, AUTH_TIMEOUT_MS);

    const onChunk = (chunk) => {
      if (tunnel.closed) return;
      if (tunnel.buffer.length + chunk.length > this.wsMaxPayloadBytes + 65536) {
        this._closeTunnel(tunnel, 1009, 'Frame buffer exceeded limit');
        return;
      }
      tunnel.buffer = tunnel.buffer.length === 0
        ? Buffer.from(chunk)
        : Buffer.concat([tunnel.buffer, chunk]);

      const { frames, remaining, error } = decodeFrames(tunnel.buffer, {
        maxPayloadBytes: this.wsMaxPayloadBytes,
        expectMasked: true,
      });
      tunnel.buffer = remaining;

      if (error) {
        this.stats.invalidMessages += 1;
        this._closeTunnel(tunnel, error.code, error.reason);
        return;
      }

      processWsFrames(tunnel, frames, this.wsMaxPayloadBytes, {
        onPing: (payload) => {
          this._sendFrame(tunnel, payload, OPCODES.PONG);
        },
        onPong: (payload) => {
          const hex = payload.toString('hex');
          const sentAt = tunnel.pendingPings.get(hex);
          if (sentAt !== undefined) {
            tunnel.pendingPings.delete(hex);
            const rtt = Number(process.hrtime.bigint() - sentAt) / 1e6;
            tunnel.lastRttMs = rtt;
            tunnel.minRttMs = tunnel.minRttMs === null ? rtt : Math.min(tunnel.minRttMs, rtt);
            tunnel.rttMs = tunnel.rttMs === null ? rtt : tunnel.rttMs * 0.7 + rtt * 0.3;
          }
        },
        onClose: () => {
          this._closeTunnel(tunnel, 1000, 'Normal closure', { sendClose: true });
        },
        onText: (text) => {
          this._handleTunnelText(tunnel, text);
        },
        onProtocolError: (code, reason) => {
          this.stats.invalidMessages += 1;
          this._closeTunnel(tunnel, code, reason);
        },
      });
    };

    socket.on('data', onChunk);
    socket.on('error', () => {
      this._closeTunnel(tunnel, 1006, 'Socket error', { sendClose: false });
    });
    socket.on('close', () => {
      this._closeTunnel(tunnel, 1006, 'Socket closed', { sendClose: false });
    });

    this._sendJson(tunnel, {
      type: 'TUNNEL_CHALLENGE',
      nonce: tunnel.challengeNonce,
    });

    if (head && head.length > 0) {
      onChunk(head);
    }
  }

  _sendTunnelRequest(tunnel, { method, cleanPath, host }) {
    return new Promise((resolve, reject) => {
      if (!tunnel || tunnel.closed || !tunnel.authenticated) {
        reject(Object.assign(new Error('Tunnel unavailable'), { code: 'TUNNEL_CLOSED' }));
        return;
      }
      if (tunnel.pending.size >= this.maxPendingPerTunnel) {
        reject(Object.assign(new Error('Tunnel overloaded'), { code: 'TUNNEL_OVERLOADED' }));
        return;
      }

      const requestId = crypto.randomBytes(12).toString('hex');
      const timer = this._trackTimeout(() => {
        if (tunnel.pending.has(requestId)) {
          tunnel.pending.delete(requestId);
          reject(Object.assign(new Error('Tunnel request timed out'), { code: 'TIMEOUT' }));
        }
      }, this.requestTimeoutMs);

      tunnel.pending.set(requestId, {
        resolve,
        reject,
        timer,
        cleanPath,
        method,
      });

      const ok = this._sendJson(tunnel, {
        type: 'TUNNEL_HTTP_REQ',
        requestId,
        method,
        path: cleanPath,
        host,
      });
      if (!ok) {
        tunnel.pending.delete(requestId);
        this._clearTimer(timer);
        reject(Object.assign(new Error('Failed to write tunnel request'), { code: 'TUNNEL_CLOSED' }));
      }
    });
  }

  _getSortedLiveTunnels() {
    const live = [];
    for (const tunnel of this.tunnels.values()) {
      if (!tunnel.closed && tunnel.authenticated) {
        live.push(tunnel);
      }
    }
    live.sort((a, b) => {
      const rttA = a.rttMs === null ? Infinity : a.rttMs;
      const rttB = b.rttMs === null ? Infinity : b.rttMs;
      if (rttA !== rttB) return rttA - rttB;
      if (a.connectedAt !== b.connectedAt) return a.connectedAt - b.connectedAt;
      return a.nodeId.localeCompare(b.nodeId);
    });
    return live;
  }

  async _handleHttpRequest(req, res) {
    this.stats.totalRequests += 1;
    const method = String(req.method || '').toUpperCase();
    const isHead = method === 'HEAD';

    if (method !== 'GET' && method !== 'HEAD') {
      this.stats.blockedMethods += 1;
      this._writeErrorResponse(res, 405, 'Method Not Allowed', {
        extraHeaders: { allow: 'GET, HEAD' },
      });
      return;
    }

    const clientIp = (req.socket && req.socket.remoteAddress) || 'unknown';
    if (!this._checkRateLimit(clientIp)) {
      this._writeErrorResponse(res, 429, 'Too Many Requests', { isHead });
      return;
    }

    const rawUrl = typeof req.url === 'string' ? req.url : '';
    if (rawUrl === '/relay/status' || rawUrl.startsWith('/relay/status?')) {
      const tunnels = this.getActiveTunnels();
      const body = Buffer.from(
        JSON.stringify({
          ok: true,
          activeTunnels: tunnels.length,
          relayRegion: this.region,
          tunnels,
        }),
        'utf8'
      );
      this._writeHttpResponse(
        res,
        200,
        {
          'content-type': 'application/json; charset=utf-8',
          'content-length': String(body.length),
          ...FORCED_SECURITY_HEADERS,
        },
        body,
        { isHead }
      );
      return;
    }

    const pathCheck = isAllowedTunnelPath(rawUrl);
    if (!pathCheck.allowed) {
      this.stats.blockedPaths += 1;
      const status = pathCheck.reason === 'PRIVATE_KEY_QUERY_FORBIDDEN' ? 403 : 404;
      const msg = status === 403 ? 'Forbidden: private key query not allowed on relay' : 'Not Found';
      this._writeErrorResponse(res, status, msg, { isHead });
      return;
    }

    const safeHost = this.relayDomain
      ? sanitizeSafeHost(req.headers.host, { relayDomain: this.relayDomain })
      : '';

    let clientGone = false;
    res.on('close', () => {
      if (!res.writableEnded) clientGone = true;
    });

    const attempted = new Set();
    let lastFailStatus = 503;
    let lastFailMessage = 'No active tunnels available';
    let hadAttempt = false;

    while (!clientGone) {
      const candidates = this._getSortedLiveTunnels();
      if (candidates.length === 0 && !hadAttempt) {
        this._writeErrorResponse(res, 503, 'No active tunnels available', { isHead });
        return;
      }

      const nextTunnel = candidates.find(
        (t) => !attempted.has(t.id) && t.pending.size < this.maxPendingPerTunnel
      );
      if (!nextTunnel) {
        break;
      }

      if (hadAttempt) {
        this.stats.failoverCount += 1;
      }
      hadAttempt = true;
      attempted.add(nextTunnel.id);

      try {
        const result = await this._sendTunnelRequest(nextTunnel, {
          method,
          cleanPath: pathCheck.cleanPath,
          host: safeHost,
        });

        if (clientGone) return;

        if (result.status === 502 || result.status === 503 || result.status === 504) {
          lastFailStatus = result.status;
          lastFailMessage = `Upstream tunnel returned ${result.status}`;
          continue;
        }

        this.stats.proxiedRequests += 1;
        this.stats.bytesProxied += result.body.length;
        this._writeHttpResponse(res, result.status, result.headers, result.body, { isHead });
        return;
      } catch (err) {
        if (clientGone) return;
        if (err && err.code === 'TIMEOUT') {
          lastFailStatus = 504;
          lastFailMessage = 'Tunnel request timed out';
        } else if (err && err.code === 'TUNNEL_OVERLOADED') {
          lastFailStatus = 503;
          lastFailMessage = 'All tunnels busy';
        } else {
          lastFailStatus = 502;
          lastFailMessage = 'Tunnel upstream failed';
        }
      }
    }

    if (!clientGone) {
      this._writeErrorResponse(res, hadAttempt ? lastFailStatus : 503, lastFailMessage, { isHead });
    }
  }

  getActiveTunnels() {
    return this._getSortedLiveTunnels().map((t) => ({
      nodeId: t.nodeId,
      region: t.region,
      rttMs: t.rttMs !== null ? Number(t.rttMs.toFixed(3)) : null,
    }));
  }

  getStats() {
    return {
      running: this.running,
      host: this.host,
      port: this.port,
      relayDomain: this.relayDomain,
      relayRegion: this.region,
      activeTunnels: this.getActiveTunnels().length,
      ...this.stats,
    };
  }

  async start() {
    if (this.running) {
      return { host: this.host, port: this.port, relayDomain: this.relayDomain };
    }

    const requestListener = (req, res) => {
      this._handleHttpRequest(req, res).catch(() => {
        this._writeErrorResponse(res, 502, 'Relay error', {
          isHead: String(req.method || '').toUpperCase() === 'HEAD',
        });
      });
    };

    if (this.tlsKeyPath && this.tlsCertPath) {
      const key = fs.readFileSync(this.tlsKeyPath);
      const cert = fs.readFileSync(this.tlsCertPath);
      this.server = https.createServer({ key, cert }, requestListener);
    } else {
      this.server = http.createServer(requestListener);
    }

    this.server.on('connection', (socket) => {
      this.httpSockets.add(socket);
      socket.on('close', () => {
        this.httpSockets.delete(socket);
      });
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
      this.server.listen({ port: this.port, host: this.host, ipv6Only: this.host === '::' ? false : undefined });
    });

    this.server.on('error', (err) => {
      this.emit('error', err);
    });

    return { host: this.host, port: this.port, relayDomain: this.relayDomain };
  }

  async stop() {
    this.running = false;

    for (const tunnel of Array.from(this.allTunnels)) {
      this._closeTunnel(tunnel, 1001, 'Relay shutting down');
    }
    this.allTunnels.clear();
    this.tunnels.clear();

    for (const t of Array.from(this.activeTimers)) {
      clearTimeout(t);
      clearInterval(t);
    }
    this.activeTimers.clear();

    for (const socket of Array.from(this.httpSockets)) {
      if (!socket.destroyed) {
        socket.destroy();
      }
    }
    this.httpSockets.clear();

    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise((resolve) => {
        srv.close(() => resolve());
      });
    }
  }
}

class TunnelClient extends EventEmitter {
  constructor({
    wallet = null,
    relays = [],
    localGatewayPort,
    region = null,
    localMode = false,
    maxResponseBytes = DEFAULT_MAX_TUNNEL_BYTES,
    reconnectIntervalMs = 2000,
    maxReconnectMs = 60000,
    logger = console,
  } = {}) {
    super();

    if (!Number.isInteger(localGatewayPort) || localGatewayPort < 1 || localGatewayPort > 65535) {
      throw new Error(`Invalid localGatewayPort: ${localGatewayPort}`);
    }
    if (!Array.isArray(relays)) {
      throw new TypeError('relays must be an array of ws(s) URLs');
    }
    if (!Number.isInteger(maxResponseBytes) || maxResponseBytes < 1) {
      throw new Error(`Invalid maxResponseBytes: ${maxResponseBytes}`);
    }
    if (!Number.isInteger(reconnectIntervalMs) || reconnectIntervalMs < 1) {
      throw new Error(`Invalid reconnectIntervalMs: ${reconnectIntervalMs}`);
    }
    if (!Number.isInteger(maxReconnectMs) || maxReconnectMs < reconnectIntervalMs) {
      throw new Error(`Invalid maxReconnectMs: ${maxReconnectMs}`);
    }

    this.wallet = wallet || Wallet.generate();
    this.nodeId = deriveNodeId(this.wallet.publicKey);
    this.localGatewayPort = localGatewayPort;
    this.region = sanitizeRegion(region);
    this.localMode = Boolean(localMode);
    this.maxResponseBytes = maxResponseBytes;
    this.wsMaxPayloadBytes = Math.ceil((maxResponseBytes * 4) / 3) + 64 * 1024;
    this.reconnectIntervalMs = reconnectIntervalMs;
    this.maxReconnectMs = maxReconnectMs;
    this.logger = logger || { log() {}, warn() {}, error() {}, info() {} };

    const normalized = [];
    const seen = new Set();
    for (let i = 0; i < relays.length; i += 1) {
      const url = isAuthorizedRelayUrl(relays[i], { localMode: this.localMode });
      if (!url) {
        throw new Error(`Unauthorized or invalid relay URL: ${relays[i]}`);
      }
      if (!seen.has(url)) {
        seen.add(url);
        normalized.push(url);
      }
    }
    this.relays = normalized;

    this.running = false;
    this.connections = new Map(); // url -> conn state
    this.activeLocalRequests = new Set();
    this.stats = {
      proxiedRequests: 0,
      blockedRequests: 0,
      errors: 0,
    };
  }

  _sendClientFrame(conn, payload, opcode = OPCODES.TEXT) {
    if (!conn || !conn.socket || conn.socket.destroyed || conn.closed) {
      return false;
    }
    try {
      const frame = encodeFrame(payload, { opcode, fin: true, masked: true });
      conn.socket.write(frame);
      return true;
    } catch (_err) {
      return false;
    }
  }

  _sendClientJson(conn, obj) {
    return this._sendClientFrame(conn, JSON.stringify(obj), OPCODES.TEXT);
  }

  _sendHttpRes(conn, { requestId, status, headers, bodyBuf }) {
    const outHeaders = sanitizeClientForwardHeaders(headers);
    if (outHeaders['content-length'] === undefined && bodyBuf) {
      outHeaders['content-length'] = String(bodyBuf.length);
    }
    return this._sendClientJson(conn, {
      type: 'TUNNEL_HTTP_RES',
      requestId,
      status,
      headers: outHeaders,
      bodyBase64: bodyBuf && bodyBuf.length > 0 ? bodyBuf.toString('base64') : '',
    });
  }

  _handleTunnelHttpReq(conn, msg) {
    const requestId = msg && typeof msg.requestId === 'string' && REQUEST_ID_RE.test(msg.requestId)
      ? msg.requestId
      : null;
    if (!requestId) {
      this.stats.errors += 1;
      return;
    }

    const method = typeof msg.method === 'string' ? msg.method.toUpperCase() : '';
    if (method !== 'GET' && method !== 'HEAD') {
      this.stats.blockedRequests += 1;
      const bodyBuf = Buffer.from('Method Not Allowed', 'utf8');
      this._sendHttpRes(conn, {
        requestId,
        status: 405,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'content-length': String(bodyBuf.length) },
        bodyBuf,
      });
      return;
    }

    const pathCheck = isAllowedTunnelPath(msg.path);
    if (!pathCheck.allowed) {
      this.stats.blockedRequests += 1;
      const status = pathCheck.reason === 'PRIVATE_KEY_QUERY_FORBIDDEN' ? 403 : 404;
      const bodyBuf = Buffer.from(status === 403 ? 'Forbidden' : 'Not Found', 'utf8');
      this._sendHttpRes(conn, {
        requestId,
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'content-length': String(bodyBuf.length) },
        bodyBuf: method === 'HEAD' ? Buffer.alloc(0) : bodyBuf,
      });
      return;
    }

    const headers = {};
    if (typeof msg.host === 'string' && msg.host.trim()) {
      const candidate = msg.host.trim().toLowerCase().replace(/\.+$/, '');
      if (candidate && !candidate.includes('..') && SAFE_HOST_RE.test(candidate)) {
        headers.Host = candidate;
      }
    }

    const maxBytes = Math.min(this.maxResponseBytes, conn.maxResponseBytes || this.maxResponseBytes);
    let settled = false;
    const finish = (status, resHeaders, bodyBuf) => {
      if (settled) return;
      settled = true;
      this.activeLocalRequests.delete(localReq);
      this._sendHttpRes(conn, { requestId, status, headers: resHeaders, bodyBuf });
    };

    const localReq = http.request(
      {
        hostname: '127.0.0.1',
        port: this.localGatewayPort,
        path: pathCheck.cleanPath,
        method,
        family: 4,
        timeout: 9000,
        headers,
      },
      (localRes) => {
        const chunks = [];
        let total = 0;
        let overflow = false;

        localRes.on('data', (chunk) => {
          if (overflow) return;
          total += chunk.length;
          if (total > maxBytes) {
            overflow = true;
            localReq.destroy();
            this.stats.errors += 1;
            const errBuf = Buffer.from('Response Too Large', 'utf8');
            finish(502, { 'content-type': 'text/plain; charset=utf-8' }, method === 'HEAD' ? Buffer.alloc(0) : errBuf);
            return;
          }
          chunks.push(chunk);
        });

        localRes.on('end', () => {
          if (overflow) return;
          this.stats.proxiedRequests += 1;
          const bodyBuf = chunks.length > 0 ? Buffer.concat(chunks, total) : Buffer.alloc(0);
          finish(localRes.statusCode || 502, localRes.headers || {}, bodyBuf);
        });

        localRes.on('error', () => {
          if (overflow) return;
          this.stats.errors += 1;
          const errBuf = Buffer.from('Local Gateway Error', 'utf8');
          finish(502, { 'content-type': 'text/plain; charset=utf-8' }, method === 'HEAD' ? Buffer.alloc(0) : errBuf);
        });
      }
    );

    this.activeLocalRequests.add(localReq);

    localReq.on('timeout', () => {
      localReq.destroy();
      this.stats.errors += 1;
      const errBuf = Buffer.from('Local Gateway Timeout', 'utf8');
      finish(504, { 'content-type': 'text/plain; charset=utf-8' }, method === 'HEAD' ? Buffer.alloc(0) : errBuf);
    });

    localReq.on('error', () => {
      this.stats.errors += 1;
      const errBuf = Buffer.from('Local Gateway Unavailable', 'utf8');
      finish(502, { 'content-type': 'text/plain; charset=utf-8' }, method === 'HEAD' ? Buffer.alloc(0) : errBuf);
    });

    localReq.end();
  }

  _handleRelayText(conn, text) {
    let msg;
    try {
      msg = JSON.parse(text);
    } catch (_err) {
      this.stats.errors += 1;
      return;
    }

    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || typeof msg.type !== 'string') {
      this.stats.errors += 1;
      return;
    }

    if (msg.type === 'TUNNEL_CHALLENGE') {
      if (typeof msg.nonce !== 'string' || msg.nonce.length === 0 || msg.nonce.length > 256) {
        conn.lastError = 'Invalid challenge nonce from relay';
        this._teardownConn(conn, true);
        return;
      }
      const timestamp = Date.now();
      const signingObj = {
        type: 'TUNNEL_REGISTER',
        nodeId: this.nodeId,
        publicKey: this.wallet.publicKey,
        region: this.region,
        nonce: msg.nonce,
        timestamp,
      };
      const signature = this.wallet.sign(signingObj);
      this._sendClientJson(conn, {
        ...signingObj,
        signature,
      });
      return;
    }

    if (msg.type === 'TUNNEL_READY') {
      conn.authenticated = true;
      conn.relayRegion = sanitizeRegion(msg.relayRegion);
      conn.maxResponseBytes =
        Number.isInteger(msg.maxResponseBytes) && msg.maxResponseBytes > 0
          ? Math.min(this.maxResponseBytes, msg.maxResponseBytes)
          : this.maxResponseBytes;
      conn.attempts = 0;
      conn.lastError = null;
      conn.connectedAt = Date.now();
      this.emit('relay:connected', { url: conn.url, relayRegion: conn.relayRegion });
      return;
    }

    if (msg.type === 'TUNNEL_HTTP_REQ') {
      this._handleTunnelHttpReq(conn, msg);
    }
  }

  _scheduleReconnect(conn) {
    if (!this.running || conn.stopped || conn.reconnectTimer) return;
    const delay = Math.min(
      this.maxReconnectMs,
      this.reconnectIntervalMs * Math.pow(2, Math.min(conn.attempts, 16))
    );
    conn.attempts += 1;
    conn.reconnectTimer = setTimeout(() => {
      conn.reconnectTimer = null;
      if (this.running && !conn.stopped) {
        this._connectRelay(conn);
      }
    }, delay);
    conn.reconnectTimer.unref();
  }

  _teardownConn(conn, shouldReconnect, { sendClose = false } = {}) {
    if (conn.closed && !conn.req && !conn.socket) {
      if (shouldReconnect) this._scheduleReconnect(conn);
      return;
    }

    const wasConnected = conn.connected || conn.authenticated;
    conn.closed = true;
    conn.connecting = false;
    conn.connected = false;
    conn.authenticated = false;
    conn.buffer = Buffer.alloc(0);
    conn.fragState = null;

    if (conn.req) {
      const req = conn.req;
      conn.req = null;
      req.destroy();
    }

    if (conn.socket) {
      const sock = conn.socket;
      conn.socket = null;
      if (sendClose && !sock.destroyed) {
        try {
          sock.write(encodeCloseFrame(1000, 'Client closing', true));
        } catch (_err) {
          // ignore
        }
      }
      if (!sock.destroyed) {
        sock.end();
        sock.destroy();
      }
    }

    if (wasConnected) {
      this.emit('relay:disconnected', { url: conn.url, lastError: conn.lastError });
    }

    if (shouldReconnect) {
      this._scheduleReconnect(conn);
    }
  }

  _connectRelay(conn) {
    if (!this.running || conn.stopped || conn.connecting || conn.connected) return;

    let parsed;
    try {
      parsed = new URL(conn.url);
    } catch (err) {
      conn.lastError = err.message;
      this.emit('relay:error', { url: conn.url, error: err });
      return;
    }

    const isTls = parsed.protocol === 'wss:';
    const transport = isTls ? https : http;
    const defaultPort = isTls ? 443 : 80;
    const port = parsed.port ? Number(parsed.port) : defaultPort;
    const wsKey = crypto.randomBytes(16).toString('base64');

    conn.closed = false;
    conn.connecting = true;
    conn.buffer = Buffer.alloc(0);
    conn.fragState = null;

    const rawHostname = parsed.hostname;
    const isBracketedV6 = rawHostname.startsWith('[') && rawHostname.endsWith(']');
    const reqHostname = isBracketedV6 ? rawHostname.slice(1, -1) : rawHostname;

    const req = transport.request({
      hostname: reqHostname,
      port,
      path: parsed.pathname || '/tunnel',
      method: 'GET',
      family: isBracketedV6 ? 6 : 4,
      headers: {
        Host: parsed.host,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': wsKey,
        'Sec-WebSocket-Version': '13',
      },
    });
    conn.req = req;

    req.on('upgrade', (res, socket, head) => {
      if (conn.stopped || !this.running) {
        socket.destroy();
        return;
      }
      conn.req = null;

      const expectedAccept = computeAcceptKey(wsKey);
      const actualAccept = String(res.headers['sec-websocket-accept'] || '');
      if (res.statusCode !== 101 || actualAccept !== expectedAccept) {
        conn.lastError = 'Invalid WebSocket upgrade handshake from relay';
        socket.destroy();
        this._teardownConn(conn, true);
        return;
      }

      conn.connecting = false;
      conn.connected = true;
      conn.socket = socket;
      socket.setNoDelay(true);

      const onChunk = (chunk) => {
        if (conn.closed || conn.stopped) return;
        if (conn.buffer.length + chunk.length > this.wsMaxPayloadBytes + 65536) {
          conn.lastError = 'Relay frame exceeded limit';
          this._teardownConn(conn, true);
          return;
        }
        conn.buffer = conn.buffer.length === 0
          ? Buffer.from(chunk)
          : Buffer.concat([conn.buffer, chunk]);

        const { frames, remaining, error } = decodeFrames(conn.buffer, {
          maxPayloadBytes: this.wsMaxPayloadBytes,
          expectMasked: false,
        });
        conn.buffer = remaining;

        if (error) {
          conn.lastError = error.reason;
          this._teardownConn(conn, true);
          return;
        }

        processWsFrames(conn, frames, this.wsMaxPayloadBytes, {
          onPing: (payload) => {
            this._sendClientFrame(conn, payload, OPCODES.PONG);
          },
          onPong: () => {},
          onClose: () => {
            this._teardownConn(conn, true, { sendClose: true });
          },
          onText: (text) => {
            this._handleRelayText(conn, text);
          },
          onProtocolError: (_code, reason) => {
            conn.lastError = reason;
            this._teardownConn(conn, true);
          },
        });
      };

      socket.on('data', onChunk);
      socket.on('error', (err) => {
        conn.lastError = err ? err.message : 'Socket error';
        this._teardownConn(conn, true);
      });
      socket.on('close', () => {
        this._teardownConn(conn, true);
      });

      if (head && head.length > 0) {
        onChunk(head);
      }
    });

    req.on('response', (res) => {
      res.resume();
      conn.lastError = `Unexpected HTTP status ${res.statusCode} from relay`;
      this._teardownConn(conn, true);
    });

    req.on('error', (err) => {
      conn.lastError = err ? err.message : 'Connection error';
      this.emit('relay:error', { url: conn.url, error: err });
      this._teardownConn(conn, true);
    });

    req.end();
  }

  async start() {
    if (this.running) {
      return this.getStatus();
    }
    this.running = true;

    for (let i = 0; i < this.relays.length; i += 1) {
      const url = this.relays[i];
      const conn = {
        url,
        req: null,
        socket: null,
        connecting: false,
        connected: false,
        authenticated: false,
        closed: false,
        stopped: false,
        buffer: Buffer.alloc(0),
        fragState: null,
        reconnectTimer: null,
        attempts: 0,
        lastError: null,
        connectedAt: null,
        relayRegion: null,
        maxResponseBytes: this.maxResponseBytes,
      };
      this.connections.set(url, conn);
      this._connectRelay(conn);
    }

    return this.getStatus();
  }

  async stop() {
    this.running = false;

    for (const localReq of Array.from(this.activeLocalRequests)) {
      localReq.destroy();
    }
    this.activeLocalRequests.clear();

    for (const conn of this.connections.values()) {
      conn.stopped = true;
      if (conn.reconnectTimer) {
        clearTimeout(conn.reconnectTimer);
        conn.reconnectTimer = null;
      }
      this._teardownConn(conn, false, { sendClose: true });
    }
    this.connections.clear();
  }

  getStatus() {
    const relays = [];
    for (const conn of this.connections.values()) {
      relays.push({
        url: conn.url,
        connected: conn.connected,
        authenticated: conn.authenticated,
        relayRegion: conn.relayRegion,
        attempts: conn.attempts,
        lastError: conn.lastError,
        connectedAt: conn.connectedAt,
      });
    }
    return {
      nodeId: this.nodeId,
      region: this.region,
      localGatewayPort: this.localGatewayPort,
      running: this.running,
      relays,
      ...this.stats,
    };
  }
}

module.exports = {
  TunnelRelayServer,
  TunnelClient,
  isAuthorizedRelayUrl,
  isAllowedTunnelPath,
  ALLOWED_RESPONSE_HEADERS,
  DEFAULT_MAX_TUNNEL_BYTES,
};
