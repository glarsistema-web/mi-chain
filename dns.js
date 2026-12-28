'use strict';

const dgram = require('dgram');
const dns = require('dns');
const http = require('http');
const https = require('https');
const EventEmitter = require('events');

const DNS_TYPES = Object.freeze({
  A: 1,
  AAAA: 28,
  TXT: 16,
  ANY: 255,
});

const DNS_RCODES = Object.freeze({
  NOERROR: 0,
  FORMERR: 1,
  SERVFAIL: 2,
  NXDOMAIN: 3,
  NOTIMP: 4,
  REFUSED: 5,
});

const DNS_CLASSES = Object.freeze({
  IN: 1,
  ANY: 255,
});

const DNS_HEADER_LENGTH = 12;
const DNS_FLAG_QR = 0x8000;
const DNS_FLAG_OPCODE_MASK = 0x7800;
const DNS_FLAG_AA = 0x0400;
const DNS_FLAG_RD = 0x0100;
const DNS_FLAG_RA = 0x0080;
const DNS_FLAG_RCODE_MASK = 0x000f;

const MAX_DOMAIN_WIRE_BYTES = 255;
const MAX_DOMAIN_TEXT_LENGTH = 253;
const MAX_LABEL_BYTES = 63;
const MAX_TXT_CHUNK_BYTES = 255;
const MAX_GATEWAY_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_GATEWAY_TIMEOUT_MS = 3000;
const MAX_RATE_LIMIT_ENTRIES = 1000;
const MAX_PENDING_UPSTREAMS = 256;
const MAX_TTL_SECONDS = 0x7fffffff;

const TLD_RE = /^[a-z0-9-]{2,32}$/;
const IPV4_STRICT_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;
const HASH64_RE = /^[a-f0-9]{64}$/;
const UNSAFE_DOMAIN_CHARS_RE = /[\x00-\x1f\x7f\s/\\:?#@]/;

const SILENT_LOGGER = Object.freeze({
  log() {},
  info() {},
  warn() {},
  error() {},
});

function isValidIPv4(value) {
  return typeof value === 'string' && IPV4_STRICT_RE.test(value);
}

function parseIPv4ToBuffer(ip) {
  if (!isValidIPv4(ip)) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  const octets = ip.split('.').map(Number);
  return Buffer.from(octets);
}

function parseUpstreamDns(value) {
  if (value === null || value === undefined || value === '') {
    return null;
  }
  if (typeof value !== 'string') {
    throw new TypeError('upstreamDns must be a "host:port" string or null');
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  if (/[\x00-\x1f\x7f\s/\\?#@]/.test(trimmed) || trimmed.includes('://') || trimmed.includes('[')) {
    throw new Error(`Invalid upstreamDns format (expected IPv4/host:port): ${value}`);
  }
  const colonIdx = trimmed.lastIndexOf(':');
  if (colonIdx <= 0 || colonIdx !== trimmed.indexOf(':') || colonIdx === trimmed.length - 1) {
    throw new Error(`Invalid upstreamDns format (expected host:port): ${value}`);
  }
  const host = trimmed.slice(0, colonIdx);
  const portStr = trimmed.slice(colonIdx + 1);
  if (!/^\d+$/.test(portStr)) {
    throw new Error(`Invalid upstreamDns port: ${portStr}`);
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`upstreamDns port out of range (1..65535): ${port}`);
  }
  const isV4 = isValidIPv4(host);
  if (!isV4) {
    if (/^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+))*$/i.test(host)) {
      throw new Error(`Invalid upstreamDns IPv4 literal: ${host}`);
    }
    if (!HOSTNAME_RE.test(host) || host.includes('..')) {
      throw new Error(`Invalid upstreamDns host: ${host}`);
    }
    const labels = host.split('.');
    for (const label of labels) {
      if (label.length < 1 || label.length > MAX_LABEL_BYTES || label.startsWith('-') || label.endsWith('-')) {
        throw new Error(`Invalid upstreamDns host label: ${label}`);
      }
    }
  }
  return { host, port, isIPv4: isV4 };
}

function normalizeGatewayUrl(urlStr) {
  if (typeof urlStr !== 'string') {
    throw new TypeError('Each gatewayUrl must be a string');
  }
  const trimmed = urlStr.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new Error(`Invalid gatewayUrl: ${urlStr}`);
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Malformed gatewayUrl: ${urlStr}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported gatewayUrl protocol (expected http: or https:): ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('gatewayUrl must not contain embedded credentials');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('gatewayUrl must not contain query parameters or fragments');
  }
  if (parsed.port) {
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid gatewayUrl port: ${parsed.port}`);
    }
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${cleanPath}`;
}

function encodeDomainName(name) {
  if (typeof name !== 'string') {
    throw new TypeError('Domain name must be a string');
  }
  if (name.length === 0) {
    throw new Error('Domain name must not be empty');
  }
  if (name === '.') {
    return Buffer.from([0x00]);
  }
  if (UNSAFE_DOMAIN_CHARS_RE.test(name)) {
    throw new Error(`Domain name contains disallowed characters: ${JSON.stringify(name)}`);
  }

  const withoutTrailingDot = name.endsWith('.') ? name.slice(0, -1) : name;
  if (withoutTrailingDot.length === 0 || withoutTrailingDot.endsWith('.')) {
    throw new Error(`Invalid domain name: ${name}`);
  }

  const labels = withoutTrailingDot.split('.');
  const chunks = [];
  let wireBytes = 1; // trailing null byte

  for (const label of labels) {
    const labelBuf = Buffer.from(label, 'utf8');
    if (labelBuf.length < 1 || labelBuf.length > MAX_LABEL_BYTES) {
      throw new Error(`DNS label length out of range (1..63 bytes): ${label}`);
    }
    wireBytes += 1 + labelBuf.length;
    if (wireBytes > MAX_DOMAIN_WIRE_BYTES) {
      throw new Error(`Encoded DNS domain name exceeds ${MAX_DOMAIN_WIRE_BYTES} bytes`);
    }
    chunks.push(Buffer.from([labelBuf.length]), labelBuf);
  }

  chunks.push(Buffer.from([0x00]));
  return Buffer.concat(chunks, wireBytes);
}

function decodeDomainName(buf, offset = 0, maxHops = 16) {
  if (!Buffer.isBuffer(buf)) {
    throw new TypeError('buf must be a Buffer');
  }
  if (!Number.isInteger(offset) || offset < 0 || offset >= buf.length) {
    throw new RangeError(`DNS domain offset out of bounds: ${offset}`);
  }
  if (!Number.isInteger(maxHops) || maxHops < 0) {
    throw new RangeError(`maxHops must be a non-negative integer: ${maxHops}`);
  }

  const labels = [];
  const visited = new Set();
  let pos = offset;
  let nextOffset = null;
  let hops = 0;
  let wireBytes = 0;

  while (true) {
    if (pos < 0 || pos >= buf.length) {
      throw new Error('Unexpected end of DNS packet while decoding domain name');
    }
    if (visited.has(pos)) {
      throw new Error(`DNS compression pointer loop detected at offset ${pos}`);
    }
    visited.add(pos);

    const lenByte = buf[pos];
    if (lenByte === 0x00) {
      wireBytes += 1;
      if (wireBytes > MAX_DOMAIN_WIRE_BYTES) {
        throw new Error(`Decoded DNS domain name exceeds ${MAX_DOMAIN_WIRE_BYTES} bytes`);
      }
      if (nextOffset === null) {
        nextOffset = pos + 1;
      }
      break;
    }

    const typeBits = lenByte & 0xc0;
    if (typeBits === 0xc0) {
      if (pos + 1 >= buf.length) {
        throw new Error('Truncated DNS compression pointer');
      }
      hops += 1;
      if (hops > maxHops) {
        throw new Error(`DNS compression pointer exceeded maxHops (${maxHops})`);
      }
      const target = ((lenByte & 0x3f) << 8) | buf[pos + 1];
      if (target >= buf.length) {
        throw new Error(`DNS compression pointer target out of bounds: ${target}`);
      }
      if (nextOffset === null) {
        nextOffset = pos + 2;
      }
      pos = target;
      continue;
    }

    if (typeBits !== 0x00) {
      throw new Error(`Unsupported DNS label type bits: 0x${typeBits.toString(16)}`);
    }

    if (lenByte > MAX_LABEL_BYTES) {
      throw new Error(`DNS label exceeds ${MAX_LABEL_BYTES} bytes`);
    }
    if (pos + 1 + lenByte > buf.length) {
      throw new Error('Truncated DNS label');
    }

    wireBytes += 1 + lenByte;
    if (wireBytes > MAX_DOMAIN_WIRE_BYTES) {
      throw new Error(`Decoded DNS domain name exceeds ${MAX_DOMAIN_WIRE_BYTES} bytes`);
    }

    const labelBuf = buf.subarray(pos + 1, pos + 1 + lenByte);
    for (let i = 0; i < labelBuf.length; i += 1) {
      if (labelBuf[i] === 0x00) {
        throw new Error('DNS label contains null byte');
      }
    }
    labels.push(labelBuf.toString('utf8'));
    pos += 1 + lenByte;
  }

  return {
    name: labels.join('.'),
    nextOffset,
  };
}

function parseDnsQuery(buf) {
  if (!Buffer.isBuffer(buf)) {
    throw new TypeError('DNS query packet must be a Buffer');
  }
  if (buf.length < DNS_HEADER_LENGTH) {
    throw new Error(`DNS packet too short: expected >= ${DNS_HEADER_LENGTH} bytes, got ${buf.length}`);
  }

  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);

  if ((flags & DNS_FLAG_QR) !== 0) {
    throw new Error('DNS packet is a response, not a query (QR=1)');
  }
  if (qdcount < 1) {
    throw new Error('DNS query contains no questions (qdcount=0)');
  }

  const { name: qname, nextOffset } = decodeDomainName(buf, DNS_HEADER_LENGTH);
  if (nextOffset + 4 > buf.length) {
    throw new Error('Truncated DNS question section (missing qtype/qclass)');
  }

  const qtype = buf.readUInt16BE(nextOffset);
  const qclass = buf.readUInt16BE(nextOffset + 2);
  const questionEnd = nextOffset + 4;

  return {
    id,
    flags,
    qdcount,
    qname,
    qtype,
    qclass,
    questionEnd,
  };
}

function encodeTxtRdata(text) {
  const raw = Buffer.from(String(text ?? ''), 'utf8');
  if (raw.length === 0) {
    return Buffer.from([0x00]);
  }
  const parts = [];
  for (let offset = 0; offset < raw.length; offset += MAX_TXT_CHUNK_BYTES) {
    const chunk = raw.subarray(offset, Math.min(offset + MAX_TXT_CHUNK_BYTES, raw.length));
    parts.push(Buffer.from([chunk.length]), chunk);
  }
  const rdata = Buffer.concat(parts);
  if (rdata.length > 0xffff) {
    throw new Error(`DNS TXT RDATA exceeds 65535 bytes (${rdata.length})`);
  }
  return rdata;
}

function buildDnsResponse({
  id,
  queryFlags = 0,
  qname,
  qtype = DNS_TYPES.A,
  qclass = DNS_CLASSES.IN,
  rcode = DNS_RCODES.NOERROR,
  answers = [],
  authoritative = true,
  recursionAvailable = false,
} = {}) {
  if (!Number.isInteger(id) || id < 0 || id > 0xffff) {
    throw new RangeError(`Invalid DNS transaction id: ${id}`);
  }
  if (!Number.isInteger(queryFlags) || queryFlags < 0 || queryFlags > 0xffff) {
    throw new RangeError(`Invalid DNS queryFlags: ${queryFlags}`);
  }
  if (!Number.isInteger(qtype) || qtype < 0 || qtype > 0xffff) {
    throw new RangeError(`Invalid DNS qtype: ${qtype}`);
  }
  if (!Number.isInteger(qclass) || qclass < 0 || qclass > 0xffff) {
    throw new RangeError(`Invalid DNS qclass: ${qclass}`);
  }
  if (!Number.isInteger(rcode) || rcode < 0 || rcode > 0x0f) {
    throw new RangeError(`Invalid DNS rcode: ${rcode}`);
  }
  if (!Array.isArray(answers)) {
    throw new TypeError('DNS answers must be an array');
  }
  if (answers.length > 0xffff) {
    throw new RangeError(`Too many DNS answers: ${answers.length}`);
  }

  let flags = DNS_FLAG_QR | (queryFlags & DNS_FLAG_OPCODE_MASK) | (queryFlags & DNS_FLAG_RD) | (rcode & DNS_FLAG_RCODE_MASK);
  if (authoritative) {
    flags |= DNS_FLAG_AA;
  }
  if (recursionAvailable) {
    flags |= DNS_FLAG_RA;
  }

  const questionParts = [];
  let qdcount = 0;
  if (qname !== undefined && qname !== null) {
    const qnameBuf = qname === '' ? Buffer.from([0x00]) : encodeDomainName(qname);
    const qMeta = Buffer.allocUnsafe(4);
    qMeta.writeUInt16BE(qtype, 0);
    qMeta.writeUInt16BE(qclass, 2);
    questionParts.push(qnameBuf, qMeta);
    qdcount = 1;
  }

  const answerParts = [];
  for (const ans of answers) {
    if (!ans || typeof ans !== 'object') {
      throw new TypeError('Each DNS answer must be an object');
    }
    const ansName = ans.name !== undefined ? ans.name : qname;
    const ansNameBuf = ansName === '' ? Buffer.from([0x00]) : encodeDomainName(ansName);
    const ansType = ans.type;
    const ansClass = ans.class !== undefined ? ans.class : DNS_CLASSES.IN;
    const rawTtl = ans.ttl !== undefined ? ans.ttl : 60;
    if (!Number.isInteger(rawTtl) || rawTtl < 0 || rawTtl > MAX_TTL_SECONDS) {
      throw new RangeError(`Invalid DNS answer TTL: ${rawTtl}`);
    }
    if (!Number.isInteger(ansClass) || ansClass < 0 || ansClass > 0xffff) {
      throw new RangeError(`Invalid DNS answer class: ${ansClass}`);
    }

    let rdata;
    if (ansType === DNS_TYPES.A) {
      rdata = parseIPv4ToBuffer(ans.ip);
    } else if (ansType === DNS_TYPES.TXT) {
      rdata = encodeTxtRdata(ans.text);
    } else {
      throw new Error(`Unsupported DNS answer type: ${ansType}`);
    }

    const rrHeader = Buffer.allocUnsafe(10);
    rrHeader.writeUInt16BE(ansType, 0);
    rrHeader.writeUInt16BE(ansClass, 2);
    rrHeader.writeUInt32BE(rawTtl, 4);
    rrHeader.writeUInt16BE(rdata.length, 8);
    answerParts.push(ansNameBuf, rrHeader, rdata);
  }

  const header = Buffer.allocUnsafe(DNS_HEADER_LENGTH);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(qdcount, 4);
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  return Buffer.concat([header, ...questionParts, ...answerParts]);
}

function stripSingleTrailingDot(value) {
  if (typeof value !== 'string') {
    return null;
  }
  const lowered = value.trim().toLowerCase();
  if (!lowered) {
    return null;
  }
  return lowered.endsWith('.') ? lowered.slice(0, -1) : lowered;
}

function isSafeDomainName(domain) {
  if (typeof domain !== 'string' || domain.length === 0 || domain.length > MAX_DOMAIN_TEXT_LENGTH) {
    return false;
  }
  if (UNSAFE_DOMAIN_CHARS_RE.test(domain)) {
    return false;
  }
  if (domain.includes('..') || domain.startsWith('.') || domain.endsWith('.')) {
    return false;
  }
  const labels = domain.split('.');
  for (const label of labels) {
    if (
      label.length < 1 ||
      label.length > MAX_LABEL_BYTES ||
      label.startsWith('-') ||
      label.endsWith('-') ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      return false;
    }
  }
  return true;
}

function findTransactionById(blockchain, txId) {
  if (!blockchain || !txId || !Array.isArray(blockchain.chain)) {
    return null;
  }
  for (let i = blockchain.chain.length - 1; i >= 0; i -= 1) {
    const block = blockchain.chain[i];
    const txs = block && Array.isArray(block.transactions) ? block.transactions : null;
    if (!txs) continue;
    for (const tx of txs) {
      if (tx && tx.id === txId) {
        return tx;
      }
    }
  }
  return null;
}

function sanitizeResolvedRecord(domain, contentHash, isPublic, blockIndex) {
  if (typeof contentHash !== 'string') {
    return null;
  }
  const normHash = contentHash.trim().toLowerCase();
  if (!HASH64_RE.test(normHash)) {
    return null;
  }
  if (!Number.isInteger(blockIndex) || blockIndex < 0) {
    return null;
  }
  return {
    name: domain,
    contentHash: normHash,
    isPublic: Boolean(isPublic),
    blockIndex,
  };
}

class ChainDnsServer extends EventEmitter {
  constructor({
    host = '127.0.0.1',
    port = 5353,
    tld = 'chain',
    defaultGatewayIp = '127.0.0.1',
    ttl = 60,
    blockchain = null,
    nameResolver = null,
    gatewayUrls = [],
    upstreamDns = null,
    upstreamTimeoutMs = 3000,
    rateLimit = { maxQueries: 120, windowMs: 10000 },
    logger = console,
  } = {}) {
    super();

    if (!isValidIPv4(host)) {
      throw new Error(`Invalid DNS bind host (must be IPv4): ${host}`);
    }
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new RangeError(`Invalid DNS port (expected 0..65535): ${port}`);
    }
    const normTld = typeof tld === 'string' ? tld.trim().toLowerCase() : '';
    if (!TLD_RE.test(normTld)) {
      throw new Error(`Invalid TLD (expected /^[a-z0-9-]{2,32}$/): ${tld}`);
    }
    if (!isValidIPv4(defaultGatewayIp)) {
      throw new Error(`Invalid defaultGatewayIp (must be IPv4): ${defaultGatewayIp}`);
    }
    if (!Number.isInteger(ttl) || ttl < 0 || ttl > MAX_TTL_SECONDS) {
      throw new RangeError(`Invalid TTL (expected integer 0..${MAX_TTL_SECONDS}): ${ttl}`);
    }
    if (!Array.isArray(gatewayUrls)) {
      throw new TypeError('gatewayUrls must be an array');
    }
    if (!Number.isInteger(upstreamTimeoutMs) || upstreamTimeoutMs <= 0) {
      throw new RangeError(`Invalid upstreamTimeoutMs: ${upstreamTimeoutMs}`);
    }
    if (nameResolver !== null && nameResolver !== undefined && typeof nameResolver !== 'function') {
      throw new TypeError('nameResolver must be a function or null');
    }

    const maxQueries = rateLimit && rateLimit.maxQueries !== undefined ? rateLimit.maxQueries : 120;
    const windowMs = rateLimit && rateLimit.windowMs !== undefined ? rateLimit.windowMs : 10000;
    if (!Number.isInteger(maxQueries) || maxQueries <= 0) {
      throw new RangeError(`Invalid rateLimit.maxQueries: ${maxQueries}`);
    }
    if (!Number.isInteger(windowMs) || windowMs <= 0) {
      throw new RangeError(`Invalid rateLimit.windowMs: ${windowMs}`);
    }

    this.host = host;
    this.port = port;
    this.tld = normTld;
    this.defaultGatewayIp = defaultGatewayIp;
    this.ttl = ttl;
    this.blockchain = blockchain || null;
    this.nameResolver = nameResolver || null;
    this.gatewayUrls = gatewayUrls.map(normalizeGatewayUrl);
    this.upstreamDns = parseUpstreamDns(upstreamDns);
    this.upstreamTimeoutMs = upstreamTimeoutMs;
    this.rateLimitConfig = { maxQueries, windowMs };
    this.logger = logger || SILENT_LOGGER;

    this.socket = null;
    this.running = false;
    this._stopping = false;
    this.rateLimits = new Map();
    this.pendingUpstreams = new Set();
    this.activeHttpRequests = new Set();

    this.stats = {
      totalQueries: 0,
      chainHits: 0,
      chainMisses: 0,
      txtQueries: 0,
      refusedQueries: 0,
      upstreamForwarded: 0,
      upstreamErrors: 0,
      malformedPackets: 0,
      rateLimitedCount: 0,
      gatewayQueries: 0,
      gatewayFailovers: 0,
    };
  }

  _checkRateLimit(clientIp) {
    const key = typeof clientIp === 'string' && clientIp ? clientIp : 'unknown';
    const now = Date.now();
    const { maxQueries, windowMs } = this.rateLimitConfig;
    const cutoff = now - windowMs;

    if (this.rateLimits.size > MAX_RATE_LIMIT_ENTRIES) {
      for (const [ip, timestamps] of this.rateLimits) {
        const fresh = timestamps.filter((ts) => ts > cutoff);
        if (fresh.length === 0) {
          this.rateLimits.delete(ip);
        } else if (fresh.length !== timestamps.length) {
          this.rateLimits.set(ip, fresh);
        }
      }
      while (this.rateLimits.size > MAX_RATE_LIMIT_ENTRIES) {
        const oldestKey = this.rateLimits.keys().next().value;
        if (oldestKey === undefined) break;
        this.rateLimits.delete(oldestKey);
      }
    }

    const existing = this.rateLimits.get(key);
    const active = existing ? existing.filter((ts) => ts > cutoff) : [];

    if (active.length >= maxQueries) {
      // Refresh LRU position while keeping bounded timestamp array
      this.rateLimits.delete(key);
      this.rateLimits.set(key, active);
      this.stats.rateLimitedCount += 1;
      return false;
    }

    active.push(now);
    this.rateLimits.delete(key);
    this.rateLimits.set(key, active);
    return true;
  }

  _fetchFromGateway(baseUrl, domain) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (err, value) => {
        if (settled) return;
        settled = true;
        if (req) {
          this.activeHttpRequests.delete(req);
        }
        if (err) reject(err);
        else resolve(value);
      };

      const targetUrl = `${baseUrl}/dns/${encodeURIComponent(domain)}`;
      let parsed;
      try {
        parsed = new URL(targetUrl);
      } catch (err) {
        done(err);
        return;
      }

      const transport = parsed.protocol === 'https:' ? https : http;
      let req;
      req = transport.request(
        parsed,
        {
          method: 'GET',
          family: 4,
          timeout: DEFAULT_GATEWAY_TIMEOUT_MS,
          agent: false,
          headers: {
            Accept: 'application/json',
            Connection: 'close',
          },
        },
        (res) => {
          if (res.statusCode !== 200) {
            res.resume();
            const err = new Error(`Gateway returned HTTP ${res.statusCode}`);
            err.statusCode = res.statusCode;
            done(err);
            return;
          }

          const chunks = [];
          let totalBytes = 0;

          res.on('data', (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > MAX_GATEWAY_RESPONSE_BYTES) {
              const err = new Error(`Gateway response exceeded ${MAX_GATEWAY_RESPONSE_BYTES} bytes`);
              res.destroy();
              req.destroy();
              done(err);
              return;
            }
            chunks.push(chunk);
          });

          res.on('end', () => {
            try {
              const text = Buffer.concat(chunks, totalBytes).toString('utf8');
              const data = JSON.parse(text);
              if (!data || typeof data !== 'object' || Array.isArray(data)) {
                done(new Error('Gateway returned non-object JSON'));
                return;
              }
              const sanitized = sanitizeResolvedRecord(
                domain,
                data.contentHash,
                data.isPublic,
                data.blockIndex
              );
              if (!sanitized) {
                done(new Error('Gateway returned invalid domain record fields'));
                return;
              }
              done(null, sanitized);
            } catch (err) {
              done(err);
            }
          });

          res.on('error', (err) => done(err));
        }
      );

      this.activeHttpRequests.add(req);

      req.on('timeout', () => {
        req.destroy(new Error(`Gateway request timed out after ${DEFAULT_GATEWAY_TIMEOUT_MS}ms`));
      });
      req.on('error', (err) => done(err));
      req.end();
    });
  }

  async resolveChainDomain(qname) {
    const normalized = stripSingleTrailingDot(qname);
    if (!normalized) {
      return null;
    }
    const suffix = `.${this.tld}`;
    if (!normalized.endsWith(suffix) || normalized === this.tld) {
      return null;
    }
    if (!isSafeDomainName(normalized)) {
      return null;
    }

    if (this.nameResolver) {
      const record = await this.nameResolver(normalized);
      if (!record || typeof record !== 'object') {
        return null;
      }
      return sanitizeResolvedRecord(
        normalized,
        record.contentHash,
        record.isPublic,
        record.blockIndex
      );
    }

    if (this.blockchain) {
      if (typeof this.blockchain.resolveNameRecord === 'function') {
        const record = this.blockchain.resolveNameRecord(normalized);
        if (!record || typeof record !== 'object') {
          return null;
        }
        return sanitizeResolvedRecord(
          normalized,
          record.contentHash,
          record.isPublic,
          record.blockIndex
        );
      }
      if (typeof this.blockchain.resolveName !== 'function') {
        return null;
      }
      const record = this.blockchain.resolveName(normalized);
      if (!record || typeof record !== 'object') {
        return null;
      }
      const tx = findTransactionById(this.blockchain, record.txId);
      const data = tx && tx.data && typeof tx.data === 'object' && !Array.isArray(tx.data)
        ? tx.data
        : {};
      const publicReadKey =
        typeof data.publicReadKey === 'string' && HASH64_RE.test(data.publicReadKey.toLowerCase())
          ? data.publicReadKey.toLowerCase()
          : null;
      const isPublic = Boolean(data.isPublic && publicReadKey);
      return sanitizeResolvedRecord(
        normalized,
        record.contentHash,
        isPublic,
        record.blockIndex
      );
    }

    if (this.gatewayUrls.length > 0) {
      this.stats.gatewayQueries += 1;
      for (let i = 0; i < this.gatewayUrls.length; i += 1) {
        if (this._stopping) {
          return null;
        }
        try {
          return await this._fetchFromGateway(this.gatewayUrls[i], normalized);
        } catch (err) {
          if (i < this.gatewayUrls.length - 1) {
            this.stats.gatewayFailovers += 1;
          }
          if (this.logger && typeof this.logger.warn === 'function' && err.statusCode !== 404) {
            this.logger.warn(`[DNS] Gateway ${i + 1}/${this.gatewayUrls.length} fallo para ${normalized}: ${err.message}`);
          }
        }
      }
      return null;
    }

    return null;
  }

  _sendBuffer(buf, rinfo) {
    if (!this.running || !this.socket || !rinfo) {
      return;
    }
    try {
      this.socket.send(buf, rinfo.port, rinfo.address, (err) => {
        if (err && this.running && this.logger && typeof this.logger.warn === 'function') {
          this.logger.warn(`[DNS] Error enviando respuesta UDP: ${err.message}`);
        }
      });
    } catch (err) {
      if (this.running && this.logger && typeof this.logger.warn === 'function') {
        this.logger.warn(`[DNS] Excepcion enviando respuesta UDP: ${err.message}`);
      }
    }
  }

  _sendServfail(query, rinfo) {
    try {
      const resp = buildDnsResponse({
        id: query.id,
        queryFlags: query.flags,
        qname: query.qname,
        qtype: query.qtype,
        qclass: query.qclass,
        rcode: DNS_RCODES.SERVFAIL,
        answers: [],
        authoritative: false,
        recursionAvailable: Boolean(this.upstreamDns),
      });
      this._sendBuffer(resp, rinfo);
    } catch {
      // Ignore invalid echoed qname on error fallback
    }
  }

  _forwardToUpstream(rawQuery, query, rinfo) {
    if (!this.upstreamDns || !this.running) {
      this._sendServfail(query, rinfo);
      return;
    }
    if (this.pendingUpstreams.size >= MAX_PENDING_UPSTREAMS) {
      this.stats.upstreamErrors += 1;
      this._sendServfail(query, rinfo);
      return;
    }

    this.stats.upstreamForwarded += 1;
    const targetPort = this.upstreamDns.port;
    const targetHost = this.upstreamDns.host;
    let expectedAddress = this.upstreamDns.isIPv4 ? targetHost : null;

    const upSocket = dgram.createSocket('udp4');
    const pending = { socket: upSocket, timer: null, closed: false };
    this.pendingUpstreams.add(pending);

    const cleanup = () => {
      if (pending.closed) return;
      pending.closed = true;
      if (pending.timer) {
        clearTimeout(pending.timer);
        pending.timer = null;
      }
      this.pendingUpstreams.delete(pending);
      try {
        upSocket.close();
      } catch {
        // Already closed
      }
    };

    pending.timer = setTimeout(() => {
      cleanup();
      this.stats.upstreamErrors += 1;
      this._sendServfail(query, rinfo);
    }, this.upstreamTimeoutMs);
    pending.timer.unref();

    upSocket.on('error', () => {
      if (pending.closed) return;
      cleanup();
      this.stats.upstreamErrors += 1;
      this._sendServfail(query, rinfo);
    });

    upSocket.on('message', (resp, upRinfo) => {
      if (pending.closed) return;
      if (upRinfo.port !== targetPort) {
        return;
      }
      if (expectedAddress !== null && upRinfo.address !== expectedAddress) {
        return;
      }
      if (!Buffer.isBuffer(resp) || resp.length < DNS_HEADER_LENGTH) {
        return;
      }
      if (resp.readUInt16BE(0) !== query.id) {
        return;
      }
      if ((resp.readUInt16BE(2) & DNS_FLAG_QR) === 0) {
        return;
      }
      cleanup();
      this._sendBuffer(resp, rinfo);
    });

    const sendRaw = (addr) => {
      if (pending.closed || !this.running) {
        cleanup();
        return;
      }
      expectedAddress = addr;
      try {
        upSocket.send(rawQuery, targetPort, addr, (err) => {
          if (err && !pending.closed) {
            cleanup();
            this.stats.upstreamErrors += 1;
            this._sendServfail(query, rinfo);
          }
        });
      } catch {
        if (!pending.closed) {
          cleanup();
          this.stats.upstreamErrors += 1;
          this._sendServfail(query, rinfo);
        }
      }
    };

    if (expectedAddress !== null) {
      sendRaw(expectedAddress);
    } else {
      dns.lookup(targetHost, { family: 4 }, (err, address) => {
        if (pending.closed || !this.running) {
          cleanup();
          return;
        }
        if (err || !isValidIPv4(address)) {
          cleanup();
          this.stats.upstreamErrors += 1;
          this._sendServfail(query, rinfo);
          return;
        }
        sendRaw(address);
      });
    }
  }

  async _handleMessage(msg, rinfo) {
    if (!this.running || !Buffer.isBuffer(msg)) {
      return;
    }

    if (!this._checkRateLimit(rinfo && rinfo.address)) {
      return;
    }

    this.stats.totalQueries += 1;

    let query;
    try {
      query = parseDnsQuery(msg);
    } catch {
      this.stats.malformedPackets += 1;
      if (msg.length >= DNS_HEADER_LENGTH && (msg.readUInt16BE(2) & DNS_FLAG_QR) === 0) {
        try {
          const resp = buildDnsResponse({
            id: msg.readUInt16BE(0),
            queryFlags: msg.readUInt16BE(2),
            qname: null,
            rcode: DNS_RCODES.FORMERR,
            answers: [],
            authoritative: false,
            recursionAvailable: false,
          });
          this._sendBuffer(resp, rinfo);
        } catch {
          // Ignore send/build errors on malformed packets
        }
      }
      return;
    }

    const normName = stripSingleTrailingDot(query.qname) || '';
    const leakCheckName = query.qname.trim().toLowerCase().replace(/\.+$/, '');
    const suffix = `.${this.tld}`;
    const isChainExact = leakCheckName === this.tld;
    const isChainSub = leakCheckName.endsWith(suffix);

    if (isChainExact || isChainSub) {
      if (isChainExact || !isSafeDomainName(normName)) {
        this.stats.chainMisses += 1;
        const resp = buildDnsResponse({
          id: query.id,
          queryFlags: query.flags,
          qname: query.qname,
          qtype: query.qtype,
          qclass: query.qclass,
          rcode: DNS_RCODES.NXDOMAIN,
          answers: [],
          authoritative: true,
          recursionAvailable: false,
        });
        this._sendBuffer(resp, rinfo);
        return;
      }

      let resolved;
      try {
        resolved = await this.resolveChainDomain(normName);
      } catch (err) {
        this.stats.upstreamErrors += 1;
        if (this.logger && typeof this.logger.warn === 'function') {
          this.logger.warn(`[DNS] Error resolviendo ${normName}: ${err && err.message ? err.message : err}`);
        }
        if (this.running) {
          this._sendServfail(query, rinfo);
        }
        return;
      }
      if (!this.running) {
        return;
      }

      if (!resolved) {
        this.stats.chainMisses += 1;
        const resp = buildDnsResponse({
          id: query.id,
          queryFlags: query.flags,
          qname: query.qname,
          qtype: query.qtype,
          qclass: query.qclass,
          rcode: DNS_RCODES.NXDOMAIN,
          answers: [],
          authoritative: true,
          recursionAvailable: false,
        });
        this._sendBuffer(resp, rinfo);
        return;
      }

      if (query.qclass !== DNS_CLASSES.IN && query.qclass !== DNS_CLASSES.ANY) {
        const resp = buildDnsResponse({
          id: query.id,
          queryFlags: query.flags,
          qname: query.qname,
          qtype: query.qtype,
          qclass: query.qclass,
          rcode: DNS_RCODES.NOTIMP,
          answers: [],
          authoritative: true,
          recursionAvailable: false,
        });
        this._sendBuffer(resp, rinfo);
        return;
      }

      const answers = [];
      const txtValue = `contentHash=${resolved.contentHash} block=${resolved.blockIndex} public=${resolved.isPublic ? 'true' : 'false'}`;

      if (query.qtype === DNS_TYPES.A) {
        this.stats.chainHits += 1;
        answers.push({
          name: query.qname,
          type: DNS_TYPES.A,
          ttl: this.ttl,
          ip: this.defaultGatewayIp,
        });
      } else if (query.qtype === DNS_TYPES.TXT) {
        this.stats.txtQueries += 1;
        this.stats.chainHits += 1;
        answers.push({
          name: query.qname,
          type: DNS_TYPES.TXT,
          ttl: this.ttl,
          text: txtValue,
        });
      } else if (query.qtype === DNS_TYPES.ANY) {
        this.stats.txtQueries += 1;
        this.stats.chainHits += 1;
        answers.push(
          {
            name: query.qname,
            type: DNS_TYPES.A,
            ttl: this.ttl,
            ip: this.defaultGatewayIp,
          },
          {
            name: query.qname,
            type: DNS_TYPES.TXT,
            ttl: this.ttl,
            text: txtValue,
          }
        );
      } else if (query.qtype === DNS_TYPES.AAAA) {
        this.stats.chainHits += 1;
        // Standard NOERROR with 0 answers so dual-stack browsers use IPv4 cleanly
      } else {
        this.stats.chainHits += 1;
      }

      const resp = buildDnsResponse({
        id: query.id,
        queryFlags: query.flags,
        qname: query.qname,
        qtype: query.qtype,
        qclass: query.qclass,
        rcode: DNS_RCODES.NOERROR,
        answers,
        authoritative: true,
        recursionAvailable: false,
      });
      this._sendBuffer(resp, rinfo);
      return;
    }

    if (this.upstreamDns) {
      this._forwardToUpstream(msg, query, rinfo);
      return;
    }

    this.stats.refusedQueries += 1;
    const resp = buildDnsResponse({
      id: query.id,
      queryFlags: query.flags,
      qname: query.qname,
      qtype: query.qtype,
      qclass: query.qclass,
      rcode: DNS_RCODES.REFUSED,
      answers: [],
      authoritative: false,
      recursionAvailable: false,
    });
    this._sendBuffer(resp, rinfo);
  }

  async start() {
    if (this.running && this.socket) {
      return { host: this.host, port: this.port };
    }

    const socket = dgram.createSocket('udp4');
    this.socket = socket;
    this._stopping = false;

    return new Promise((resolve, reject) => {
      let settled = false;

      const onStartupError = (err) => {
        if (settled) return;
        settled = true;
        this.socket = null;
        this.running = false;
        try {
          socket.close();
        } catch {
          // Already closed
        }
        reject(err);
      };

      socket.once('error', onStartupError);
      socket.on('message', (msg, rinfo) => {
        this._handleMessage(msg, rinfo).catch((err) => {
          this.stats.malformedPackets += 1;
          if (this.logger && typeof this.logger.warn === 'function') {
            this.logger.warn(`[DNS] Error procesando paquete UDP: ${err.message}`);
          }
        });
      });

      socket.bind(this.port, this.host, () => {
        if (settled) return;
        settled = true;
        socket.removeListener('error', onStartupError);
        socket.on('error', (err) => {
          if (this.running) {
            this.emit('error', err);
          }
        });
        const addr = socket.address();
        this.port = addr.port;
        this.running = true;
        this.emit('listening', { host: this.host, port: this.port });
        resolve({ host: this.host, port: this.port });
      });
    });
  }

  async stop() {
    this._stopping = true;
    this.running = false;

    for (const pending of Array.from(this.pendingUpstreams)) {
      pending.closed = true;
      if (pending.timer) {
        clearTimeout(pending.timer);
        pending.timer = null;
      }
      this.pendingUpstreams.delete(pending);
      try {
        pending.socket.close();
      } catch {
        // Already closed
      }
    }

    for (const req of Array.from(this.activeHttpRequests)) {
      this.activeHttpRequests.delete(req);
      try {
        req.destroy();
      } catch {
        // Already destroyed
      }
    }

    const socket = this.socket;
    this.socket = null;
    if (!socket) {
      return;
    }

    await new Promise((resolve) => {
      let finished = false;
      const done = () => {
        if (finished) return;
        finished = true;
        resolve();
      };
      try {
        socket.close(done);
      } catch {
        done();
      }
    });
  }

  getStats() {
    return {
      ...this.stats,
      running: this.running,
      host: this.host,
      port: this.port,
      tld: this.tld,
      defaultGatewayIp: this.defaultGatewayIp,
      upstreamConfigured: Boolean(this.upstreamDns),
      gatewayCount: this.gatewayUrls.length,
      pendingUpstreams: this.pendingUpstreams.size,
      rateLimitEntries: this.rateLimits.size,
    };
  }
}

module.exports = {
  ChainDnsServer,
  parseDnsQuery,
  buildDnsResponse,
  encodeDomainName,
  decodeDomainName,
  DNS_TYPES,
  DNS_RCODES,
};
