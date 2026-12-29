'use strict';

const crypto = require('crypto');
const dgram = require('dgram');
const EventEmitter = require('events');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');

const { deriveNodeId, hashData, validatePublicKey, verifySignature } = require('./wallet');

const MULTICAST_GROUP = '239.255.77.88';
const MULTICAST_PORT = 41234;
const BEACON_INTERVAL_MS = 3000;
const BEACON_MAX_AGE_MS = 120000;
const PROTOCOL_VERSION = 'p2p-chain/1';
const NODE_ID_RE = /^node-[a-f0-9]{16}$/;
const HASH64_RE = /^[a-f0-9]{64}$/;

// --- Minimal pure-Node ASN.1 DER encoder for self-signed ECDSA P-256 X.509 v3 cert ---
function derLen(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  let n = length;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, content) {
  const body = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

function derSeq(items) {
  return derTlv(0x30, items);
}

function derSet(items) {
  return derTlv(0x31, items);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    if (v === 0) {
      out.push(0);
    } else {
      const tmp = [];
      while (v > 0) {
        tmp.unshift(v & 0x7f);
        v >>= 7;
      }
      for (let j = 0; j < tmp.length - 1; j += 1) tmp[j] |= 0x80;
      out.push(...tmp);
    }
  }
  return derTlv(0x06, Buffer.from(out));
}

function derInt(buf) {
  let b = Buffer.isBuffer(buf) ? buf : Buffer.from([buf]);
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) {
    b = b.slice(1);
  }
  if ((b[0] & 0x80) !== 0) {
    b = Buffer.concat([Buffer.from([0]), b]);
  }
  return derTlv(0x02, b);
}

function derBitString(buf) {
  return derTlv(0x03, Buffer.concat([Buffer.from([0]), buf]));
}

function derUtf8(str) {
  return derTlv(0x0c, Buffer.from(String(str), 'utf8'));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yr = String(date.getUTCFullYear() % 100).padStart(2, '0');
  const s = `${yr}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(s, 'ascii'));
}

function derToPem(label, derBuf) {
  const b64 = derBuf.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function generateSelfSignedTlsCert(commonName = 'mi-chain-node') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  const serial = crypto.randomBytes(12);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  // ecdsa-with-SHA256 = 1.2.840.10045.4.3.2
  const sigAlg = derSeq([derOid('1.2.840.10045.4.3.2')]);
  const name = derSeq([
    derSet([derSeq([derOid('2.5.4.3'), derUtf8(String(commonName).slice(0, 64))])]),
  ]);

  const notBefore = new Date(Date.now() - 60 * 60 * 1000);
  const notAfter = new Date(Date.now() + 10 * 365 * 24 * 60 * 60 * 1000);
  const validity = derSeq([derUtcTime(notBefore), derUtcTime(notAfter)]);

  // v3 explicit tag [0] -> INTEGER 2
  const version = derTlv(0xa0, derInt(2));
  // BasicConstraints CA:FALSE
  const basicConstraints = derSeq([derOid('2.5.29.19'), derTlv(0x01, Buffer.from([0xff])), derTlv(0x04, derSeq([]))]);
  const extensions = derTlv(0xa3, derSeq([basicConstraints]));

  const tbsCert = derSeq([
    version,
    derInt(serial),
    sigAlg,
    name,
    validity,
    name,
    spkiDer,
    extensions,
  ]);

  const signature = crypto.sign('sha256', tbsCert, privateKey);
  const certDer = derSeq([tbsCert, sigAlg, derBitString(signature)]);
  const certPem = derToPem('CERTIFICATE', certDer);
  const fingerprintSha256 = crypto.createHash('sha256').update(certDer).digest('hex');

  return {
    certPem,
    keyPem,
    certDer,
    fingerprintSha256,
  };
}

function loadOrCreateTlsIdentity(dataDir, nodeId) {
  const safeDir = path.resolve(dataDir);
  const certPath = path.join(safeDir, 'p2p-tls-cert.pem');
  const keyPath = path.join(safeDir, 'p2p-tls-key.pem');
  try {
    if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
      const certPem = fs.readFileSync(certPath, 'utf8');
      const keyPem = fs.readFileSync(keyPath, 'utf8');
      const b64 = certPem
        .replace(/-----BEGIN CERTIFICATE-----/g, '')
        .replace(/-----END CERTIFICATE-----/g, '')
        .replace(/\s+/g, '');
      const certDer = Buffer.from(b64, 'base64');
      if (certDer.length > 0 && keyPem.includes('PRIVATE KEY')) {
        const fingerprintSha256 = crypto.createHash('sha256').update(certDer).digest('hex');
        return { certPem, keyPem, certDer, fingerprintSha256 };
      }
    }
  } catch (_err) {
    // Regenerate cleanly if unreadable.
  }
  fs.mkdirSync(safeDir, { recursive: true });
  const generated = generateSelfSignedTlsCert(nodeId || 'mi-chain-node');
  fs.writeFileSync(certPath, generated.certPem, { encoding: 'utf8', mode: 0o644 });
  fs.writeFileSync(keyPath, generated.keyPem, { encoding: 'utf8', mode: 0o600 });
  return generated;
}

function startTlsWsProxy({
  listenHost = '0.0.0.0',
  listenPort = 0,
  targetHost = '127.0.0.1',
  targetPort,
  certPem,
  keyPem,
} = {}) {
  return new Promise((resolve, reject) => {
    const server = tls.createServer({ cert: certPem, key: keyPem }, (tlsSocket) => {
      const upstream = net.connect({ host: targetHost, port: targetPort });
      tlsSocket.on('error', () => upstream.destroy());
      upstream.on('error', () => tlsSocket.destroy());
      tlsSocket.pipe(upstream);
      upstream.pipe(tlsSocket);
    });
    server.on('error', reject);
    server.listen(listenPort, listenHost, () => {
      const addr = server.address();
      resolve({
        server,
        port: addr && typeof addr === 'object' ? addr.port : listenPort,
        stop: () => new Promise((res) => server.close(() => res())),
      });
    });
  });
}

/**
 * Deterministic "la papa caliente" rotating VPS/relay schedule.
 * Every full/VPS-eligible node participates automatically.
 * Rank 0 is the current PRIMARY_VPS for the given chainHeight epoch.
 */
function computeRotatingRelayOrder(nodes, chainHeight = 0) {
  if (!Array.isArray(nodes)) return [];
  const epoch = Number.isInteger(chainHeight) && chainHeight >= 0 ? chainHeight : 0;
  const seen = new Set();
  const eligible = [];
  for (const n of nodes) {
    if (!n || typeof n !== 'object') continue;
    const nodeId = typeof n.nodeId === 'string' ? n.nodeId : '';
    if (!NODE_ID_RE.test(nodeId) || seen.has(nodeId)) continue;
    if (n.relayCapable === false || n.mode === 'light' || n.operationMode === 'light') continue;
    seen.add(nodeId);
    const score = hashData(`${epoch}:${nodeId}`);
    eligible.push({ ...n, nodeId, score });
  }
  eligible.sort((a, b) => (a.score < b.score ? -1 : a.score > b.score ? 1 : 0));
  return eligible.map((entry, idx) => ({
    nodeId: entry.nodeId,
    rank: idx + 1,
    role: idx === 0 ? 'PRIMARY_VPS' : 'ROTATING_VPS',
    score: entry.score,
    endpoint: entry.endpoint || null,
    tlsCertSha256: entry.tlsCertSha256 || null,
  }));
}

function getSigningSeedPayload(doc) {
  return {
    version: doc.version,
    networkId: doc.networkId,
    updatedAt: doc.updatedAt,
    rotationRule: doc.rotationRule,
    seeds: doc.seeds,
  };
}

function signSeedList(wallet, { networkId = 'local-ipv4-testnet', seeds = [], version = 1 } = {}) {
  const cleanSeeds = [];
  for (const s of seeds) {
    if (!s || typeof s !== 'object') continue;
    if (typeof s.wssUrl !== 'string' || !s.wssUrl.toLowerCase().startsWith('wss://')) continue;
    const item = {
      wssUrl: s.wssUrl.trim(),
      nodeId: typeof s.nodeId === 'string' ? s.nodeId : null,
      role: s.role === 'PRIMARY_VPS' ? 'PRIMARY_VPS' : 'ROTATING_VPS',
    };
    if (typeof s.certSha256 === 'string' && HASH64_RE.test(s.certSha256)) {
      item.certSha256 = s.certSha256;
    }
    cleanSeeds.push(item);
  }
  const signerNodeId = wallet.nodeId || deriveNodeId(wallet.publicKey);
  const doc = {
    version,
    networkId,
    updatedAt: new Date().toISOString(),
    rotationRule: 'all-full-nodes-become-vps',
    signerNodeId,
    signerPublicKey: wallet.publicKey,
    seeds: cleanSeeds,
  };
  doc.signature = wallet.sign(getSigningSeedPayload(doc));
  return doc;
}

function verifySeedList(doc, expectedPublicKey = null) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
  if (!Array.isArray(doc.seeds)) return false;
  const pub = expectedPublicKey || doc.signerPublicKey;
  if (!validatePublicKey(pub)) return false;
  if (doc.signerNodeId && doc.signerNodeId !== deriveNodeId(pub)) return false;
  for (const s of doc.seeds) {
    if (!s || typeof s.wssUrl !== 'string' || !s.wssUrl.toLowerCase().startsWith('wss://')) {
      return false;
    }
    if (s.certSha256 !== undefined && s.certSha256 !== null && !HASH64_RE.test(String(s.certSha256))) {
      return false;
    }
  }
  return verifySignature(pub, getSigningSeedPayload(doc), doc.signature);
}

function isLanIpv4(addr) {
  if (typeof addr !== 'string') return false;
  const parts = addr.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (parts[0] === 10) return true;
  if (parts[0] === 192 && parts[1] === 168) return true;
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
  if (parts[0] === 127) return true;
  return false;
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, oct) => ((acc << 8) | (Number(oct) & 0xff)) >>> 0, 0);
}

function intToIpv4(num) {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join('.');
}

function getLanBroadcastTargets() {
  const targets = [];
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    const list = ifaces[name] || [];
    for (const info of list) {
      if (!info || info.internal || info.family !== 'IPv4') continue;
      if (!isLanIpv4(info.address)) continue;
      // Skip link-local 169.254.x.x
      if (info.address.startsWith('169.254.')) continue;
      let broadcast = null;
      if (info.netmask) {
        const ipNum = ipv4ToInt(info.address);
        const maskNum = ipv4ToInt(info.netmask);
        broadcast = intToIpv4((ipNum | (~maskNum >>> 0)) >>> 0);
      }
      targets.push({ address: info.address, broadcast, iface: name });
    }
  }
  return targets;
}

class LanDiscoveryService extends EventEmitter {
  constructor({
    wallet,
    networkId,
    genesisHash,
    difficulty,
    minBlockIntervalMs,
    tlsPort,
    tlsCertSha256,
    getChainHeight = () => 0,
    getRelayEligible = () => true,
    multicastGroup = MULTICAST_GROUP,
    multicastPort = MULTICAST_PORT,
    intervalMs = BEACON_INTERVAL_MS,
  } = {}) {
    super();
    this.wallet = wallet;
    this.networkId = networkId;
    this.genesisHash = genesisHash;
    this.difficulty = difficulty;
    this.minBlockIntervalMs = minBlockIntervalMs;
    this.tlsPort = tlsPort;
    this.tlsCertSha256 = tlsCertSha256;
    this.getChainHeight = getChainHeight;
    this.getRelayEligible = getRelayEligible;
    this.multicastGroup = multicastGroup;
    this.multicastPort = multicastPort;
    this.intervalMs = intervalMs;
    this.socket = null;
    this.timer = null;
    this.running = false;
  }

  buildBeacon() {
    const nodeId = this.wallet.nodeId || deriveNodeId(this.wallet.publicKey);
    const signingBody = {
      type: 'MI_CHAIN_BEACON',
      protocol: PROTOCOL_VERSION,
      nodeId,
      networkId: this.networkId,
      genesisHash: this.genesisHash,
      difficulty: this.difficulty,
      minBlockIntervalMs: this.minBlockIntervalMs,
      tlsPort: this.tlsPort,
      tlsCertSha256: this.tlsCertSha256,
      relayCapable: Boolean(this.getRelayEligible()),
      vpsRole: this.getRelayEligible() ? 'ROTATING_VPS' : 'CLIENT',
      chainHeight: Number(this.getChainHeight()) || 0,
      timestamp: Date.now(),
    };
    const signature = this.wallet.sign(signingBody);
    return {
      ...signingBody,
      publicKey: this.wallet.publicKey,
      signature,
    };
  }

  static verifyBeacon(msg, expectedNetworkId, expectedGenesisHash, expectedDifficulty, expectedIntervalMs) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return null;
    if (msg.type !== 'MI_CHAIN_BEACON' || msg.protocol !== PROTOCOL_VERSION) return null;
    if (msg.networkId !== expectedNetworkId || msg.genesisHash !== expectedGenesisHash) return null;
    if (msg.difficulty !== expectedDifficulty) return null;
    if (expectedIntervalMs !== undefined && msg.minBlockIntervalMs !== expectedIntervalMs) return null;
    if (!validatePublicKey(msg.publicKey) || msg.nodeId !== deriveNodeId(msg.publicKey)) return null;
    if (!Number.isInteger(msg.tlsPort) || msg.tlsPort <= 0 || msg.tlsPort > 65535) return null;
    if (typeof msg.tlsCertSha256 !== 'string' || !HASH64_RE.test(msg.tlsCertSha256)) return null;
    if (typeof msg.timestamp !== 'number' || Math.abs(Date.now() - msg.timestamp) > BEACON_MAX_AGE_MS) {
      return null;
    }
    const signingBody = {
      type: msg.type,
      protocol: msg.protocol,
      nodeId: msg.nodeId,
      networkId: msg.networkId,
      genesisHash: msg.genesisHash,
      difficulty: msg.difficulty,
      minBlockIntervalMs: msg.minBlockIntervalMs,
      tlsPort: msg.tlsPort,
      tlsCertSha256: msg.tlsCertSha256,
      relayCapable: Boolean(msg.relayCapable),
      vpsRole: msg.vpsRole,
      chainHeight: msg.chainHeight,
      timestamp: msg.timestamp,
    };
    if (!verifySignature(msg.publicKey, signingBody, msg.signature)) return null;
    return signingBody;
  }

  start() {
    if (this.running) return Promise.resolve();
    this.running = true;
    return new Promise((resolve) => {
      const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this.socket = sock;
      sock.on('error', () => {
        // Keep node running even if LAN multicast is unavailable on a host adapter.
      });
      sock.on('message', (buf, rinfo) => {
        if (!isLanIpv4(rinfo.address)) return;
        let msg;
        try {
          msg = JSON.parse(buf.toString('utf8'));
        } catch (_err) {
          return;
        }
        const verified = LanDiscoveryService.verifyBeacon(
          msg,
          this.networkId,
          this.genesisHash,
          this.difficulty,
          this.minBlockIntervalMs
        );
        if (!verified || verified.nodeId === this.wallet.nodeId) return;
        this.emit('peer:discovered', {
          ...verified,
          wssUrl: `wss://${rinfo.address}:${verified.tlsPort}`,
          publicKey: msg.publicKey,
        });
      });
      sock.bind(this.multicastPort, () => {
        try {
          sock.addMembership(this.multicastGroup);
        } catch (_err) {
          // Non-fatal on restricted interfaces.
        }
        try {
          sock.setMulticastTTL(2);
          sock.setMulticastLoopback(false);
        } catch (_err) {
          // Ignore.
        }
        this.sendBeacon();
        this.timer = setInterval(() => this.sendBeacon(), this.intervalMs);
        if (this.timer.unref) this.timer.unref();
        resolve();
      });
    });
  }

  sendBeacon() {
    if (!this.running || !this.tlsPort) return;
    if (!this.getRelayEligible()) return;
    let buf;
    try {
      buf = Buffer.from(JSON.stringify(this.buildBeacon()), 'utf8');
    } catch (_err) {
      return;
    }

    const targets = getLanBroadcastTargets();
    if (targets.length === 0 && this.socket) {
      try {
        this.socket.send(buf, 0, buf.length, this.multicastPort, this.multicastGroup, () => {});
      } catch (_err) {
        // Ignore.
      }
      return;
    }

    // Bind one ephemeral UDP socket per LAN interface (Windows multi-NIC fix:
    // ensures multicast AND subnet broadcast physically leave on Wi-Fi, not just WSL/VPN).
    for (const t of targets) {
      let tx;
      try {
        tx = dgram.createSocket({ type: 'udp4' });
        tx.on('error', () => {
          try { tx.close(); } catch (_e) {}
        });
        tx.bind({ address: t.address, port: 0 }, () => {
          let pending = 1;
          const done = () => {
            pending -= 1;
            if (pending <= 0) {
              try { tx.close(); } catch (_e) {}
            }
          };
          try { tx.setMulticastTTL(2); } catch (_e) {}
          try { tx.setMulticastInterface(t.address); } catch (_e) {}
          try { tx.setBroadcast(true); } catch (_e) {}

          if (t.broadcast) {
            pending += 1;
            tx.send(buf, 0, buf.length, this.multicastPort, t.broadcast, done);
          }
          tx.send(buf, 0, buf.length, this.multicastPort, this.multicastGroup, done);
        });
      } catch (_err) {
        if (tx) {
          try { tx.close(); } catch (_e) {}
        }
      }
    }
  }

  stop() {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.socket) {
      try {
        this.socket.close();
      } catch (_err) {
        // Ignore.
      }
      this.socket = null;
    }
  }
}

module.exports = {
  MULTICAST_GROUP,
  MULTICAST_PORT,
  generateSelfSignedTlsCert,
  loadOrCreateTlsIdentity,
  startTlsWsProxy,
  computeRotatingRelayOrder,
  signSeedList,
  verifySeedList,
  LanDiscoveryService,
};
