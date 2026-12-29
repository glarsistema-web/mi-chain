'use strict';

const EventEmitter = require('events');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');
const { execFileSync } = require('child_process');

const { Wallet, deriveNodeId } = require('./wallet');
const {
  DistributedStorage,
  DEFAULT_CHUNK_SIZE,
  generateEncryptionKey,
  sanitizeFileName,
  assertNoSymlinkPath,
} = require('./storage');
const {
  Blockchain,
  TX_TYPES,
  DEFAULT_DIFFICULTY,
  DEFAULT_MAX_BLOCK_SIZE,
  DEFAULT_BLOCK_INTERVAL_MS,
  roundCoins,
  isValidVirtualName,
} = require('./blockchain');
const {
  P2PNode,
  isAuthorizedPeerEndpoint,
  isPrivateOrLocalHost,
} = require('./p2p');
const { TunnelRelayServer, TunnelClient } = require('./tunnel');
const { ChainDnsServer } = require('./dns');
const {
  loadOrCreateTlsIdentity,
  startTlsWsProxy,
  computeRotatingRelayOrder,
  LanDiscoveryService,
} = require('./discovery');

const MAX_API_BODY_BYTES = 1 * 1024 * 1024;
const HASH64_RE = /^[a-f0-9]{64}$/;
const DEFAULT_MINE_INTERVAL_MS = 3000;
const MIN_MINE_INTERVAL_MS = 100;
const DEFAULT_RECONNECT_INTERVAL_MS = 10000;
const MIN_RECONNECT_INTERVAL_MS = 500;
const MAX_RECONNECT_BACKOFF_MS = 60000;
const MAX_JOIN_TOKEN_LENGTH = 4096;
const DEFAULT_CACHE_MAX_BYTES = 32 * 1024 * 1024;
const DEFAULT_CACHE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_CACHE_MAX_ENTRIES = 512;

const VALID_PROFILES = Object.freeze(new Set(['pc', 'mobile']));
const VALID_HYBRID_MODES = Object.freeze(new Set(['auto', 'light', 'full']));
const VALID_NETWORK_TYPES = Object.freeze(new Set(['wifi', 'cellular', 'ethernet', 'offline', 'unknown']));

const POSITIONAL_MODES = Object.freeze({
  privada: 'privada',
  publica: 'publica',
  minar: 'minar',
  menu: 'menu',
  gateway: 'gateway',
  relay: 'relay',
  dns: 'dns',
  nodo: 'node',
  demo: 'demo',
});

const VIEWER_SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'none'; script-src 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; media-src 'self' data:; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cache-Control': 'no-store',
});

const SITE_BUNDLE_TYPE = 'mi-chain-site/1';
const SITE_BUNDLE_FILENAME = 'mi-chain-site.bundle.json';
const MAX_SITE_BUNDLE_FILES = 200;
const MAX_SITE_BUNDLE_RAW_BYTES = 15 * 1024 * 1024;

const PORTAL_SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeTitle(title) {
  if (typeof title !== 'string') return null;
  const cleaned = title.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 80);
  return cleaned.length > 0 ? cleaned : null;
}

function formatDurationMs(ms) {
  const safe = Math.max(0, Math.ceil(Number(ms) || 0));
  if (safe === 0) return 'ahora';
  const totalSec = Math.ceil(safe / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins >= 60) {
    const hrs = Math.floor(mins / 60);
    return `${hrs}h ${mins % 60}m`;
  }
  if (mins > 0) {
    return `${mins}m ${secs}s`;
  }
  return `${secs}s`;
}

function formatIntervalMinutes(ms) {
  const val = Number(ms) || 0;
  if (val <= 0) return '0s (sin espera)';
  if (val % 60000 === 0) return `${val / 60000} min`;
  return formatDurationMs(val);
}

function formatCoins(value) {
  const r = roundCoins(Number(value) || 0);
  if (Number.isInteger(r)) return String(r);
  return r.toFixed(8).replace(/\.?0+$/, '');
}

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) {
      positional.push(token);
      continue;
    }
    const eqIdx = token.indexOf('=');
    if (eqIdx !== -1) {
      const key = token.slice(2, eqIdx);
      const val = token.slice(eqIdx + 1);
      flags[key] = val;
      continue;
    }
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) {
      flags[key] = 'true';
    } else {
      flags[key] = next;
      i += 1;
    }
  }
  return { flags, positional };
}

function parseBoolean(value, defaultValue) {
  if (value === undefined || value === null || value === '') return defaultValue;
  const norm = String(value).trim().toLowerCase();
  if (norm === 'true' || norm === '1' || norm === 'yes') return true;
  if (norm === 'false' || norm === '0' || norm === 'no') return false;
  return defaultValue;
}

function parseInteger(value, defaultValue, name) {
  if (value === undefined || value === null || value === '') return defaultValue;
  const n = Number(value);
  if (!Number.isInteger(n)) {
    throw new Error(`Invalid integer for ${name}: ${value}`);
  }
  return n;
}

function normalizeProfile(value, defaultValue = 'pc') {
  if (value === undefined || value === null || value === '') return defaultValue;
  const norm = String(value).trim().toLowerCase();
  if (!VALID_PROFILES.has(norm)) {
    throw new Error(`Invalid profile: expected 'pc' or 'mobile', got '${value}'`);
  }
  return norm;
}

function normalizeHybridMode(value, defaultValue = 'auto') {
  if (value === undefined || value === null || value === '') return defaultValue;
  const norm = String(value).trim().toLowerCase();
  if (!VALID_HYBRID_MODES.has(norm)) {
    throw new Error(`Invalid hybrid mode: expected 'auto', 'light', or 'full', got '${value}'`);
  }
  return norm;
}

function normalizeNetworkType(value, defaultValue = 'unknown') {
  if (value === undefined || value === null || value === '') return defaultValue;
  const norm = String(value).trim().toLowerCase();
  if (!VALID_NETWORK_TYPES.has(norm)) {
    throw new Error(
      `Invalid network type: expected one of wifi, cellular, ethernet, offline, unknown (got '${value}')`
    );
  }
  return norm;
}

function resolveEffectiveMode({
  profile = 'pc',
  configuredMode = 'auto',
  charging,
  networkType,
} = {}) {
  const normProfile = normalizeProfile(profile, 'pc');
  const normConfigured = normalizeHybridMode(configuredMode, 'auto');
  const defaultCharging = normProfile === 'pc';
  const normCharging = charging === undefined || charging === null ? defaultCharging : Boolean(charging);
  const defaultNetwork = normProfile === 'pc' ? 'ethernet' : 'cellular';
  const normNetwork = normalizeNetworkType(networkType, defaultNetwork);

  if (normConfigured === 'light') {
    return {
      profile: normProfile,
      configuredMode: normConfigured,
      charging: normCharging,
      networkType: normNetwork,
      effectiveMode: 'light',
      miningAllowed: false,
      relayAllowed: false,
      fullStorageAllowed: false,
      reason: 'CONFIGURED_LIGHT',
    };
  }

  if (normProfile === 'pc') {
    return {
      profile: normProfile,
      configuredMode: normConfigured,
      charging: normCharging,
      networkType: normNetwork,
      effectiveMode: 'full',
      miningAllowed: true,
      relayAllowed: true,
      fullStorageAllowed: true,
      reason: 'PC_CONTINUOUS_FULL',
    };
  }

  // Mobile profile: Full/Miner/Relay enabled ONLY IF charging === true && networkType === 'wifi'
  if (normCharging === true && normNetwork === 'wifi') {
    return {
      profile: normProfile,
      configuredMode: normConfigured,
      charging: normCharging,
      networkType: normNetwork,
      effectiveMode: 'full',
      miningAllowed: true,
      relayAllowed: true,
      fullStorageAllowed: true,
      reason: 'MOBILE_CHARGING_AND_WIFI',
    };
  }

  return {
    profile: normProfile,
    configuredMode: normConfigured,
    charging: normCharging,
    networkType: normNetwork,
    effectiveMode: 'light',
    miningAllowed: false,
    relayAllowed: false,
    fullStorageAllowed: false,
    reason: 'MOBILE_REQUIRES_CHARGING_AND_WIFI',
  };
}

function parseJsonSafeNoProto(jsonStr) {
  return JSON.parse(jsonStr, (key, value) => {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw new Error(`Forbidden prototype-pollution key '${key}' in JSON payload`);
    }
    return value;
  });
}

function parseJoinTarget(rawTarget, { localMode = false } = {}) {
  if (typeof rawTarget !== 'string') {
    throw new Error('Join target must be a string');
  }
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new Error('Join target must not be empty');
  }
  if (trimmed.length > MAX_JOIN_TOKEN_LENGTH) {
    throw new Error(`Join target exceeds maximum length (${MAX_JOIN_TOKEN_LENGTH} chars)`);
  }
  if (/[\x00-\x1f\x7f\s]/.test(trimmed)) {
    throw new Error('Join target contains invalid whitespace or control characters');
  }

  if (trimmed.toLowerCase().startsWith('chain://')) {
    const encoded = trimmed.slice('chain://'.length);
    if (!encoded || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(encoded)) {
      throw new Error('Invalid chain:// join token encoding');
    }
    const base64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (base64.length % 4)) % 4;
    const padded = base64 + '='.repeat(padLen);
    const jsonStr = Buffer.from(padded, 'base64').toString('utf8');
    let parsed;
    try {
      parsed = parseJsonSafeNoProto(jsonStr);
    } catch (err) {
      throw new Error(`Invalid chain:// join token JSON: ${err.message}`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('chain:// join token payload must be a plain JSON object');
    }

    const rawPeers = [];
    if (typeof parsed.endpoint === 'string' && parsed.endpoint.trim()) {
      rawPeers.push(parsed.endpoint.trim());
    }
    if (Array.isArray(parsed.peers)) {
      for (const p of parsed.peers) {
        if (typeof p !== 'string' || !p.trim()) {
          throw new Error('chain:// join token peers entries must be non-empty strings');
        }
        rawPeers.push(p.trim());
      }
    }
    if (Array.isArray(parsed.bootstrap)) {
      for (const p of parsed.bootstrap) {
        if (typeof p !== 'string' || !p.trim()) {
          throw new Error('chain:// join token bootstrap entries must be non-empty strings');
        }
        rawPeers.push(p.trim());
      }
    }

    if (rawPeers.length === 0) {
      throw new Error('chain:// join token must contain at least one peer endpoint');
    }

    const validatedPeers = [];
    const seen = new Set();
    for (const ep of rawPeers) {
      if (!isAuthorizedPeerEndpoint(ep, { localMode })) {
        throw new Error(`Unauthorized or invalid peer endpoint in join token: ${ep}`);
      }
      if (!seen.has(ep)) {
        seen.add(ep);
        validatedPeers.push(ep);
      }
    }

    let networkId = null;
    if (parsed.networkId !== undefined && parsed.networkId !== null) {
      if (typeof parsed.networkId !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(parsed.networkId.trim())) {
        throw new Error('Invalid networkId in chain:// join token');
      }
      networkId = parsed.networkId.trim();
    }

    let relayNodeId = null;
    if (parsed.relayNodeId !== undefined && parsed.relayNodeId !== null) {
      if (typeof parsed.relayNodeId !== 'string' || !/^node-[a-f0-9]{16}$/.test(parsed.relayNodeId.trim())) {
        throw new Error('Invalid relayNodeId in chain:// join token');
      }
      relayNodeId = parsed.relayNodeId.trim();
    }

    return {
      peers: validatedPeers,
      networkId,
      relayNodeId,
    };
  }

  if (!isAuthorizedPeerEndpoint(trimmed, { localMode })) {
    throw new Error(`Unauthorized or invalid peer endpoint: ${trimmed}`);
  }
  return {
    peers: [trimmed],
    networkId: null,
    relayNodeId: null,
  };
}

function buildJoinToken({ peers = [], endpoint = null, networkId = null, relayNodeId = null } = {}) {
  const list = [];
  const seen = new Set();
  const candidates = [];
  if (typeof endpoint === 'string' && endpoint.trim()) candidates.push(endpoint.trim());
  if (Array.isArray(peers)) {
    for (const p of peers) {
      if (typeof p === 'string' && p.trim()) candidates.push(p.trim());
    }
  }
  for (const ep of candidates) {
    if (!seen.has(ep)) {
      seen.add(ep);
      list.push(ep);
    }
  }
  if (list.length === 0) {
    return null;
  }
  const payload = { v: 1, peers: list };
  if (networkId && typeof networkId === 'string') {
    payload.networkId = networkId.trim();
  }
  if (relayNodeId && typeof relayNodeId === 'string') {
    payload.relayNodeId = relayNodeId.trim();
  }
  const token = `chain://${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')}`;
  if (token.length > MAX_JOIN_TOKEN_LENGTH) {
    throw new Error(`Generated join token exceeds max length (${MAX_JOIN_TOKEN_LENGTH})`);
  }
  return token;
}

function buildConfig(argv = process.argv.slice(2), env = process.env) {
  const { flags, positional } = parseArgs(argv);
  const pick = (flagName, envName) => (flags[flagName] !== undefined ? flags[flagName] : env[envName]);

  const firstPos = positional[0] ? String(positional[0]).toLowerCase() : null;
  const posMode = firstPos && POSITIONAL_MODES[firstPos] ? POSITIONAL_MODES[firstPos] : null;

  const port = parseInteger(pick('port', 'PORT'), 3001, 'port');
  const host = String(pick('host', 'HOST') || '127.0.0.1');
  const apiPortRaw = pick('api-port', 'API_PORT');
  const defaultApiPort = port === 0 ? 0 : port + 1000;
  const apiPort = apiPortRaw === undefined || apiPortRaw === ''
    ? defaultApiPort
    : parseInteger(apiPortRaw, defaultApiPort, 'api-port');

  const apiHost = String(pick('api-host', 'API_HOST') || '127.0.0.1').trim();
  if (apiHost !== '127.0.0.1') {
    throw new Error(`Control API/viewer host must be strictly 127.0.0.1 (got "${apiHost}")`);
  }

  const localMode = parseBoolean(pick('local', 'LOCAL_MODE'), false);

  const peersRaw = String(pick('peers', 'PEERS') || '');
  const bootstrapRaw = String(
    flags.bootstrap !== undefined
      ? flags.bootstrap
      : (env.CHAIN_BOOTSTRAP !== undefined ? env.CHAIN_BOOTSTRAP : (env.BOOTSTRAP || ''))
  );
  const joinRaw = pick('join', 'CHAIN_JOIN');

  const peers = [];
  const seenPeers = new Set();
  const addPeer = (p) => {
    const trimmed = String(p || '').trim();
    if (trimmed && !seenPeers.has(trimmed)) {
      seenPeers.add(trimmed);
      peers.push(trimmed);
    }
  };
  for (const p of peersRaw.split(',')) addPeer(p);
  for (const p of bootstrapRaw.split(',')) addPeer(p);

  const networkIdRaw = pick('network-id', 'NETWORK_ID');
  let networkId = String(networkIdRaw || 'local-ipv4-testnet');

  if (joinRaw !== undefined && joinRaw !== null && String(joinRaw).trim() !== '') {
    const joined = parseJoinTarget(String(joinRaw), { localMode });
    for (const p of joined.peers) addPeer(p);
    if ((networkIdRaw === undefined || networkIdRaw === '') && joined.networkId) {
      networkId = joined.networkId;
    }
  }

  const dataDirRaw = pick('data-dir', 'DATA_DIR');
  const dataDir = dataDirRaw ? path.resolve(dataDirRaw) : path.resolve(process.cwd(), 'data', `node-${port}`);
  const difficulty = parseInteger(pick('difficulty', 'DIFFICULTY'), DEFAULT_DIFFICULTY, 'difficulty');
  const chunkSize = parseInteger(pick('chunk-size', 'CHUNK_SIZE'), DEFAULT_CHUNK_SIZE, 'chunk-size');
  const maxBlockSize = parseInteger(pick('max-block-size', 'MAX_BLOCK_SIZE'), DEFAULT_MAX_BLOCK_SIZE, 'max-block-size');
  const blockIntervalRaw = pick('block-interval-ms', 'BLOCK_INTERVAL_MS');
  const blockIntervalMs = Math.max(
    0,
    parseInteger(blockIntervalRaw, DEFAULT_BLOCK_INTERVAL_MS, 'block-interval-ms')
  );
  const mode = String(flags.mode !== undefined ? flags.mode : (posMode || env.MODE || 'node')).toLowerCase();

  const profile = normalizeProfile(pick('profile', 'CHAIN_PROFILE'), 'pc');
  const hybridMode = normalizeHybridMode(pick('hybrid-mode', 'CHAIN_HYBRID_MODE'), 'auto');
  const chargingRaw = pick('charging', 'CHAIN_CHARGING');
  const charging = chargingRaw !== undefined && chargingRaw !== ''
    ? parseBoolean(chargingRaw, profile === 'pc')
    : (profile === 'pc');
  const networkType = normalizeNetworkType(
    pick('network', 'CHAIN_NETWORK'),
    profile === 'pc' ? 'ethernet' : 'cellular'
  );

  let relayCapable = null;
  if (flags['no-relay'] !== undefined) {
    relayCapable = false;
  } else if (flags.relay !== undefined) {
    relayCapable = parseBoolean(flags.relay, true);
  } else if (env.CHAIN_RELAY !== undefined && env.CHAIN_RELAY !== '') {
    relayCapable = parseBoolean(env.CHAIN_RELAY, null);
  }

  const cacheMaxBytes = Math.max(
    1024,
    parseInteger(pick('cache-max-bytes', 'CHAIN_CACHE_MAX_BYTES'), DEFAULT_CACHE_MAX_BYTES, 'cache-max-bytes')
  );
  const cacheTtlMs = Math.max(
    1000,
    parseInteger(pick('cache-ttl-ms', 'CHAIN_CACHE_TTL_MS'), DEFAULT_CACHE_TTL_MS, 'cache-ttl-ms')
  );
  const cacheMaxEntries = Math.max(
    1,
    parseInteger(pick('cache-max-entries', 'CHAIN_CACHE_MAX_ENTRIES'), DEFAULT_CACHE_MAX_ENTRIES, 'cache-max-entries')
  );

  const regionRaw = pick('region', 'REGION');
  const region = regionRaw ? String(regionRaw).trim() : null;
  const latencyMs = parseInteger(pick('latency-ms', 'LATENCY_MS'), 0, 'latency-ms');
  const autoConnectDiscovered = flags['no-auto-connect'] !== undefined
    ? false
    : parseBoolean(pick('auto-connect', 'AUTO_CONNECT'), true);
  const pingIntervalMs = parseInteger(pick('ping-interval-ms', 'PING_INTERVAL_MS'), 5000, 'ping-interval-ms');

  const mineLoop = parseBoolean(pick('mine-loop', 'MINE_LOOP'), false);
  const mineIntervalRaw = flags['interval-ms'] !== undefined
    ? flags['interval-ms']
    : pick('mine-interval-ms', 'MINE_INTERVAL_MS');
  const defaultMineInterval = blockIntervalMs > 0 ? blockIntervalMs : DEFAULT_MINE_INTERVAL_MS;
  const mineIntervalMs = Math.max(
    MIN_MINE_INTERVAL_MS,
    parseInteger(mineIntervalRaw, defaultMineInterval, 'mine-interval-ms')
  );
  const mineIntervalExplicit = mineIntervalRaw !== undefined && mineIntervalRaw !== '';

  const reconnectRaw = pick('reconnect-interval-ms', 'RECONNECT_INTERVAL_MS');
  const parsedReconnect = parseInteger(reconnectRaw, DEFAULT_RECONNECT_INTERVAL_MS, 'reconnect-interval-ms');
  const reconnectIntervalMs = parsedReconnect <= 0 ? 0 : Math.max(MIN_RECONNECT_INTERVAL_MS, parsedReconnect);
  const serviceCmd = flags['service-cmd'] || env.SERVICE_CMD || null;

  const gatewayOnly = mode === 'gateway' || parseBoolean(pick('gateway-only', 'GATEWAY_ONLY'), false);
  const gatewayPortRaw = pick('gateway-port', 'GATEWAY_PORT');
  const defaultGatewayPort = gatewayOnly ? 4002 : 0;
  const gatewayPort = gatewayPortRaw === undefined || gatewayPortRaw === ''
    ? defaultGatewayPort
    : parseInteger(gatewayPortRaw, defaultGatewayPort, 'gateway-port');
  const gatewayHost = String(pick('gateway-host', 'GATEWAY_HOST') || '127.0.0.1').trim();
  if (gatewayHost !== '127.0.0.1' && gatewayHost !== '0.0.0.0') {
    throw new Error(`Gateway host must be 127.0.0.1 or 0.0.0.0 (got "${gatewayHost}")`);
  }
  const gatewayDomainRaw = pick('gateway-domain', 'GATEWAY_DOMAIN');
  const gatewayDomain = gatewayDomainRaw ? String(gatewayDomainRaw).trim().toLowerCase().replace(/\.+$/, '') : null;
  const publicGatewayUrlRaw = pick('public-gateway', 'PUBLIC_GATEWAY');
  const publicGatewayUrl = publicGatewayUrlRaw ? String(publicGatewayUrlRaw).trim() : null;

  const effectiveApiPort = gatewayOnly ? 0 : apiPort;
  const effectiveMineLoop = gatewayOnly ? false : mineLoop;

  const tunnelRelaysRaw = String(pick('tunnel-relays', 'TUNNEL_RELAYS') || '');
  const tunnelRelays = tunnelRelaysRaw
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);
  const relayPort = parseInteger(pick('relay-port', 'RELAY_PORT'), 4400, 'relay-port');
  const relayHost = String(pick('relay-host', 'RELAY_HOST') || '127.0.0.1').trim();
  const relayDomainRaw = pick('relay-domain', 'RELAY_DOMAIN');
  const relayDomain = relayDomainRaw ? String(relayDomainRaw).trim().toLowerCase().replace(/\.+$/, '') : null;
  const tlsKeyPath = pick('tls-key', 'TLS_KEY') ? path.resolve(String(pick('tls-key', 'TLS_KEY'))) : null;
  const tlsCertPath = pick('tls-cert', 'TLS_CERT') ? path.resolve(String(pick('tls-cert', 'TLS_CERT'))) : null;

  const dnsPortRaw = pick('dns-port', 'DNS_PORT');
  const dnsPortExplicit = dnsPortRaw !== undefined && dnsPortRaw !== '';
  const defaultDnsPort = mode === 'dns' ? 5353 : 0;
  const dnsPort = dnsPortExplicit
    ? parseInteger(dnsPortRaw, defaultDnsPort, 'dns-port')
    : defaultDnsPort;
  const noDnsFlag = flags['no-dns'] !== undefined ? parseBoolean(flags['no-dns'], true) : false;
  const enableDnsRaw = flags['enable-dns'] !== undefined ? flags['enable-dns'] : env.CHAIN_ENABLE_DNS;
  let dnsEnabled = null;
  if (noDnsFlag) {
    dnsEnabled = false;
  } else if (enableDnsRaw !== undefined && enableDnsRaw !== '') {
    dnsEnabled = parseBoolean(enableDnsRaw, false);
  } else if (dnsPortExplicit && mode === 'node') {
    dnsEnabled = true;
  }

  const dnsHost = String(pick('dns-host', 'DNS_HOST') || '127.0.0.1').trim();
  const gatewayIp = String(pick('gateway-ip', 'GATEWAY_IP') || '127.0.0.1').trim();
  const upstreamDnsRaw = pick('upstream-dns', 'UPSTREAM_DNS');
  const upstreamDns = upstreamDnsRaw ? String(upstreamDnsRaw).trim() : null;
  const lanDiscovery = flags['no-lan-discovery'] !== undefined ? false : parseBoolean(pick('lan-discovery', 'LAN_DISCOVERY'), true);
  const tlsP2pPort = parseInteger(pick('tls-p2p-port', 'TLS_P2P_PORT'), 0, 'tls-p2p-port');
  const dnsSourcesRaw = String(pick('dns-sources', 'DNS_SOURCES') || '');
  const dnsSources = dnsSourcesRaw
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);

  const api = String(flags.api || env.API || `http://127.0.0.1:${apiPort > 0 ? apiPort : 4001}`);
  const file = flags.file || flags.dir || flags.carpeta || null;
  const posName = posMode === 'publica' && positional[1] ? positional[1] : null;
  const name = flags.name || posName || null;
  const title = sanitizeTitle(flags.title || null);
  const isPrivateFlag = parseBoolean(flags.private, false);
  const key = flags.key || null;
  const out = flags.out || null;
  const to = flags.to || null;
  const amount = flags.amount !== undefined ? Number(flags.amount) : null;
  const contentHash = flags['content-hash'] || null;
  const autoMine = flags['no-auto-mine'] !== undefined ? false : parseBoolean(flags['auto-mine'], true);
  const timeoutMs = parseInteger(flags.timeout, 15000, 'timeout');

  const jsonOutput = parseBoolean(flags.json, false);
  const statusOnly = parseBoolean(flags['status-only'], false);
  const stopMining = parseBoolean(flags.stop, false);
  const standalone = parseBoolean(flags.standalone, false);
  const once = parseBoolean(flags.once, false);
  const stopOnExit = parseBoolean(flags['stop-on-exit'], false);

  return {
    port,
    host,
    apiPort: effectiveApiPort,
    apiHost,
    gatewayOnly,
    gatewayPort,
    gatewayHost,
    gatewayDomain,
    publicGatewayUrl,
    tunnelRelays,
    relayPort,
    relayHost,
    relayDomain,
    tlsKeyPath,
    tlsCertPath,
    dnsPort,
    dnsPortExplicit,
    dnsEnabled,
    dnsHost,
    gatewayIp,
    upstreamDns,
    dnsSources,
    lanDiscovery,
    tlsP2pPort,
    peers,
    dataDir,
    difficulty,
    chunkSize,
    maxBlockSize,
    blockIntervalMs,
    mode,
    profile,
    hybridMode,
    charging,
    networkType,
    relayCapable,
    cacheMaxBytes,
    cacheTtlMs,
    cacheMaxEntries,
    networkId,
    localMode,
    region,
    latencyMs,
    autoConnectDiscovered,
    pingIntervalMs,
    mineLoop: effectiveMineLoop,
    mineIntervalMs,
    mineIntervalExplicit,
    reconnectIntervalMs,
    serviceCmd,
    api,
    file,
    name,
    title,
    isPrivateFlag,
    key,
    out,
    to,
    amount,
    contentHash,
    autoMine,
    timeoutMs,
    jsonOutput,
    statusOnly,
    stopMining,
    standalone,
    once,
    stopOnExit,
  };
}

function ensureSafeDataDir(dataDir) {
  let exists = false;
  try {
    fs.lstatSync(dataDir);
    exists = true;
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (exists) {
    assertNoSymlinkPath(dataDir);
  }
  fs.mkdirSync(dataDir, { recursive: true });
  assertNoSymlinkPath(dataDir);
  return fs.realpathSync(dataDir);
}

function loadOrCreateWallet(dataDir) {
  const realDir = ensureSafeDataDir(dataDir);
  const walletPath = path.join(realDir, 'wallet.json');
  assertNoSymlinkPath(walletPath, realDir);
  if (fs.existsSync(walletPath)) {
    return Wallet.loadFromFile(walletPath);
  }
  const wallet = Wallet.generate();
  assertNoSymlinkPath(walletPath, realDir);
  wallet.saveToFile(walletPath);
  return wallet;
}

function loadOrCreateBlockchain(config, dataDir, logger = console) {
  const realDir = ensureSafeDataDir(dataDir);
  const chainPath = path.join(realDir, 'chain.json');
  assertNoSymlinkPath(chainPath, realDir);

  const minBlockIntervalMs = config.blockIntervalMs !== undefined
    ? config.blockIntervalMs
    : DEFAULT_BLOCK_INTERVAL_MS;

  const fresh = new Blockchain({
    difficulty: config.difficulty,
    maxBlockSize: config.maxBlockSize,
    minBlockIntervalMs,
  });

  if (!fs.existsSync(chainPath)) {
    return fresh;
  }

  try {
    assertNoSymlinkPath(chainPath, realDir);
    const raw = fs.readFileSync(chainPath, 'utf8');
    const parsed = JSON.parse(raw);
    const loaded = Blockchain.fromJSON(parsed, {
      difficulty: config.difficulty,
      maxBlockSize: config.maxBlockSize,
      minBlockIntervalMs,
      validate: true,
    });
    if (!loaded.chain[0] || loaded.chain[0].hash !== fresh.chain[0].hash) {
      throw new Error('Genesis hash mismatch with current configuration');
    }
    return loaded;
  } catch (err) {
    if (logger && typeof logger.warn === 'function') {
      logger.warn(`[CHAIN] chain.json invalido o incompatible (${err.message}); iniciando cadena nueva.`);
    }
    return fresh;
  }
}

function saveBlockchain(dataDir, blockchain) {
  const realDir = ensureSafeDataDir(dataDir);
  const chainPath = path.join(realDir, 'chain.json');
  assertNoSymlinkPath(chainPath, realDir);
  fs.writeFileSync(chainPath, JSON.stringify(blockchain.toJSON()), 'utf8');
  return chainPath;
}

function loadHeaders(dataDir, blockchain, logger = console) {
  if (!dataDir || !blockchain || typeof blockchain.loadHeadersJSON !== 'function') {
    return { loaded: false, reason: 'No blockchain/dataDir', length: 0 };
  }
  const realDir = ensureSafeDataDir(dataDir);
  const headersPath = path.join(realDir, 'headers.json');
  assertNoSymlinkPath(headersPath, realDir);
  if (!fs.existsSync(headersPath)) {
    return { loaded: false, reason: 'headers.json not found', length: blockchain.getHeaderHeight() + 1 };
  }
  try {
    assertNoSymlinkPath(headersPath, realDir);
    const raw = fs.readFileSync(headersPath, 'utf8');
    const parsed = JSON.parse(raw);
    return blockchain.loadHeadersJSON(parsed, { validate: true });
  } catch (err) {
    if (logger && typeof logger.warn === 'function') {
      logger.warn(`[HEADERS] headers.json invalido o incompatible (${err.message}); ignorado.`);
    }
    return { loaded: false, reason: err.message, length: blockchain.getHeaderHeight() + 1 };
  }
}

function saveHeaders(dataDir, blockchain) {
  if (!dataDir || !blockchain || typeof blockchain.exportHeadersJSON !== 'function') {
    return null;
  }
  const realDir = ensureSafeDataDir(dataDir);
  const headersPath = path.join(realDir, 'headers.json');
  assertNoSymlinkPath(headersPath, realDir);
  fs.writeFileSync(headersPath, JSON.stringify(blockchain.exportHeadersJSON()), 'utf8');
  return headersPath;
}

function loadProfileKeys(dataDir) {
  const realDir = ensureSafeDataDir(dataDir);
  const keysPath = path.join(realDir, 'profile-keys.json');
  assertNoSymlinkPath(keysPath, realDir);
  if (!fs.existsSync(keysPath)) {
    return {};
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const safe = {};
    for (const [domain, hexKey] of Object.entries(parsed)) {
      if (isValidVirtualName(domain) && typeof hexKey === 'string' && HASH64_RE.test(hexKey.toLowerCase())) {
        safe[domain.trim().toLowerCase()] = hexKey.toLowerCase();
      }
    }
    return safe;
  } catch (_err) {
    return {};
  }
}

function saveProfileKey(dataDir, domain, encryptionKeyHex) {
  const normalizedDomain = String(domain || '').trim().toLowerCase();
  if (!isValidVirtualName(normalizedDomain)) {
    throw new Error(`Invalid virtual domain: ${domain}`);
  }
  const normalizedKey = String(encryptionKeyHex || '').trim().toLowerCase();
  if (!HASH64_RE.test(normalizedKey)) {
    throw new Error('encryptionKey must be a 64-character hex string');
  }
  const realDir = ensureSafeDataDir(dataDir);
  const keysPath = path.join(realDir, 'profile-keys.json');
  assertNoSymlinkPath(keysPath, realDir);
  const current = loadProfileKeys(realDir);
  current[normalizedDomain] = normalizedKey;
  assertNoSymlinkPath(keysPath, realDir);
  fs.writeFileSync(keysPath, JSON.stringify(current, null, 2), { encoding: 'utf8', mode: 0o600 });
  return keysPath;
}

function findTxById(blockchain, txId) {
  if (!txId) return null;
  for (let i = blockchain.chain.length - 1; i >= 0; i -= 1) {
    const block = blockchain.chain[i];
    for (const tx of block.transactions || []) {
      if (tx.id === txId) return tx;
    }
  }
  return null;
}

function enrichNameRecord(blockchain, record) {
  if (!record || !record.name) return null;
  const resolved = typeof blockchain.resolveNameRecord === 'function'
    ? blockchain.resolveNameRecord(record.name)
    : null;
  const base = resolved || record;
  const tx = (!base.publicReadKey && !base.fileName) ? findTxById(blockchain, base.txId) : null;
  const data = tx && tx.data && typeof tx.data === 'object' ? tx.data : {};
  const rawPubKey = base.publicReadKey || data.publicReadKey;
  const publicReadKey = typeof rawPubKey === 'string' && HASH64_RE.test(rawPubKey.toLowerCase())
    ? rawPubKey.toLowerCase()
    : null;
  const isPublic = Boolean((base.isPublic !== undefined ? base.isPublic : data.isPublic) && publicReadKey);
  const title = sanitizeTitle(base.title !== undefined && base.title !== null ? base.title : (data.title || null));
  const rawFileName = base.fileName !== undefined && base.fileName !== null ? base.fileName : data.fileName;
  const fileName = typeof rawFileName === 'string' ? sanitizeFileName(rawFileName) : null;
  return {
    name: base.name,
    contentHash: base.contentHash,
    owner: base.owner,
    updatedAt: base.updatedAt,
    blockIndex: base.blockIndex,
    txId: base.txId,
    isPublic,
    publicReadKey,
    title,
    fileName,
    viewerUrl: isPublic ? `/ver/${base.name}` : null,
  };
}

function getEnrichedNameRegistry(blockchain) {
  const raw = blockchain.getNameRegistry();
  const domainNames = new Set(Object.keys(raw));
  if (blockchain.verifiedNameCache && typeof blockchain.verifiedNameCache.keys === 'function') {
    for (const domain of blockchain.verifiedNameCache.keys()) {
      domainNames.add(domain);
    }
  }
  const out = {};
  for (const domain of Array.from(domainNames).sort()) {
    const resolved = typeof blockchain.resolveNameRecord === 'function'
      ? blockchain.resolveNameRecord(domain)
      : raw[domain];
    if (resolved) {
      out[domain] = enrichNameRecord(blockchain, resolved);
    }
  }
  return out;
}

async function resolveDomainForServing(name, { blockchain, p2p, hybridModeController = null } = {}) {
  if (typeof name !== 'string') return null;
  const norm = name.trim().toLowerCase();
  if (!isValidVirtualName(norm)) return null;

  let record = typeof blockchain.resolveNameRecord === 'function'
    ? blockchain.resolveNameRecord(norm)
    : blockchain.resolveName(norm);

  const effectiveMode = hybridModeController
    ? hybridModeController.getStatus().effectiveMode
    : (p2p && p2p.operationMode) || 'full';

  if (!record && effectiveMode === 'light' && p2p && typeof p2p.resolveName === 'function') {
    try {
      const remoteRec = await p2p.resolveName(norm);
      if (remoteRec) {
        record = (typeof blockchain.resolveNameRecord === 'function'
          ? blockchain.resolveNameRecord(norm)
          : null) || remoteRec;
      }
    } catch (_err) {
      // Fall through to null
    }
  }

  if (!record) return null;
  return enrichNameRecord(blockchain, record);
}

function getNextNonce(blockchain, address) {
  let maxNonce = -1;
  let count = 0;
  for (const block of blockchain.chain) {
    for (const tx of block.transactions || []) {
      if (tx.from === address && tx.type !== TX_TYPES.REWARD) {
        count += 1;
        if (Number.isInteger(tx.nonce) && tx.nonce > maxNonce) {
          maxNonce = tx.nonce;
        }
      }
    }
  }
  for (const tx of blockchain.pendingTransactions || []) {
    if (tx.from === address && tx.type !== TX_TYPES.REWARD) {
      count += 1;
      if (Number.isInteger(tx.nonce) && tx.nonce > maxNonce) {
        maxNonce = tx.nonce;
      }
    }
  }
  return Math.max(count, maxNonce + 1);
}

function parseOptionalEncryptionKey(hexStr) {
  if (hexStr === undefined || hexStr === null || hexStr === '') {
    return generateEncryptionKey();
  }
  const normalized = String(hexStr).trim().toLowerCase();
  if (!HASH64_RE.test(normalized)) {
    throw new Error('encryptionKeyHex must be a 64-character hexadecimal string (32 bytes)');
  }
  return Buffer.from(normalized, 'hex');
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    ...extraHeaders,
  });
  res.end(body);
}

function mapSafeContentType(fileName) {
  const safeName = sanitizeFileName(fileName || 'file.bin');
  const ext = path.extname(safeName).toLowerCase();
  if (ext === '.html' || ext === '.htm') {
    return { contentType: 'text/html; charset=utf-8', safeName, attachment: false };
  }
  if (ext === '.txt' || ext === '.md' || ext === '.log' || ext === '.csv') {
    return { contentType: 'text/plain; charset=utf-8', safeName, attachment: false };
  }
  if (ext === '.json') {
    return { contentType: 'application/json; charset=utf-8', safeName, attachment: false };
  }
  if (ext === '.css') {
    return { contentType: 'text/css; charset=utf-8', safeName, attachment: false };
  }
  if (ext === '.svg') {
    return { contentType: 'image/svg+xml', safeName, attachment: false };
  }
  if (ext === '.png') {
    return { contentType: 'image/png', safeName, attachment: false };
  }
  if (ext === '.jpg' || ext === '.jpeg') {
    return { contentType: 'image/jpeg', safeName, attachment: false };
  }
  if (ext === '.gif') {
    return { contentType: 'image/gif', safeName, attachment: false };
  }
  if (ext === '.webp') {
    return { contentType: 'image/webp', safeName, attachment: false };
  }
  if (ext === '.ico') {
    return { contentType: 'image/x-icon', safeName, attachment: false };
  }
  if (ext === '.woff2') {
    return { contentType: 'font/woff2', safeName, attachment: false };
  }
  if (ext === '.woff') {
    return { contentType: 'font/woff', safeName, attachment: false };
  }
  if (ext === '.ttf') {
    return { contentType: 'font/ttf', safeName, attachment: false };
  }
  return { contentType: 'application/octet-stream', safeName, attachment: true };
}

function normalizeSiteRelPath(rawRel) {
  if (typeof rawRel !== 'string') return null;
  const cleaned = rawRel.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  if (!cleaned || cleaned.includes('\0') || cleaned.length > 240) return null;
  const parts = cleaned.split('/');
  for (const seg of parts) {
    if (!seg || seg === '.' || seg === '..' || /[\u0000-\u001f\u007f<>:"|?*]/.test(seg)) {
      return null;
    }
  }
  return parts.join('/');
}

function packDirectoryToSiteBundle(dirPath) {
  const realRoot = assertNoSymlinkPath(dirPath, null, { expectDirectory: true });
  const files = {};
  let fileCount = 0;
  let totalBytes = 0;

  const walk = (currentDir, relPrefix) => {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (ent.name.startsWith('.')) continue; // Skip .git, .env, hidden dotfiles
      const fullPath = path.join(currentDir, ent.name);
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink()) continue;
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (stat.isDirectory()) {
        walk(fullPath, rel);
      } else if (stat.isFile()) {
        const normRel = normalizeSiteRelPath(rel);
        if (!normRel) continue;
        if (fileCount >= MAX_SITE_BUNDLE_FILES) {
          throw new Error(`La carpeta supera el limite de ${MAX_SITE_BUNDLE_FILES} archivos`);
        }
        const buf = fs.readFileSync(fullPath);
        totalBytes += buf.length;
        if (totalBytes > MAX_SITE_BUNDLE_RAW_BYTES) {
          throw new Error(`La carpeta supera el limite de ${Math.round(MAX_SITE_BUNDLE_RAW_BYTES / (1024 * 1024))} MB`);
        }
        const { contentType } = mapSafeContentType(ent.name);
        const sha = require('crypto').createHash('sha256').update(buf).digest('hex');
        files[normRel] = {
          contentType,
          size: buf.length,
          sha256: sha,
          encoding: 'base64',
          data: buf.toString('base64'),
        };
        fileCount += 1;
      }
    }
  };

  walk(realRoot, '');
  if (fileCount === 0) {
    throw new Error('La carpeta seleccionada esta vacia');
  }
  let entry = 'index.html';
  if (!files[entry]) {
    const firstHtml = Object.keys(files).find((k) => k.toLowerCase().endsWith('.html') || k.toLowerCase().endsWith('.htm'));
    entry = firstHtml || Object.keys(files)[0];
  }
  const bundle = {
    type: SITE_BUNDLE_TYPE,
    entry,
    fileCount,
    totalBytes,
    files,
  };
  return {
    buffer: Buffer.from(JSON.stringify(bundle), 'utf8'),
    fileName: SITE_BUNDLE_FILENAME,
    fileCount,
    entry,
    totalBytes,
  };
}

function resolveSiteAssetFromReconstructed(rec, rawSubPath = '') {
  const isCandidateBundle =
    rec &&
    (rec.fileName === SITE_BUNDLE_FILENAME ||
      (rec.buffer && rec.buffer.length >= 20 && rec.buffer[0] === 0x7b));
  if (isCandidateBundle) {
    try {
      const parsed = JSON.parse(rec.buffer.toString('utf8'));
      if (parsed && parsed.type === SITE_BUNDLE_TYPE && parsed.files && typeof parsed.files === 'object') {
        const cleanSub = normalizeSiteRelPath(String(rawSubPath || ''));
        const entry = typeof parsed.entry === 'string' && parsed.files[parsed.entry] ? parsed.entry : 'index.html';
        let targetKey = cleanSub || entry;
        if (!parsed.files[targetKey] && cleanSub && parsed.files[`${cleanSub}/index.html`]) {
          targetKey = `${cleanSub}/index.html`;
        }
        const asset = parsed.files[targetKey];
        if (!asset || typeof asset.data !== 'string') {
          return { isBundle: true, found: false, entry };
        }
        const dataBuf = Buffer.from(asset.data, 'base64');
        if (typeof asset.sha256 === 'string' && HASH64_RE.test(asset.sha256)) {
          const actual = require('crypto').createHash('sha256').update(dataBuf).digest('hex');
          if (actual !== asset.sha256) {
            throw new Error(`Bundled asset SHA-256 mismatch: ${targetKey}`);
          }
        }
        const mapped = mapSafeContentType(path.basename(targetKey));
        return {
          isBundle: true,
          found: true,
          entry,
          contentType: typeof asset.contentType === 'string' ? asset.contentType : mapped.contentType,
          safeName: mapped.safeName,
          attachment: mapped.attachment,
          buffer: dataBuf,
        };
      }
    } catch (err) {
      if (err && err.message && err.message.startsWith('Bundled asset SHA-256')) throw err;
    }
  }
  const mapped = mapSafeContentType(rec.fileName);
  return {
    isBundle: false,
    found: true,
    contentType: mapped.contentType,
    safeName: mapped.safeName,
    attachment: mapped.attachment,
    buffer: rec.buffer,
  };
}

function splitVerPath(afterVer) {
  const idx = afterVer.indexOf('/');
  if (idx < 0) {
    return { rawName: decodeURIComponent(afterVer), subPath: '', hasTrailingSlash: false };
  }
  const rawName = decodeURIComponent(afterVer.slice(0, idx));
  const rest = afterVer.slice(idx + 1);
  return {
    rawName,
    subPath: rest ? decodeURIComponent(rest) : '',
    hasTrailingSlash: true,
  };
}

function readJsonBody(req, maxBytes = MAX_API_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        const err = new Error(`Request body exceeds limit (${maxBytes} bytes)`);
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('JSON body must be an object');
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch (_err) {
        const err = new Error('Invalid JSON request body');
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

function summarizeBlock(block, minerBalance) {
  const txCount = Array.isArray(block.transactions) ? block.transactions.length : 0;
  return {
    index: block.index,
    hash: block.hash,
    previousHash: block.previousHash,
    merkleRoot: block.merkleRoot,
    difficulty: block.difficulty,
    nonce: block.nonce,
    timestamp: block.timestamp,
    txCount,
    blockSizeBytes: typeof block.getSizeBytes === 'function' ? block.getSizeBytes() : null,
    minerBalance,
  };
}

function ensureBalanceForFee({ blockchain, wallet, p2p, requiredAmount, autoMine, saveChain = null }) {
  const minedBlocks = [];
  if (blockchain.getBalance(wallet.address) >= requiredAmount) {
    return minedBlocks;
  }
  if (!autoMine) {
    const err = new Error(
      `Insufficient balance (${formatCoins(blockchain.getBalance(wallet.address))} < ${formatCoins(requiredAmount)}). Call POST /mine first.`
    );
    err.statusCode = 400;
    throw err;
  }
  const waitMs = blockchain.getMsUntilNextBlock();
  if (waitMs > 0) {
    const err = new Error(
      `Saldo insuficiente (${formatCoins(blockchain.getBalance(wallet.address))} < ${formatCoins(requiredAmount)}). Espera ${formatDurationMs(waitMs)} para el proximo bloque de recompensa.`
    );
    err.statusCode = 400;
    err.nextBlockInMs = waitMs;
    throw err;
  }
  const reward = Math.max(0.00000001, blockchain.miningReward);
  const maxAttempts = Math.max(100, Math.ceil((requiredAmount - blockchain.getBalance(wallet.address)) / reward) + 10);
  let attempts = 0;
  while (blockchain.getBalance(wallet.address) < requiredAmount && attempts < maxAttempts) {
    if (blockchain.getMsUntilNextBlock() > 0) {
      break;
    }
    const activeMiners = typeof p2p.getActiveMinerAddresses === 'function'
      ? p2p.getActiveMinerAddresses(wallet.address)
      : [wallet.address];
    const rewardBlock = blockchain.minePendingTransactions(wallet.address, { activeMiners });
    p2p.broadcastBlock(rewardBlock);
    if (typeof saveChain === 'function') saveChain();
    minedBlocks.push(rewardBlock);
    attempts += 1;
  }
  if (blockchain.getBalance(wallet.address) < requiredAmount) {
    const nextMs = blockchain.getMsUntilNextBlock();
    const err = new Error(
      `Saldo insuficiente (${formatCoins(blockchain.getBalance(wallet.address))} < ${formatCoins(requiredAmount)}). Proximo bloque en ${formatDurationMs(nextMs)}.`
    );
    err.statusCode = 400;
    err.nextBlockInMs = nextMs;
    throw err;
  }
  return minedBlocks;
}

function tryMineOrQueue({ blockchain, wallet, p2p, tx, autoMine, saveChain = null }) {
  p2p.broadcastTransaction(tx);
  const waitMs = blockchain.getMsUntilNextBlock();
  if (autoMine && waitMs === 0) {
    const activeMiners = typeof p2p.getActiveMinerAddresses === 'function'
      ? p2p.getActiveMinerAddresses(wallet.address)
      : [wallet.address];
    const block = blockchain.minePendingTransactions(wallet.address, { activeMiners });
    p2p.broadcastBlock(block);
    if (typeof saveChain === 'function') saveChain();
    return {
      mined: true,
      queued: false,
      block,
      nextBlockInMs: blockchain.getMsUntilNextBlock(),
    };
  }
  return {
    mined: false,
    queued: true,
    block: null,
    nextBlockInMs: waitMs,
  };
}

function broadcastStoredContent(p2p, storage, contentHash, manifest) {
  // Always broadcast manifest BEFORE chunks so receiving nodes know manifest membership
  p2p.broadcastManifest(contentHash, manifest);
  const seenChunks = new Set();
  for (const chunkInfo of manifest.chunks || []) {
    if (seenChunks.has(chunkInfo.hash)) continue;
    seenChunks.add(chunkInfo.hash);
    const buf = storage.getChunk(chunkInfo.hash);
    if (buf) {
      p2p.broadcastChunk(chunkInfo.hash, buf);
    }
  }
}

function renderPortalHtml({ wallet, blockchain, p2p, miningController, hybridModeController = null, apiPort }) {
  const mining = miningController ? miningController.getStatus() : null;
  const modeStatus = hybridModeController
    ? hybridModeController.getStatus()
    : {
        profile: (p2p && p2p.profile) || 'pc',
        effectiveMode: (p2p && p2p.operationMode) || 'full',
        reason: 'DEFAULT',
      };
  const peers = p2p.getPeers();
  const registry = getEnrichedNameRegistry(blockchain);
  const domains = Object.values(registry);
  const nextMs = blockchain.getMsUntilNextBlock();
  const balanceStr = formatCoins(blockchain.getBalance(wallet.address));
  const rewardStr = formatCoins(blockchain.miningReward);
  const intervalStr = formatIntervalMinutes(blockchain.minBlockIntervalMs);
  const validStr = blockchain.isChainValid() ? 'Valida' : 'Invalida';
  const headerHeight = typeof blockchain.getHeaderHeight === 'function'
    ? blockchain.getHeaderHeight()
    : blockchain.getLatestBlock().index;
  const miningStr = modeStatus.effectiveMode === 'light'
    ? 'Deshabilitada (Modo Ligero)'
    : (mining && mining.active
      ? (mining.miningNow ? 'Minando' : `Activa (esperando ${formatDurationMs(nextMs)})`)
      : 'Detenida');

  const peersRows = peers.length === 0
    ? '<tr><td colspan="3" class="muted">Sin peers conectados todavia</td></tr>'
    : peers.map((p) => {
      const rtt = p.rttMs !== null ? `${p.rttMs.toFixed(1)} ms` : 'midiendo...';
      return `<tr><td class="mono">${escapeHtml(p.nodeId || p.id)}</td><td>${escapeHtml(p.region || '-')}</td><td>${escapeHtml(rtt)}</td></tr>`;
    }).join('');

  const domainRows = domains.length === 0
    ? '<tr><td colspan="4" class="muted">Aun no hay paginas .chain publicadas en la red.</td></tr>'
    : domains.map((d) => {
      const label = d.title ? `${escapeHtml(d.title)}` : escapeHtml(d.fileName || d.name);
      const badge = d.isPublic
        ? '<span class="badge pub">Publica</span>'
        : '<span class="badge priv">Privada</span>';
      const action = d.isPublic
        ? `<a class="btn" href="/ver/${encodeURIComponent(d.name)}">Abrir</a>`
        : '<span class="muted">Requiere ?key=</span>';
      const shortOwner = d.owner ? `${d.owner.slice(0, 10)}...` : '-';
      return `<tr><td><strong class="mono">${escapeHtml(d.name)}</strong><div class="sub">${label}</div></td><td>${badge}</td><td class="mono">${escapeHtml(shortOwner)}</td><td>${action}</td></tr>`;
    }).join('');

  const gateways = typeof p2p.getKnownGateways === 'function' ? p2p.getKnownGateways() : [];
  const gatewayRows = gateways.length === 0
    ? '<tr><td colspan="3" class="muted">Sin gateways federados anunciados todavia</td></tr>'
    : gateways.map((g) => {
      const selfTag = g.isSelf ? ' (este nodo)' : '';
      return `<tr><td class="mono"><a class="btn" href="${escapeHtml(g.gatewayUrl)}/">${escapeHtml(g.gatewayUrl)}</a></td><td>${escapeHtml(g.region || '-')}</td><td class="mono">${escapeHtml((g.nodeId || '') + selfTag)}</td></tr>`;
    }).join('');

  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="15">
<title>Mi-Chain Portal Local</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; line-height: 1.45; }
  .wrap { max-width: 980px; margin: 0 auto; padding: 24px 16px 40px; }
  h1 { margin: 0 0 4px; font-size: 1.6rem; color: #f8fafc; }
  h2 { margin: 0 0 12px; font-size: 1.1rem; color: #cbd5e1; }
  .lead { color: #94a3b8; margin: 0 0 20px; font-size: 0.92rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 16px; }
  .section { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; margin-bottom: 18px; overflow-x: auto; }
  .k { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: #94a3b8; }
  .v { font-size: 1.15rem; font-weight: 600; color: #f8fafc; margin-top: 4px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.88rem; }
  .sub { font-size: 0.82rem; color: #94a3b8; margin-top: 2px; }
  .muted { color: #64748b; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #334155; vertical-align: middle; }
  th { font-size: 0.78rem; text-transform: uppercase; color: #94a3b8; }
  tr:last-child td { border-bottom: none; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.76rem; font-weight: 600; }
  .pub { background: #064e3b; color: #6ee7b7; }
  .priv { background: #3f2e0f; color: #fcd34d; }
  .btn { display: inline-block; padding: 5px 12px; border-radius: 6px; background: #2563eb; color: #ffffff; text-decoration: none; font-size: 0.84rem; font-weight: 600; }
  .btn:hover { background: #1d4ed8; }
  .foot { text-align: center; color: #64748b; font-size: 0.8rem; margin-top: 16px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Mi-Chain &middot; Directorio Local</h1>
  <p class="lead">Red P2P cifrada sin IPs expuestas &middot; Perfil ${escapeHtml(modeStatus.profile)} (${escapeHtml(modeStatus.effectiveMode)}) &middot; Visor aislado sin JavaScript (actualizacion cada 15s) &middot; Puerto local ${escapeHtml(apiPort)}</p>

  <div class="grid">
    <div class="card"><div class="k">Saldo</div><div class="v">${escapeHtml(balanceStr)} tokens</div><div class="sub">${escapeHtml(rewardStr)} tokens/bloque</div></div>
    <div class="card"><div class="k">Cadena</div><div class="v">Bloque #${escapeHtml(blockchain.getLatestBlock().index)}</div><div class="sub">Cabeceras: #${escapeHtml(headerHeight)} &middot; ${escapeHtml(validStr)} &middot; pendientes: ${escapeHtml(blockchain.pendingTransactions.length)}</div></div>
    <div class="card"><div class="k">Cadencia</div><div class="v">${escapeHtml(intervalStr)}</div><div class="sub">Proximo bloque: ${escapeHtml(formatDurationMs(nextMs))}</div></div>
    <div class="card"><div class="k">Mineria</div><div class="v">${escapeHtml(miningStr)}</div><div class="sub">Region: ${escapeHtml(p2p.region || '-')}</div></div>
  </div>

  <div class="section">
    <h2>Identidad publica del nodo</h2>
    <div class="mono"><strong>Node ID:</strong> ${escapeHtml(p2p.nodeId)}</div>
    <div class="mono"><strong>Wallet:</strong> ${escapeHtml(wallet.address)}</div>
  </div>

  <div class="section">
    <h2>Directorio de paginas .chain (${escapeHtml(domains.length)})</h2>
    <table>
      <thead><tr><th>Dominio</th><th>Acceso</th><th>Autor</th><th>Visor</th></tr></thead>
      <tbody>${domainRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Gateways federados activos (${escapeHtml(gateways.length)})</h2>
    <table>
      <thead><tr><th>Gateway HTTPS</th><th>Region</th><th>Node ID</th></tr></thead>
      <tbody>${gatewayRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Peers conectados (${escapeHtml(peers.length)})</h2>
    <table>
      <thead><tr><th>Node ID</th><th>Region</th><th>Latencia RTT</th></tr></thead>
      <tbody>${peersRows}</tbody>
    </table>
  </div>

  <div class="foot">Solo accesible desde 127.0.0.1 &middot; Sin cookies, sin rastreadores, sin JavaScript.</div>
</div>
</body>
</html>`;
}

function createMiningController({ config, wallet, blockchain, p2p, saveChain, logger = console }) {
  let shuttingDown = false;
  let sleepTimer = null;
  let sleepResolve = null;
  let loopPromise = null;
  let runGeneration = 0;

  const state = {
    active: false,
    miningNow: false,
    intervalMs: Math.max(
      MIN_MINE_INTERVAL_MS,
      config.mineIntervalMs || (blockchain.minBlockIntervalMs > 0 ? blockchain.minBlockIntervalMs : DEFAULT_MINE_INTERVAL_MS)
    ),
    startedAt: null,
    blocksMined: 0,
    totalRewards: 0,
    totalHashes: 0,
    lastBlockIndex: null,
    lastBlockHash: null,
    lastDurationMs: null,
    lastHashrateHps: 0,
    lastError: null,
  };

  function getStatus() {
    return {
      ...state,
      rewardPerBlock: blockchain.miningReward,
      blockIntervalMs: blockchain.minBlockIntervalMs,
      nextBlockInMs: blockchain.getMsUntilNextBlock(),
      nextBlockAllowedAt: blockchain.getNextBlockAllowedAt(),
      walletAddress: wallet.address,
      balance: blockchain.getBalance(wallet.address),
      chainHeight: blockchain.getLatestBlock().index,
      difficulty: blockchain.difficulty,
      pendingTransactions: blockchain.pendingTransactions.length,
      peerCount: p2p.getPeers().length,
      isChainValid: blockchain.isChainValid(),
    };
  }

  function clearSleep() {
    if (sleepTimer) {
      clearTimeout(sleepTimer);
      sleepTimer = null;
    }
    if (sleepResolve) {
      const resolveFn = sleepResolve;
      sleepResolve = null;
      resolveFn();
    }
  }

  function sleepChunk(ms, gen = runGeneration) {
    return new Promise((resolve) => {
      if (!state.active || shuttingDown || runGeneration !== gen || ms <= 0) {
        resolve();
        return;
      }
      clearSleep();
      sleepResolve = resolve;
      sleepTimer = setTimeout(() => {
        sleepTimer = null;
        const resolveFn = sleepResolve;
        sleepResolve = null;
        if (resolveFn) resolveFn();
      }, ms);
      sleepTimer.unref();
    });
  }

  async function sleepInterruptible(totalMs, gen = runGeneration) {
    let remaining = Math.max(0, totalMs);
    while (remaining > 0 && state.active && !shuttingDown && runGeneration === gen) {
      const slice = Math.min(1000, remaining);
      await sleepChunk(slice, gen);
      remaining -= slice;
    }
  }

  async function runLoop(gen) {
    while (state.active && !shuttingDown && runGeneration === gen) {
      const waitMs = blockchain.getMsUntilNextBlock();
      if (waitMs > 0) {
        await sleepInterruptible(Math.min(waitMs, 1000), gen);
        continue;
      }

      state.miningNow = true;
      try {
        const activeMiners = typeof p2p.getActiveMinerAddresses === 'function'
          ? p2p.getActiveMinerAddresses(wallet.address)
          : [wallet.address];
        const res = await blockchain.minePendingTransactionsAsync(wallet.address, {
          activeMiners,
          yieldEvery: 2000,
          shouldStop: () => !state.active || shuttingDown || runGeneration !== gen,
        });
        state.miningNow = false;
        state.totalHashes += res.hashesTried || 0;

        if (res.cancelled || !state.active || shuttingDown || runGeneration !== gen) {
          break;
        }
        if (res.tooSoon) {
          await sleepInterruptible(Math.min(res.nextBlockInMs || 1000, 1000), gen);
          continue;
        }
        if (res.staleTip) {
          await sleepChunk(50, gen);
          continue;
        }
        if (res.mined && res.block) {
          const rewardTx = res.block.transactions.find(
            (t) => t.type === TX_TYPES.REWARD && t.to === wallet.address
          );
          const rewardAmt = rewardTx ? rewardTx.amount : 0;
          state.blocksMined += 1;
          state.totalRewards = roundCoins(state.totalRewards + rewardAmt);
          state.lastBlockIndex = res.block.index;
          state.lastBlockHash = res.block.hash;
          state.lastDurationMs = res.durationMs;
          state.lastHashrateHps = res.durationMs > 0
            ? Math.round((res.hashesTried || 0) / (res.durationMs / 1000))
            : 0;
          state.lastError = null;

          p2p.broadcastBlock(res.block);
          saveChain();

          if (logger && typeof logger.log === 'function') {
            logger.log(
              `[MINER] Bloque #${res.block.index} minado | +${formatCoins(rewardAmt)} tokens | ${state.lastHashrateHps} H/s | saldo=${formatCoins(blockchain.getBalance(wallet.address))}`
            );
          }
        }
      } catch (err) {
        state.miningNow = false;
        state.lastError = err && err.message ? err.message : 'Mining error';
        if (logger && typeof logger.warn === 'function') {
          logger.warn(`[MINER] Error en ciclo de minado: ${state.lastError}`);
        }
      }

      if (state.active && !shuttingDown && runGeneration === gen) {
        const cadenceWait = blockchain.getMsUntilNextBlock();
        await sleepInterruptible(Math.max(state.intervalMs, cadenceWait), gen);
      }
    }
    state.miningNow = false;
  }

  function start(intervalMsOverride = undefined) {
    if (intervalMsOverride !== undefined && intervalMsOverride !== null) {
      const parsed = Number(intervalMsOverride);
      if (!Number.isInteger(parsed) || parsed < MIN_MINE_INTERVAL_MS) {
        const err = new Error(`intervalMs must be an integer >= ${MIN_MINE_INTERVAL_MS}`);
        err.statusCode = 400;
        throw err;
      }
      state.intervalMs = parsed;
    }
    if (shuttingDown) {
      return getStatus();
    }
    if (!state.active) {
      state.active = true;
      state.startedAt = Date.now();
      state.lastError = null;
      runGeneration += 1;
      const gen = runGeneration;
      const prevLoop = loopPromise;
      const nextLoop = (async () => {
        if (prevLoop) {
          try {
            await prevLoop;
          } catch (_err) {
            // Ignore previous generation failure
          }
        }
        if (state.active && !shuttingDown && runGeneration === gen) {
          await runLoop(gen);
        }
      })().finally(() => {
        if (loopPromise === nextLoop) {
          loopPromise = null;
        }
      });
      loopPromise = nextLoop;
    }
    return getStatus();
  }

  function stop() {
    state.active = false;
    runGeneration += 1;
    clearSleep();
    return getStatus();
  }

  async function shutdown() {
    shuttingDown = true;
    state.active = false;
    runGeneration += 1;
    clearSleep();
    if (loopPromise) {
      await Promise.race([
        loopPromise,
        new Promise((r) => {
          const t = setTimeout(r, 1500);
          t.unref();
        }),
      ]);
    }
  }

  return { start, stop, shutdown, getStatus };
}

function extractDirectChainHost(hostHeader, tld = 'chain') {
  if (typeof hostHeader !== 'string') return null;
  const hostNoPort = hostHeader.trim().toLowerCase().replace(/:\d+$/, '').replace(/\.+$/, '');
  const suffix = `.${tld}`;
  if (!hostNoPort || !hostNoPort.endsWith(suffix)) return null;
  if (hostNoPort.length > 253 || hostNoPort.includes('..') || /[\s\\/@?#]/.test(hostNoPort)) return null;
  const labels = hostNoPort.split('.');
  if (labels.length < 2) return null;
  for (const lbl of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(lbl)) return null;
  }
  return isValidVirtualName(hostNoPort) ? hostNoPort : null;
}

function extractSubdomainLabel(hostHeader, gatewayDomain) {
  if (!gatewayDomain || typeof hostHeader !== 'string') return null;
  const hostNoPort = hostHeader.trim().toLowerCase().replace(/:\d+$/, '').replace(/\.+$/, '');
  const suffix = `.${gatewayDomain}`;
  if (!hostNoPort.endsWith(suffix)) return null;
  const label = hostNoPort.slice(0, -suffix.length);
  if (!label || label.length > 180 || label.includes('..')) return null;
  const parts = label.split('.');
  for (const part of parts) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)) return null;
  }
  return label;
}

function buildPublicDomainUrl(record, gatewayDomain) {
  if (!record || !record.isPublic) return null;
  if (gatewayDomain) {
    const label = record.name.endsWith('.chain') ? record.name.slice(0, -6) : record.name;
    if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label) && label !== 'www') {
      return `https://${label}.${gatewayDomain}/`;
    }
  }
  return `/ver/${encodeURIComponent(record.name)}`;
}

function renderFederatedPortalHtml({ blockchain, p2p, gatewayDomain }) {
  const registry = getEnrichedNameRegistry(blockchain);
  const publicDomains = Object.values(registry).filter((d) => d && d.isPublic);
  const gateways = typeof p2p.getKnownGateways === 'function' ? p2p.getKnownGateways() : [];
  const peerCount = p2p.getPeers().length;
  const validStr = blockchain.isChainValid() ? 'Valida' : 'Invalida';

  const domainRows = publicDomains.length === 0
    ? '<tr><td colspan="3" class="muted">Aun no hay paginas publicas .chain registradas.</td></tr>'
    : publicDomains.map((d) => {
      const label = d.title ? escapeHtml(d.title) : escapeHtml(d.fileName || d.name);
      const href = buildPublicDomainUrl(d, gatewayDomain);
      return `<tr><td><strong class="mono">${escapeHtml(d.name)}</strong><div class="sub">${label}</div></td><td class="mono">#${escapeHtml(d.blockIndex)}</td><td><a class="btn" href="${escapeHtml(href)}">Abrir</a></td></tr>`;
    }).join('');

  const gatewayRows = gateways.length === 0
    ? '<tr><td colspan="3" class="muted">Sin otros gateways federados anunciados todavia.</td></tr>'
    : gateways.map((g) => {
      const selfTag = g.isSelf ? ' (este gateway)' : '';
      return `<tr><td><a class="btn" href="${escapeHtml(g.gatewayUrl)}/">${escapeHtml(g.gatewayUrl)}</a></td><td>${escapeHtml(g.region || '-')}</td><td class="mono">${escapeHtml((g.nodeId || '') + selfTag)}</td></tr>`;
    }).join('');

  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<title>Mi-Chain &middot; Gateway Publico Federado</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; line-height: 1.45; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 24px 16px 40px; }
  h1 { margin: 0 0 4px; font-size: 1.6rem; color: #f8fafc; }
  h2 { margin: 0 0 12px; font-size: 1.1rem; color: #cbd5e1; }
  .lead { color: #94a3b8; margin: 0 0 20px; font-size: 0.92rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 16px; }
  .section { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; margin-bottom: 18px; overflow-x: auto; }
  .k { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: #94a3b8; }
  .v { font-size: 1.15rem; font-weight: 600; color: #f8fafc; margin-top: 4px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.88rem; }
  .sub { font-size: 0.82rem; color: #94a3b8; margin-top: 2px; }
  .muted { color: #64748b; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #334155; vertical-align: middle; }
  th { font-size: 0.78rem; text-transform: uppercase; color: #94a3b8; }
  tr:last-child td { border-bottom: none; }
  .btn { display: inline-block; padding: 5px 12px; border-radius: 6px; background: #2563eb; color: #ffffff; text-decoration: none; font-size: 0.84rem; font-weight: 600; }
  .btn:hover { background: #1d4ed8; }
  .foot { text-align: center; color: #64748b; font-size: 0.8rem; margin-top: 16px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Mi-Chain &middot; Gateway Publico Federado</h1>
  <p class="lead">Solo lectura &middot; Paginas publicas .chain sin JavaScript${gatewayDomain ? ` &middot; Subdominios *.${escapeHtml(gatewayDomain)}` : ''} (actualizacion cada 30s)</p>

  <div class="grid">
    <div class="card"><div class="k">Altura</div><div class="v">Bloque #${escapeHtml(blockchain.getLatestBlock().index)}</div><div class="sub">${escapeHtml(validStr)}</div></div>
    <div class="card"><div class="k">Peers</div><div class="v">${escapeHtml(peerCount)}</div><div class="sub">Red P2P</div></div>
    <div class="card"><div class="k">Recompensa</div><div class="v">${escapeHtml(formatCoins(blockchain.miningReward))} tokens</div><div class="sub">${escapeHtml(formatIntervalMinutes(blockchain.minBlockIntervalMs))}</div></div>
    <div class="card"><div class="k">Gateways</div><div class="v">${escapeHtml(gateways.length)}</div><div class="sub">Activos en red</div></div>
  </div>

  <div class="section">
    <h2>Paginas publicas .chain (${escapeHtml(publicDomains.length)})</h2>
    <table>
      <thead><tr><th>Dominio</th><th>Bloque</th><th>Acceso</th></tr></thead>
      <tbody>${domainRows}</tbody>
    </table>
  </div>

  <div class="section">
    <h2>Gateways federados activos (${escapeHtml(gateways.length)})</h2>
    <table>
      <thead><tr><th>Gateway HTTPS</th><th>Region</th><th>Node ID</th></tr></thead>
      <tbody>${gatewayRows}</tbody>
    </table>
  </div>

  <div class="foot">Solo lectura &middot; No acepta claves privadas ni ?key= &middot; Sin cookies ni JavaScript.</div>
</div>
</body>
</html>`;
}

function createHybridModeController({
  config = {},
  storage,
  p2p,
  blockchain,
  miningController = null,
  saveHeaders: persistHeaders = null,
  logger = console,
} = {}) {
  const emitter = new EventEmitter();
  const state = {
    profile: normalizeProfile(config.profile, 'pc'),
    configuredMode: normalizeHybridMode(config.hybridMode, 'auto'),
    charging: config.charging !== undefined ? Boolean(config.charging) : normalizeProfile(config.profile, 'pc') === 'pc',
    networkType: normalizeNetworkType(
      config.networkType,
      normalizeProfile(config.profile, 'pc') === 'pc' ? 'ethernet' : 'cellular'
    ),
  };

  let resolved = resolveEffectiveMode(state);
  if (storage && typeof storage.setMode === 'function') {
    storage.setMode(resolved.effectiveMode);
  }
  if (p2p && typeof p2p.setOperationMode === 'function' && p2p.operationMode !== resolved.effectiveMode) {
    p2p.setOperationMode(resolved.effectiveMode);
  }

  function getStatus() {
    return {
      profile: resolved.profile,
      configuredMode: resolved.configuredMode,
      effectiveMode: resolved.effectiveMode,
      miningAllowed: resolved.miningAllowed,
      relayAllowed: resolved.relayAllowed,
      fullStorageAllowed: resolved.fullStorageAllowed,
      charging: resolved.charging,
      networkType: resolved.networkType,
      powerState: { charging: resolved.charging },
      networkState: { networkType: resolved.networkType },
      reason: resolved.reason,
    };
  }

  function _reconcile(nextInput = {}) {
    const previous = resolved;
    if (nextInput.profile !== undefined) {
      state.profile = normalizeProfile(nextInput.profile, state.profile);
    }
    const nextConfigured = nextInput.configuredMode !== undefined ? nextInput.configuredMode : nextInput.mode;
    if (nextConfigured !== undefined) {
      state.configuredMode = normalizeHybridMode(nextConfigured, state.configuredMode);
    }
    if (nextInput.charging !== undefined) {
      if (typeof nextInput.charging !== 'boolean') {
        throw new Error('Field "charging" must be a boolean');
      }
      state.charging = nextInput.charging;
    }
    if (nextInput.networkType !== undefined) {
      state.networkType = normalizeNetworkType(nextInput.networkType, state.networkType);
    }

    const next = resolveEffectiveMode(state);
    resolved = next;

    if (p2p) {
      p2p.profile = next.profile;
    }

    if (previous.effectiveMode !== next.effectiveMode) {
      if (next.effectiveMode === 'light') {
        // full -> light: stop mining immediately, switch storage/p2p, persist headers.json without overwriting chain.json
        if (miningController) {
          miningController.stop();
        }
        if (storage && typeof storage.setMode === 'function') {
          storage.setMode('light');
        }
        if (p2p && typeof p2p.setOperationMode === 'function') {
          p2p.setOperationMode('light');
        }
        if (typeof persistHeaders === 'function') {
          try {
            persistHeaders();
          } catch (err) {
            if (logger && typeof logger.warn === 'function') {
              logger.warn(`[HYBRID] No se pudo guardar headers.json: ${err.message}`);
            }
          }
        }
      } else {
        // light -> full: switch storage/p2p to full, sync missing blocks from full peers, resume mining if configured
        if (storage && typeof storage.setMode === 'function') {
          storage.setMode('full');
        }
        if (p2p && typeof p2p.setOperationMode === 'function') {
          p2p.setOperationMode('full');
        }
        if (p2p && typeof p2p.requestChainFromFullPeers === 'function') {
          const fullHeight = blockchain && typeof blockchain.getLatestBlock === 'function'
            ? blockchain.getLatestBlock().index
            : 0;
          const headerHeight = blockchain && typeof blockchain.getHeaderHeight === 'function'
            ? blockchain.getHeaderHeight()
            : fullHeight;
          if (fullHeight < headerHeight || p2p.getPeers().some((p) => p.operationMode !== 'light' && p.remoteChainHeight > fullHeight)) {
            p2p.requestChainFromFullPeers();
          }
        }
        if (miningController && config.mineLoop && next.miningAllowed) {
          miningController.start(config.mineIntervalMs);
        }
      }

      emitter.emit('mode:changed', {
        ...getStatus(),
        previousMode: previous.effectiveMode,
      });
    } else if (
      previous.profile !== next.profile ||
      previous.configuredMode !== next.configuredMode ||
      previous.charging !== next.charging ||
      previous.networkType !== next.networkType
    ) {
      if (p2p && p2p.running && typeof p2p._sendPeerExchange === 'function') {
        p2p._sendPeerExchange();
      }
      emitter.emit('state:changed', getStatus());
    }

    return getStatus();
  }

  return {
    getStatus,
    applyDeviceState({ charging, networkType } = {}) {
      return _reconcile({ charging, networkType });
    },
    setConfiguredMode(mode) {
      return _reconcile({ configuredMode: mode });
    },
    setProfile(profile) {
      return _reconcile({ profile });
    },
    update(patch = {}) {
      return _reconcile(patch);
    },
    on: emitter.on.bind(emitter),
    once: emitter.once.bind(emitter),
    off: emitter.off.bind(emitter),
    removeListener: emitter.removeListener.bind(emitter),
  };
}

function resolveAdvertisableHost(bindHost, { localMode = false } = {}) {
  const host = String(bindHost || '127.0.0.1').trim();
  if (host === '0.0.0.0' || host === '::') {
    const ifaces = os.networkInterfaces();
    for (const entries of Object.values(ifaces)) {
      if (!Array.isArray(entries)) continue;
      for (const info of entries) {
        if (info && info.family === 'IPv4' && !info.internal && info.address) {
          if (localMode || !isPrivateOrLocalHost(info.address)) {
            return { host: info.address, isLoopbackFallback: false };
          }
        }
      }
    }
    if (localMode) {
      // Pick first private LAN IPv4 if available, else 127.0.0.1
      for (const entries of Object.values(ifaces)) {
        if (!Array.isArray(entries)) continue;
        for (const info of entries) {
          if (info && info.family === 'IPv4' && !info.internal && info.address) {
            return { host: info.address, isLoopbackFallback: false };
          }
        }
      }
      return { host: '127.0.0.1', isLoopbackFallback: true };
    }
    return { host: null, isLoopbackFallback: false };
  }

  if (!localMode && isPrivateOrLocalHost(host)) {
    return { host: null, isLoopbackFallback: false };
  }
  return { host, isLoopbackFallback: false };
}

function getConnectInfo({ config = {}, p2p, hybridModeController = null } = {}) {
  const modeStatus = hybridModeController
    ? hybridModeController.getStatus()
    : {
        profile: (p2p && p2p.profile) || 'pc',
        effectiveMode: (p2p && p2p.operationMode) || 'full',
      };
  const localMode = Boolean(config.localMode || (p2p && p2p.localMode));
  const port = p2p && p2p.port > 0 ? p2p.port : (config.port > 0 ? config.port : 0);
  const rawHost = (p2p && p2p.host) || config.host || '127.0.0.1';

  let endpoint = null;
  let hint = null;

  if (port > 0) {
    const resolvedHost = resolveAdvertisableHost(rawHost, { localMode });
    if (resolvedHost.host) {
      const fmtHost = resolvedHost.host.includes(':') && !resolvedHost.host.startsWith('[')
        ? `[${resolvedHost.host}]`
        : resolvedHost.host;
      endpoint = `ws://${fmtHost}:${port}`;
    } else {
      hint = 'El nodo escucha en una IP local/privada sin --local. Para aceptar pares externos usa --host 0.0.0.0 (con IP publica/VPS) o inicia con --local en red LAN.';
    }
  } else {
    hint = 'El puerto P2P aun no esta asignado.';
  }

  const connectString = endpoint
    ? buildJoinToken({
        peers: [endpoint],
        networkId: config.networkId || (p2p && p2p.networkId) || null,
        relayNodeId: p2p && p2p.relayCapable ? p2p.nodeId : null,
      })
    : null;

  const bootstrapCommand = connectString
    ? `node index.js nodo --profile mobile --join "${connectString}"${localMode ? ' --local' : ''}`
    : null;

  return {
    nodeId: p2p ? p2p.nodeId : null,
    endpoint,
    connectString,
    bootstrapCommand,
    relayCapable: p2p ? Boolean(p2p.relayCapable) : false,
    effectiveMode: modeStatus.effectiveMode,
    profile: modeStatus.profile,
    hint,
  };
}

function createGatewayServer({ config, storage, blockchain, p2p, hybridModeController = null, resolveDomain = null }) {
  const gatewayDomain = config && config.gatewayDomain
    ? String(config.gatewayDomain).trim().toLowerCase().replace(/\.+$/, '')
    : null;
  const domainResolver = typeof resolveDomain === 'function'
    ? resolveDomain
    : (name) => resolveDomainForServing(name, { blockchain, p2p, hybridModeController });

  const endResponse = (res, statusCode, headers, bodyBuf, method) => {
    const buf = Buffer.isBuffer(bodyBuf) ? bodyBuf : Buffer.from(String(bodyBuf || ''), 'utf8');
    res.writeHead(statusCode, { ...headers, 'Content-Length': buf.length });
    res.end(method === 'HEAD' ? undefined : buf);
  };

  const sendGatewayJson = (res, statusCode, payload, method, extraHeaders = {}) => {
    const body = Buffer.from(JSON.stringify(payload, null, 2), 'utf8');
    endResponse(res, statusCode, {
      ...PORTAL_SECURITY_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
      ...extraHeaders,
    }, body, method);
  };

  const servePublicDomain = async (res, method, record, subPath = '', redirectSlashTo = null) => {
    let pubKey = typeof record.publicReadKey === 'string'
      ? record.publicReadKey.trim().toLowerCase()
      : '';
    let isPublic = Boolean(record.isPublic);
    if (!pubKey || !isPublic) {
      const tx = findTxById(blockchain, record.txId);
      if (tx && tx.data && tx.data.isPublic && typeof tx.data.publicReadKey === 'string') {
        pubKey = tx.data.publicReadKey.trim().toLowerCase();
        isPublic = true;
      }
    }
    if (!isPublic || !HASH64_RE.test(pubKey)) {
      sendGatewayJson(
        res,
        403,
        { error: 'Private .chain page; cannot be decrypted on a public federated gateway.' },
        method,
        VIEWER_SECURITY_HEADERS
      );
      return;
    }

    const needsSync =
      !storage.hasManifest(record.contentHash) ||
      !storage.verifyManifestAndChunks(record.contentHash).valid;
    if (needsSync) {
      try {
        await p2p.syncContent(record.contentHash, { timeoutMs: 15000 });
      } catch (_syncErr) {
        sendGatewayJson(res, 504, { error: 'Content sync timeout' }, method, VIEWER_SECURITY_HEADERS);
        return;
      }
    }

    const rec = storage.reconstructFile(record.contentHash, pubKey, null);
    const resolved = resolveSiteAssetFromReconstructed(rec, subPath);
    if (resolved.isBundle && redirectSlashTo) {
      endResponse(res, 302, { ...PORTAL_SECURITY_HEADERS, Location: redirectSlashTo }, '', method);
      return;
    }
    if (!resolved.found) {
      sendGatewayJson(res, 404, { error: `Asset not found in .chain folder: ${subPath}` }, method, VIEWER_SECURITY_HEADERS);
      return;
    }
    const headers = {
      ...VIEWER_SECURITY_HEADERS,
      'Content-Type': resolved.contentType,
      'X-Chain-Domain': record.name,
      'X-Content-Hash': record.contentHash,
    };
    if (resolved.attachment) {
      headers['Content-Disposition'] = `attachment; filename="${resolved.safeName}"`;
    }
    endResponse(res, 200, headers, resolved.buffer, method);
  };

  const server = http.createServer(async (req, res) => {
    const method = (req.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') {
      sendGatewayJson(res, 405, { error: 'Method Not Allowed' }, 'GET', { Allow: 'GET, HEAD' });
      return;
    }

    try {
      const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${config.gatewayPort || 4002}`);
      const pathname = reqUrl.pathname;

      const directChainHost = extractDirectChainHost(req.headers.host);
      if (directChainHost && pathname !== '/health' && pathname !== '/dns' && !pathname.startsWith('/dns/')) {
        const record = await domainResolver(directChainHost);
        if (!record) {
          const html404 = `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Dominio no encontrado</title></head><body style="font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;padding:40px"><h1>Dominio .chain no encontrado</h1><p>No existe registro para <strong>${escapeHtml(directChainHost)}</strong>.</p><p><a style="color:#60a5fa" href="/">Volver al directorio</a></p></body></html>`;
          endResponse(res, 404, { ...PORTAL_SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' }, html404, method);
          return;
        }
        await servePublicDomain(res, method, record, pathname === '/' ? '' : pathname.slice(1));
        return;
      }

      if (gatewayDomain) {
        const subLabel = extractSubdomainLabel(req.headers.host, gatewayDomain);
        if (subLabel && subLabel !== 'www') {
          const record = (await domainResolver(`${subLabel}.chain`)) || (await domainResolver(subLabel));
          if (!record) {
            const backUrl = config.localMode ? '/' : `https://${gatewayDomain}/`;
            const html404 = `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Dominio no encontrado</title></head><body style="font-family:system-ui,sans-serif;background:#0b1120;color:#e2e8f0;padding:40px"><h1>Dominio .chain no encontrado</h1><p>No existe registro para <strong>${escapeHtml(subLabel)}.chain</strong>.</p><p><a style="color:#60a5fa" href="${escapeHtml(backUrl)}">Volver al directorio</a></p></body></html>`;
            endResponse(res, 404, { ...PORTAL_SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' }, html404, method);
            return;
          }
          await servePublicDomain(res, method, record, pathname === '/' ? '' : pathname.slice(1));
          return;
        }
      }

      if (pathname === '/') {
        const html = renderFederatedPortalHtml({ blockchain, p2p, gatewayDomain });
        endResponse(res, 200, { ...PORTAL_SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' }, html, method);
        return;
      }

      if (pathname === '/health') {
        const reg = getEnrichedNameRegistry(blockchain);
        const publicDomainCount = Object.values(reg).filter((d) => d && d.isPublic).length;
        const gateways = typeof p2p.getKnownGateways === 'function' ? p2p.getKnownGateways() : [];
        sendGatewayJson(res, 200, {
          ok: true,
          chainHeight: blockchain.getLatestBlock().index,
          headersHeight: typeof blockchain.getHeaderHeight === 'function' ? blockchain.getHeaderHeight() : blockchain.getLatestBlock().index,
          isChainValid: blockchain.isChainValid(),
          publicDomainCount,
          gatewayCount: gateways.length,
        }, method);
        return;
      }

      if (pathname === '/dns') {
        const reg = getEnrichedNameRegistry(blockchain);
        const domains = Object.values(reg)
          .filter((d) => d && d.isPublic)
          .map((d) => ({
            name: d.name,
            contentHash: d.contentHash,
            isPublic: Boolean(d.isPublic),
            title: d.title,
            fileName: d.fileName,
            updatedAt: d.updatedAt,
            blockIndex: d.blockIndex,
            url: buildPublicDomainUrl(d, gatewayDomain),
          }));
        const gateways = typeof p2p.getKnownGateways === 'function' ? p2p.getKnownGateways() : [];
        sendGatewayJson(res, 200, {
          gatewayDomain,
          chainHeight: blockchain.getLatestBlock().index,
          headersHeight: typeof blockchain.getHeaderHeight === 'function' ? blockchain.getHeaderHeight() : blockchain.getLatestBlock().index,
          isChainValid: blockchain.isChainValid(),
          domains,
          gateways,
        }, method);
        return;
      }

      if (pathname.startsWith('/dns/')) {
        const rawName = decodeURIComponent(pathname.slice('/dns/'.length));
        if (!isValidVirtualName(rawName)) {
          sendGatewayJson(res, 400, { error: 'Invalid virtual domain name' }, method);
          return;
        }
        const enriched = await domainResolver(rawName);
        if (!enriched) {
          sendGatewayJson(res, 404, { error: 'Virtual domain not found' }, method);
          return;
        }
        sendGatewayJson(res, 200, {
          name: enriched.name,
          contentHash: enriched.contentHash,
          isPublic: enriched.isPublic,
          title: enriched.title,
          fileName: enriched.fileName,
          updatedAt: enriched.updatedAt,
          blockIndex: enriched.blockIndex,
          url: buildPublicDomainUrl(enriched, gatewayDomain),
        }, method);
        return;
      }

      if (pathname.startsWith('/ver/')) {
        const { rawName, subPath, hasTrailingSlash } = splitVerPath(pathname.slice('/ver/'.length));
        if (!isValidVirtualName(rawName)) {
          sendGatewayJson(res, 400, { error: 'Invalid virtual domain name' }, method, VIEWER_SECURITY_HEADERS);
          return;
        }
        const record = await domainResolver(rawName);
        if (!record) {
          sendGatewayJson(res, 404, { error: 'Virtual domain not found' }, method, VIEWER_SECURITY_HEADERS);
          return;
        }
        await servePublicDomain(
          res,
          method,
          record,
          subPath,
          hasTrailingSlash ? null : `/ver/${encodeURIComponent(record.name)}/`
        );
        return;
      }

      sendGatewayJson(res, 404, { error: 'Not Found' }, method);
    } catch (_err) {
      sendGatewayJson(res, 400, { error: 'Bad Request' }, method, VIEWER_SECURITY_HEADERS);
    }
  });

  return server;
}

function createNodeRuntime(config, { logger = console } = {}) {
  const initialMode = resolveEffectiveMode({
    profile: config.profile,
    configuredMode: config.hybridMode,
    charging: config.charging,
    networkType: config.networkType,
  });

  const wallet = config.gatewayOnly
    ? (fs.existsSync(path.join(config.dataDir, 'wallet.json'))
      ? loadOrCreateWallet(config.dataDir)
      : Wallet.generate())
    : loadOrCreateWallet(config.dataDir);
  const storage = new DistributedStorage({
    storageDir: path.join(config.dataDir, 'storage'),
    chunkSize: config.chunkSize,
    mode: initialMode.effectiveMode,
    cacheMaxBytes: config.cacheMaxBytes || DEFAULT_CACHE_MAX_BYTES,
    cacheTtlMs: config.cacheTtlMs || DEFAULT_CACHE_TTL_MS,
    cacheMaxEntries: config.cacheMaxEntries || DEFAULT_CACHE_MAX_ENTRIES,
  });
  const blockchain = loadOrCreateBlockchain(config, config.dataDir, logger);
  if (!config.gatewayOnly || fs.existsSync(path.join(config.dataDir, 'headers.json'))) {
    loadHeaders(config.dataDir, blockchain, logger);
  }

  const saveHeadersFn = () => saveHeaders(config.dataDir, blockchain);
  let hybridModeController = null;
  const saveChain = () => {
    if (hybridModeController && hybridModeController.getStatus().effectiveMode === 'light') {
      return saveHeadersFn();
    }
    const chainPath = saveBlockchain(config.dataDir, blockchain);
    saveHeadersFn();
    return chainPath;
  };

  const p2p = new P2PNode({
    host: config.host,
    port: config.port,
    wallet,
    networkId: config.networkId,
    blockchain,
    storage,
    logger,
    localMode: Boolean(config.localMode),
    region: config.region || null,
    simulatedLatencyMs: config.latencyMs || 0,
    autoConnectDiscovered: config.autoConnectDiscovered !== undefined ? Boolean(config.autoConnectDiscovered) : true,
    pingIntervalMs: config.pingIntervalMs || 5000,
    publicGatewayUrl: config.publicGatewayUrl || null,
    publicGatewayDomain: config.gatewayDomain || null,
    profile: initialMode.profile,
    operationMode: initialMode.effectiveMode,
    relayCapable: config.relayCapable !== undefined ? config.relayCapable : null,
  });

  const miningController = createMiningController({
    config,
    wallet,
    blockchain,
    p2p,
    saveChain,
    logger,
  });

  hybridModeController = createHybridModeController({
    config,
    storage,
    p2p,
    blockchain,
    miningController,
    saveHeaders: saveHeadersFn,
    logger,
  });

  p2p.on('block:received', () => {
    try {
      saveChain();
    } catch (_err) {
      // Keep node running if persistence temporarily fails
    }
  });
  p2p.on('chain:replaced', () => {
    try {
      saveChain();
    } catch (_err) {
      // Keep node running if persistence temporarily fails
    }
  });
  p2p.on('headers:synced', () => {
    try {
      saveHeadersFn();
    } catch (_err) {
      // Keep node running if persistence temporarily fails
    }
  });
  p2p.on('header:received', () => {
    try {
      saveHeadersFn();
    } catch (_err) {
      // Keep node running if persistence temporarily fails
    }
  });

  const resolveDomain = (name) => resolveDomainForServing(name, {
    blockchain,
    p2p,
    hybridModeController,
  });

  return {
    wallet,
    storage,
    blockchain,
    p2p,
    miningController,
    hybridModeController,
    saveChain,
    saveHeaders: saveHeadersFn,
    resolveDomainForServing: resolveDomain,
  };
}

function createApiServer({
  config,
  wallet,
  storage,
  blockchain,
  p2p,
  miningController = null,
  hybridModeController = null,
  saveChain = null,
  saveHeaders: saveHeadersOpt = null,
  dnsPort = null,
  getDnsPort = null,
}) {
  const persistHeaders = typeof saveHeadersOpt === 'function'
    ? saveHeadersOpt
    : () => (config && config.dataDir ? saveHeaders(config.dataDir, blockchain) : null);

  const effectiveController = hybridModeController || createHybridModeController({
    config: {
      profile: config && config.profile ? config.profile : (p2p && p2p.profile) || 'pc',
      hybridMode: config && config.hybridMode ? config.hybridMode : (p2p && p2p.operationMode === 'light' ? 'light' : 'auto'),
      charging: config && config.charging !== undefined ? config.charging : undefined,
      networkType: config && config.networkType ? config.networkType : undefined,
      mineLoop: config && config.mineLoop,
      mineIntervalMs: config && config.mineIntervalMs,
    },
    storage,
    p2p,
    blockchain,
    miningController,
    saveHeaders: persistHeaders,
  });

  const persistChain = typeof saveChain === 'function'
    ? saveChain
    : () => {
        if (effectiveController.getStatus().effectiveMode === 'light') {
          return persistHeaders();
        }
        const p = saveBlockchain(config.dataDir, blockchain);
        persistHeaders();
        return p;
      };

  const resolveDomain = (name) => resolveDomainForServing(name, {
    blockchain,
    p2p,
    hybridModeController: effectiveController,
  });

  const rejectIfLightMode = (res) => {
    const st = effectiveController.getStatus();
    if (st.effectiveMode === 'light') {
      sendJson(res, 409, {
        error: 'Operation disabled in light mode',
        code: 'LIGHT_MODE_ACTIVE',
        effectiveMode: st.effectiveMode,
        profile: st.profile,
        reason: st.reason,
      });
      return true;
    }
    return false;
  };

  const server = http.createServer(async (req, res) => {
    let isViewerRoute = false;
    try {
      const reqUrl = new URL(req.url || '/', `http://127.0.0.1:${config.apiPort || 80}`);
      const pathname = reqUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // Direct *.chain Host resolution on local node (strictly read-only to block DNS rebinding attacks!)
      const directChainHost = extractDirectChainHost(req.headers.host);
      if (directChainHost) {
        isViewerRoute = true;
        if (method !== 'GET' && method !== 'HEAD') {
          sendJson(res, 405, { error: 'Method Not Allowed on .chain host' }, { ...VIEWER_SECURITY_HEADERS, Allow: 'GET, HEAD' });
          return;
        }
        const record = await resolveDomain(directChainHost);
        if (!record) {
          sendJson(res, 404, { error: 'Virtual domain not found' }, VIEWER_SECURITY_HEADERS);
          return;
        }
        const pubKey = record.publicReadKey ? record.publicReadKey.trim().toLowerCase() : '';
        if (!record.isPublic || !HASH64_RE.test(pubKey)) {
          sendJson(res, 403, { error: 'Private .chain page; use http://127.0.0.1:<apiPort>/ver/<name>?key=<HEX>.' }, VIEWER_SECURITY_HEADERS);
          return;
        }
        const needsSync = !storage.hasManifest(record.contentHash) || !storage.verifyManifestAndChunks(record.contentHash).valid;
        if (needsSync) {
          try {
            await p2p.syncContent(record.contentHash, { timeoutMs: 15000 });
          } catch (_err) {
            sendJson(res, 504, { error: 'Content sync timeout' }, VIEWER_SECURITY_HEADERS);
            return;
          }
        }
        const rec = storage.reconstructFile(record.contentHash, pubKey, null);
        const resolved = resolveSiteAssetFromReconstructed(rec, pathname === '/' ? '' : pathname.slice(1));
        if (!resolved.found) {
          sendJson(res, 404, { error: 'Asset not found in .chain folder' }, VIEWER_SECURITY_HEADERS);
          return;
        }
        const headers = {
          ...VIEWER_SECURITY_HEADERS,
          'Content-Type': resolved.contentType,
          'Content-Length': resolved.buffer.length,
          'X-Chain-Domain': record.name,
          'X-Content-Hash': record.contentHash,
        };
        if (resolved.attachment) headers['Content-Disposition'] = `attachment; filename="${resolved.safeName}"`;
        res.writeHead(200, headers);
        res.end(method === 'HEAD' ? undefined : resolved.buffer);
        return;
      }

      if (method === 'GET' && pathname === '/') {
        const html = renderPortalHtml({
          wallet,
          blockchain,
          p2p,
          miningController,
          hybridModeController: effectiveController,
          apiPort: config.apiPort,
        });
        const buf = Buffer.from(html, 'utf8');
        res.writeHead(200, {
          ...PORTAL_SECURITY_HEADERS,
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': buf.length,
        });
        res.end(buf);
        return;
      }

      if (method === 'GET' && pathname === '/dns') {
        const reg = getEnrichedNameRegistry(blockchain);
        const domains = Object.values(reg)
          .filter((d) => d && d.isPublic)
          .map((d) => ({
            name: d.name,
            contentHash: d.contentHash,
            isPublic: Boolean(d.isPublic),
            title: d.title,
            fileName: d.fileName,
            updatedAt: d.updatedAt,
            blockIndex: d.blockIndex,
            url: `/ver/${encodeURIComponent(d.name)}`,
          }));
        const gateways = typeof p2p.getKnownGateways === 'function' ? p2p.getKnownGateways() : [];
        sendJson(res, 200, {
          gatewayDomain: null,
          chainHeight: blockchain.getLatestBlock().index,
          headersHeight: typeof blockchain.getHeaderHeight === 'function' ? blockchain.getHeaderHeight() : blockchain.getLatestBlock().index,
          isChainValid: blockchain.isChainValid(),
          domains,
          gateways,
        });
        return;
      }

      if (method === 'GET' && pathname.startsWith('/dns/')) {
        const rawName = decodeURIComponent(pathname.slice('/dns/'.length));
        if (!isValidVirtualName(rawName)) {
          sendJson(res, 400, { error: 'Invalid virtual domain name' });
          return;
        }
        const enriched = await resolveDomain(rawName);
        if (!enriched) {
          sendJson(res, 404, { error: 'Virtual domain not found' });
          return;
        }
        sendJson(res, 200, {
          name: enriched.name,
          contentHash: enriched.contentHash,
          isPublic: enriched.isPublic,
          title: enriched.title,
          fileName: enriched.fileName,
          updatedAt: enriched.updatedAt,
          blockIndex: enriched.blockIndex,
          url: enriched.isPublic ? `/ver/${encodeURIComponent(enriched.name)}` : null,
        });
        return;
      }

      if (method === 'GET' && pathname.startsWith('/ver/')) {
        isViewerRoute = true;
        const { rawName, subPath, hasTrailingSlash } = splitVerPath(pathname.slice('/ver/'.length));
        if (!isValidVirtualName(rawName)) {
          sendJson(res, 400, { error: 'Invalid virtual domain name' }, VIEWER_SECURITY_HEADERS);
          return;
        }
        const record = await resolveDomain(rawName);
        if (!record) {
          sendJson(res, 404, { error: 'Virtual domain not found' }, VIEWER_SECURITY_HEADERS);
          return;
        }

        let keyHex = String(reqUrl.searchParams.get('key') || '').trim().toLowerCase();
        if (!keyHex) {
          const pubKey = record.publicReadKey ? record.publicReadKey.trim().toLowerCase() : '';
          if (record.isPublic && HASH64_RE.test(pubKey)) {
            keyHex = pubKey;
          } else {
            sendJson(
              res,
              400,
              { error: 'Pagina privada: incluye ?key=<64-hex> para descifrarla localmente.' },
              VIEWER_SECURITY_HEADERS
            );
            return;
          }
        } else if (!HASH64_RE.test(keyHex)) {
          sendJson(res, 400, { error: 'Query parameter "key" must be a 64-character hex string' }, VIEWER_SECURITY_HEADERS);
          return;
        }

        const needsSync =
          !storage.hasManifest(record.contentHash) ||
          !storage.verifyManifestAndChunks(record.contentHash).valid;
        if (needsSync) {
          try {
            await p2p.syncContent(record.contentHash, { timeoutMs: 15000 });
          } catch (syncErr) {
            sendJson(res, 504, { error: syncErr.message }, VIEWER_SECURITY_HEADERS);
            return;
          }
        }

        const rec = storage.reconstructFile(record.contentHash, keyHex, null);
        const resolved = resolveSiteAssetFromReconstructed(rec, subPath);
        if (resolved.isBundle && !hasTrailingSlash) {
          const q = reqUrl.search || '';
          res.writeHead(302, {
            ...PORTAL_SECURITY_HEADERS,
            Location: `/ver/${encodeURIComponent(record.name)}/${q}`,
          });
          res.end();
          return;
        }
        if (!resolved.found) {
          sendJson(res, 404, { error: `Asset not found in .chain folder: ${subPath}` }, VIEWER_SECURITY_HEADERS);
          return;
        }
        const headers = {
          ...VIEWER_SECURITY_HEADERS,
          'Content-Type': resolved.contentType,
          'Content-Length': resolved.buffer.length,
          'X-Chain-Domain': record.name,
          'X-Content-Hash': record.contentHash,
        };
        if (resolved.attachment) {
          headers['Content-Disposition'] = `attachment; filename="${resolved.safeName}"`;
        }
        res.writeHead(200, headers);
        res.end(resolved.buffer);
        return;
      }

      if (method === 'GET' && pathname === '/status') {
        const p2pStats = p2p.getStats();
        const modeStatus = effectiveController.getStatus();
        const connectInfo = getConnectInfo({ config, p2p, hybridModeController: effectiveController });
        const activeDnsPort = typeof getDnsPort === 'function' ? getDnsPort() : dnsPort;
        sendJson(res, 200, {
          nodeId: p2p.nodeId,
          publicKey: p2p.publicKey,
          walletAddress: wallet.address,
          balance: blockchain.getBalance(wallet.address),
          rewardPerBlock: blockchain.miningReward,
          blockIntervalMs: blockchain.minBlockIntervalMs,
          nextBlockInMs: blockchain.getMsUntilNextBlock(),
          nextBlockAllowedAt: blockchain.getNextBlockAllowedAt(),
          region: p2p.region,
          localMode: p2p.localMode,
          knownPeerCount: p2pStats.knownPeerCount,
          p2pPort: p2p.port,
          apiPort: config.apiPort,
          dnsPort: activeDnsPort !== undefined ? activeDnsPort : null,
          chainHeight: blockchain.getLatestBlock().index,
          headersHeight: typeof blockchain.getHeaderHeight === 'function' ? blockchain.getHeaderHeight() : blockchain.getLatestBlock().index,
          isChainValid: blockchain.isChainValid(),
          difficulty: blockchain.difficulty,
          pendingTransactions: blockchain.pendingTransactions.length,
          miningActive: miningController ? miningController.getStatus().active : false,
          profile: modeStatus.profile,
          configuredMode: modeStatus.configuredMode,
          effectiveMode: modeStatus.effectiveMode,
          powerState: modeStatus.powerState,
          networkState: modeStatus.networkState,
          modeReason: modeStatus.reason,
          connectString: connectInfo.connectString,
          cacheStats: typeof storage.getCacheStats === 'function' ? storage.getCacheStats() : null,
          relayStats: typeof p2p.getRelayStatus === 'function' ? p2p.getRelayStatus() : null,
          peers: p2p.getPeers(),
          storage: storage.getStats(),
          p2pStats,
        });
        return;
      }

      if (method === 'GET' && pathname === '/mode') {
        sendJson(res, 200, effectiveController.getStatus());
        return;
      }

      if (method === 'POST' && pathname === '/mode') {
        const body = await readJsonBody(req);
        const updated = effectiveController.update({
          profile: body.profile,
          mode: body.mode,
          configuredMode: body.configuredMode,
          charging: body.charging,
          networkType: body.networkType,
        });
        sendJson(res, 200, updated);
        return;
      }

      if (method === 'GET' && pathname === '/connect-info') {
        sendJson(res, 200, getConnectInfo({ config, p2p, hybridModeController: effectiveController }));
        return;
      }

      if (method === 'GET' && pathname === '/relay-role') {
        const modeInfo = effectiveController ? effectiveController.getStatus() : { effectiveMode: p2p.operationMode };
        const pool = [
          {
            nodeId: p2p.nodeId,
            relayCapable: Boolean(p2p.relayCapable && modeInfo.effectiveMode !== 'light'),
            operationMode: modeInfo.effectiveMode,
          },
          ...(typeof p2p.getPeers === 'function' ? p2p.getPeers() : []).map((peer) => ({
            nodeId: peer.nodeId,
            relayCapable: peer.operationMode !== 'light' && peer.relayCapable !== false,
            operationMode: peer.operationMode || 'full',
          })),
        ];
        const schedule = computeRotatingRelayOrder(pool, blockchain.getHeaderHeight());
        const selfEntry = schedule.find((e) => e.nodeId === p2p.nodeId) || null;
        sendJson(res, 200, {
          rotationRule: 'all-full-nodes-become-vps',
          epochHeight: blockchain.getHeaderHeight(),
          selfNodeId: p2p.nodeId,
          selfRole: selfEntry ? selfEntry.role : 'CLIENT',
          selfRank: selfEntry ? selfEntry.rank : null,
          poolSize: schedule.length,
          primaryVps: schedule.length > 0 ? schedule[0].nodeId : null,
          schedule,
        });
        return;
      }

      if (method === 'POST' && pathname === '/peers/connect') {
        const body = await readJsonBody(req);
        if (!body.target || typeof body.target !== 'string') {
          sendJson(res, 400, { error: 'Field "target" (ws://... or chain://...) is required' });
          return;
        }
        const parsedTarget = parseJoinTarget(body.target, {
          localMode: Boolean((config && config.localMode) || p2p.localMode),
        });
        const connected = [];
        for (const ep of parsedTarget.peers) {
          const peerInfo = await p2p.connectToPeer(ep);
          connected.push({
            endpoint: ep,
            nodeId: peerInfo.nodeId,
            handshaked: Boolean(peerInfo.handshaked),
            operationMode: peerInfo.operationMode,
          });
        }
        sendJson(res, 200, { connected: true, peers: connected });
        return;
      }

      if (method === 'POST' && pathname === '/relay/send') {
        const body = await readJsonBody(req);
        if (!body.toNodeId || typeof body.toNodeId !== 'string') {
          sendJson(res, 400, { error: 'Field "toNodeId" is required' });
          return;
        }
        const msgPayload = body.message !== undefined ? body.message : body.body;
        if (msgPayload === undefined) {
          sendJson(res, 400, { error: 'Field "message" (or "body") is required' });
          return;
        }
        const result = await p2p.sendEncryptedViaRelay(body.toNodeId.trim(), msgPayload, {
          relayNodeId: typeof body.relayNodeId === 'string' && body.relayNodeId.trim() ? body.relayNodeId.trim() : null,
          timeoutMs: Number.isInteger(body.timeoutMs) && body.timeoutMs > 0 ? body.timeoutMs : 10000,
          ttlMs: Number.isInteger(body.ttlMs) && body.ttlMs > 0 ? body.ttlMs : 300000,
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/relay/mailbox') {
        const doPoll = parseBoolean(reqUrl.searchParams.get('poll'), false);
        const relayNodeId = reqUrl.searchParams.get('relayNodeId') || null;
        let polledPeers = 0;
        if (doPoll && typeof p2p.pollRelayMailbox === 'function') {
          polledPeers = p2p.pollRelayMailbox(relayNodeId);
        }
        sendJson(res, 200, {
          polledPeers,
          relayStatus: typeof p2p.getRelayStatus === 'function' ? p2p.getRelayStatus() : null,
          messages: typeof p2p.getReceivedRelayMessages === 'function' ? p2p.getReceivedRelayMessages() : [],
        });
        return;
      }

      if (method === 'GET' && pathname === '/mining/status') {
        if (!miningController) {
          sendJson(res, 200, {
            active: false,
            miningNow: false,
            rewardPerBlock: blockchain.miningReward,
            blockIntervalMs: blockchain.minBlockIntervalMs,
            nextBlockInMs: blockchain.getMsUntilNextBlock(),
            nextBlockAllowedAt: blockchain.getNextBlockAllowedAt(),
            walletAddress: wallet.address,
            balance: blockchain.getBalance(wallet.address),
            chainHeight: blockchain.getLatestBlock().index,
            difficulty: blockchain.difficulty,
            pendingTransactions: blockchain.pendingTransactions.length,
            peerCount: p2p.getPeers().length,
            isChainValid: blockchain.isChainValid(),
          });
          return;
        }
        sendJson(res, 200, miningController.getStatus());
        return;
      }

      if (method === 'POST' && pathname === '/mining/start') {
        if (rejectIfLightMode(res)) return;
        if (!miningController) {
          sendJson(res, 400, { error: 'Mining controller not enabled on this runtime' });
          return;
        }
        const body = await readJsonBody(req);
        const status = miningController.start(body.intervalMs);
        sendJson(res, 200, status);
        return;
      }

      if (method === 'POST' && pathname === '/mining/stop') {
        if (!miningController) {
          sendJson(res, 400, { error: 'Mining controller not enabled on this runtime' });
          return;
        }
        const status = miningController.stop();
        sendJson(res, 200, status);
        return;
      }

      if (method === 'GET' && pathname === '/peers') {
        const peersByLatency = p2p.getPeersByLatency().map((p) => ({
          nodeId: p.nodeId,
          publicKey: p.publicKey,
          region: p.region,
          rttMs: p.rttMs !== null ? Number(p.rttMs.toFixed(3)) : null,
          lastRttMs: p.lastRttMs !== null ? Number(p.lastRttMs.toFixed(3)) : null,
          minRttMs: p.minRttMs !== null ? Number(p.minRttMs.toFixed(3)) : null,
          pingCount: p.pingCount,
          chainHeight: p.remoteChainHeight,
          handshaked: p.handshaked,
          direction: p.isClient ? 'outbound' : 'inbound',
        }));
        sendJson(res, 200, {
          peers: p2p.getPeers(),
          knownPeers: p2p.getKnownPeers(),
          peersByLatency,
        });
        return;
      }

      if (method === 'GET' && pathname === '/chain') {
        const chainJson = blockchain.chain.map((b) => (typeof b.toJSON === 'function' ? b.toJSON() : b));
        sendJson(res, 200, {
          length: chainJson.length,
          chainHeight: chainJson.length - 1,
          isChainValid: blockchain.isChainValid(),
          chain: chainJson,
        });
        return;
      }

      if (method === 'GET' && pathname === '/names') {
        sendJson(res, 200, getEnrichedNameRegistry(blockchain));
        return;
      }

      if (method === 'GET' && pathname.startsWith('/names/')) {
        const rawName = decodeURIComponent(pathname.slice('/names/'.length));
        const record = await resolveDomain(rawName);
        if (!record) {
          sendJson(res, 404, { error: `Virtual domain not found: ${rawName}` });
          return;
        }
        sendJson(res, 200, record);
        return;
      }

      if (method === 'POST' && pathname === '/mine') {
        if (rejectIfLightMode(res)) return;
        try {
          const activeMiners = typeof p2p.getActiveMinerAddresses === 'function'
            ? p2p.getActiveMinerAddresses(wallet.address)
            : [wallet.address];
          const block = blockchain.minePendingTransactions(wallet.address, { activeMiners });
          p2p.broadcastBlock(block);
          persistChain();
          sendJson(res, 200, summarizeBlock(block, blockchain.getBalance(wallet.address)));
        } catch (err) {
          if (err && err.code === 'BLOCK_TOO_SOON') {
            sendJson(res, 429, {
              error: err.message,
              code: 'BLOCK_TOO_SOON',
              nextBlockInMs: err.nextBlockInMs,
              blockIntervalMs: blockchain.minBlockIntervalMs,
            });
            return;
          }
          throw err;
        }
        return;
      }

      if (method === 'POST' && pathname === '/transfer') {
        if (rejectIfLightMode(res)) return;
        const body = await readJsonBody(req);
        const to = body.to;
        const amount = Number(body.amount);
        const autoMine = body.autoMine !== undefined ? Boolean(body.autoMine) : true;

        if (!to || typeof to !== 'string') {
          sendJson(res, 400, { error: 'Field "to" (40-hex wallet address) is required' });
          return;
        }
        if (!Number.isFinite(amount) || amount <= 0) {
          sendJson(res, 400, { error: 'Field "amount" must be a positive finite number' });
          return;
        }

        const tx = blockchain.createTransaction(
          {
            type: TX_TYPES.TRANSFER,
            from: wallet.address,
            to: to.trim().toLowerCase(),
            amount: roundCoins(amount),
            nonce: getNextNonce(blockchain, wallet.address),
          },
          wallet
        );

        const required = roundCoins(tx.amount + tx.fee);
        const balance = blockchain.getBalance(wallet.address);
        if (balance < required) {
          sendJson(res, 400, {
            error: `Insufficient balance (${formatCoins(balance)}) for transfer amount (${formatCoins(tx.amount)}) + fee (${formatCoins(tx.fee)}) = ${formatCoins(required)}`,
            hint: 'Execute POST /mine first (or wait for the next 20-min mining reward block).',
            nextBlockInMs: blockchain.getMsUntilNextBlock(),
          });
          return;
        }

        blockchain.addTransaction(tx);
        const outcome = tryMineOrQueue({
          blockchain,
          wallet,
          p2p,
          tx,
          autoMine,
          saveChain: persistChain,
        });

        const payload = {
          txId: tx.id,
          from: tx.from,
          to: tx.to,
          amount: tx.amount,
          gas: tx.gas,
          fee: tx.fee,
          byteSize: tx.byteSize,
          mined: outcome.mined,
          queued: outcome.queued,
          nextBlockInMs: outcome.nextBlockInMs,
          blockIndex: outcome.block ? outcome.block.index : null,
          blockHash: outcome.block ? outcome.block.hash : null,
          balance: blockchain.getBalance(wallet.address),
        };
        if (outcome.queued) {
          payload.message = 'Transaccion en mempool; se confirmara en el proximo bloque.';
          sendJson(res, 202, payload);
          return;
        }
        sendJson(res, 200, payload);
        return;
      }

      if (method === 'POST' && pathname === '/publish') {
        if (rejectIfLightMode(res)) return;
        const body = await readJsonBody(req);
        const filePath = body.filePath;
        const name = body.name;
        const autoMine = body.autoMine !== undefined ? Boolean(body.autoMine) : true;
        const isPublic = Boolean(body.isPublic);
        const title = sanitizeTitle(body.title || null);

        if (!filePath || typeof filePath !== 'string') {
          sendJson(res, 400, { error: 'Field "filePath" is required' });
          return;
        }
        if (!name || typeof name !== 'string') {
          sendJson(res, 400, { error: 'Field "name" (virtual domain) is required' });
          return;
        }
        const normalizedName = name.trim().toLowerCase();
        if (!isValidVirtualName(normalizedName)) {
          sendJson(res, 400, { error: `Invalid virtual domain name: ${name}` });
          return;
        }
        const pendingState = blockchain.getPendingState();
        if (pendingState.names.has(normalizedName)) {
          sendJson(res, 400, { error: `Virtual domain '${normalizedName}' is already registered` });
          return;
        }

        const resolvedPath = path.resolve(filePath);
        if (!fs.existsSync(resolvedPath)) {
          sendJson(res, 404, { error: `Path not found: ${resolvedPath}` });
          return;
        }
        const pathStat = fs.statSync(resolvedPath);
        if (!pathStat.isFile() && !pathStat.isDirectory()) {
          sendJson(res, 400, { error: `Path must be a file or directory: ${resolvedPath}` });
          return;
        }

        const keyBuf = parseOptionalEncryptionKey(body.encryptionKeyHex);
        const keyHex = keyBuf.toString('hex');
        const storeResult = pathStat.isDirectory()
          ? (() => {
            const packed = packDirectoryToSiteBundle(resolvedPath);
            return storage.storeBuffer(packed.buffer, packed.fileName, keyBuf);
          })()
          : storage.storeFile(resolvedPath, keyBuf);
        const { contentHash, manifest } = storeResult;

        broadcastStoredContent(p2p, storage, contentHash, manifest);

        const txData = {
          fileName: manifest.fileName,
          originalSize: manifest.originalSize,
          encryptedSize: manifest.encryptedSize,
          chunkCount: manifest.chunks.length,
        };
        if (title) txData.title = title;
        if (isPublic) {
          txData.isPublic = true;
          txData.publicReadKey = keyHex;
        }

        const tx = blockchain.createTransaction(
          {
            type: TX_TYPES.REGISTER_NAME,
            from: wallet.address,
            name: normalizedName,
            contentHash,
            data: txData,
            nonce: getNextNonce(blockchain, wallet.address),
          },
          wallet
        );

        ensureBalanceForFee({
          blockchain,
          wallet,
          p2p,
          requiredAmount: tx.fee,
          autoMine,
          saveChain: persistChain,
        });

        blockchain.addTransaction(tx);
        const outcome = tryMineOrQueue({
          blockchain,
          wallet,
          p2p,
          tx,
          autoMine,
          saveChain: persistChain,
        });

        const payload = {
          name: tx.name,
          isPublic,
          title,
          viewerUrl: isPublic ? `/ver/${tx.name}` : null,
          contentHash,
          encryptionKey: keyHex,
          originalHash: manifest.originalHash,
          originalSize: manifest.originalSize,
          encryptedSize: manifest.encryptedSize,
          chunkCount: manifest.chunks.length,
          newChunks: storeResult.newChunks,
          deduplicatedChunks: storeResult.deduplicatedChunks,
          gas: tx.gas,
          fee: tx.fee,
          txId: tx.id,
          mined: outcome.mined,
          queued: outcome.queued,
          nextBlockInMs: outcome.nextBlockInMs,
          blockIndex: outcome.block ? outcome.block.index : null,
          blockHash: outcome.block ? outcome.block.hash : null,
        };
        if (outcome.queued) {
          payload.message = 'Transaccion en mempool; se confirmara en el proximo bloque.';
          sendJson(res, 202, payload);
          return;
        }
        sendJson(res, 200, payload);
        return;
      }

      if (method === 'POST' && pathname === '/update-name') {
        if (rejectIfLightMode(res)) return;
        const body = await readJsonBody(req);
        const name = body.name;
        const autoMine = body.autoMine !== undefined ? Boolean(body.autoMine) : true;
        const isPublic = body.isPublic !== undefined ? Boolean(body.isPublic) : false;
        const title = sanitizeTitle(body.title || null);

        if (!name || typeof name !== 'string') {
          sendJson(res, 400, { error: 'Field "name" is required' });
          return;
        }
        const normalizedName = name.trim().toLowerCase();
        if (!isValidVirtualName(normalizedName)) {
          sendJson(res, 400, { error: `Invalid virtual domain name: ${name}` });
          return;
        }
        const pendingState = blockchain.getPendingState();
        const existingRecord = pendingState.names.get(normalizedName);
        if (!existingRecord) {
          sendJson(res, 400, { error: `Virtual domain '${normalizedName}' is not registered` });
          return;
        }
        if (existingRecord.owner !== wallet.address) {
          sendJson(res, 400, { error: `Address '${wallet.address}' is not the owner of '${normalizedName}'` });
          return;
        }
        if (!body.filePath && !body.contentHash) {
          sendJson(res, 400, { error: 'Provide either "filePath" or "contentHash"' });
          return;
        }

        let contentHash = body.contentHash ? String(body.contentHash).trim().toLowerCase() : null;
        let encryptionKeyHex = null;
        let storeResult = null;
        let txData = null;

        if (body.filePath) {
          const resolvedPath = path.resolve(body.filePath);
          if (!fs.existsSync(resolvedPath)) {
            sendJson(res, 404, { error: `Path not found: ${resolvedPath}` });
            return;
          }
          const pathStat = fs.statSync(resolvedPath);
          if (!pathStat.isFile() && !pathStat.isDirectory()) {
            sendJson(res, 400, { error: `Path must be a file or directory: ${resolvedPath}` });
            return;
          }
          const keyBuf = parseOptionalEncryptionKey(body.encryptionKeyHex);
          storeResult = pathStat.isDirectory()
            ? (() => {
              const packed = packDirectoryToSiteBundle(resolvedPath);
              return storage.storeBuffer(packed.buffer, packed.fileName, keyBuf);
            })()
            : storage.storeFile(resolvedPath, keyBuf);
          contentHash = storeResult.contentHash;
          encryptionKeyHex = keyBuf.toString('hex');
          broadcastStoredContent(p2p, storage, contentHash, storeResult.manifest);
          txData = {
            fileName: storeResult.manifest.fileName,
            originalSize: storeResult.manifest.originalSize,
            encryptedSize: storeResult.manifest.encryptedSize,
            chunkCount: storeResult.manifest.chunks.length,
          };
          if (title) txData.title = title;
          if (isPublic) {
            txData.isPublic = true;
            txData.publicReadKey = encryptionKeyHex;
          }
        } else if (!HASH64_RE.test(contentHash)) {
          sendJson(res, 400, { error: 'Field "contentHash" must be a 64-character hex string' });
          return;
        } else if (title || isPublic) {
          txData = {};
          if (title) txData.title = title;
          if (isPublic && body.encryptionKeyHex && HASH64_RE.test(String(body.encryptionKeyHex).trim().toLowerCase())) {
            txData.isPublic = true;
            txData.publicReadKey = String(body.encryptionKeyHex).trim().toLowerCase();
          }
        }

        const tx = blockchain.createTransaction(
          {
            type: TX_TYPES.UPDATE_NAME,
            from: wallet.address,
            name: normalizedName,
            contentHash,
            data: txData,
            nonce: getNextNonce(blockchain, wallet.address),
          },
          wallet
        );

        ensureBalanceForFee({
          blockchain,
          wallet,
          p2p,
          requiredAmount: tx.fee,
          autoMine,
          saveChain: persistChain,
        });

        blockchain.addTransaction(tx);
        const outcome = tryMineOrQueue({
          blockchain,
          wallet,
          p2p,
          tx,
          autoMine,
          saveChain: persistChain,
        });

        const response = {
          name: tx.name,
          isPublic: Boolean(txData && txData.isPublic),
          title,
          viewerUrl: txData && txData.isPublic ? `/ver/${tx.name}` : null,
          contentHash,
          gas: tx.gas,
          fee: tx.fee,
          txId: tx.id,
          mined: outcome.mined,
          queued: outcome.queued,
          nextBlockInMs: outcome.nextBlockInMs,
          blockIndex: outcome.block ? outcome.block.index : null,
          blockHash: outcome.block ? outcome.block.hash : null,
        };
        if (encryptionKeyHex) {
          response.encryptionKey = encryptionKeyHex;
        }
        if (storeResult) {
          response.originalHash = storeResult.manifest.originalHash;
          response.originalSize = storeResult.manifest.originalSize;
          response.encryptedSize = storeResult.manifest.encryptedSize;
          response.chunkCount = storeResult.manifest.chunks.length;
          response.newChunks = storeResult.newChunks;
          response.deduplicatedChunks = storeResult.deduplicatedChunks;
        }
        if (outcome.queued) {
          response.message = 'Transaccion en mempool; se confirmara en el proximo bloque.';
          sendJson(res, 202, response);
          return;
        }
        sendJson(res, 200, response);
        return;
      }

      if (method === 'POST' && pathname === '/fetch') {
        const body = await readJsonBody(req);
        const { name, encryptionKey, outputPath } = body;
        const timeoutMs = Number.isInteger(body.timeoutMs) && body.timeoutMs > 0 ? body.timeoutMs : 15000;

        if (!name || typeof name !== 'string') {
          sendJson(res, 400, { error: 'Field "name" is required' });
          return;
        }
        if (!encryptionKey || typeof encryptionKey !== 'string') {
          sendJson(res, 400, { error: 'Field "encryptionKey" (64-hex out-of-band key) is required' });
          return;
        }
        if (!outputPath || typeof outputPath !== 'string') {
          sendJson(res, 400, { error: 'Field "outputPath" is required' });
          return;
        }

        const record = await resolveDomain(name);
        if (!record) {
          sendJson(res, 404, { error: `Virtual domain not found: ${name}` });
          return;
        }

        const needsSync =
          !storage.hasManifest(record.contentHash) ||
          !storage.verifyManifestAndChunks(record.contentHash).valid;

        if (needsSync) {
          try {
            await p2p.syncContent(record.contentHash, { timeoutMs });
          } catch (syncErr) {
            sendJson(res, 504, { error: syncErr.message });
            return;
          }
        }

        const resolvedOut = path.resolve(outputPath);
        const reconstructed = storage.reconstructFile(record.contentHash, encryptionKey.trim(), resolvedOut);
        sendJson(res, 200, {
          verified: true,
          name: record.name,
          contentHash: record.contentHash,
          originalHash: reconstructed.originalHash,
          originalSize: reconstructed.originalSize,
          fileName: reconstructed.fileName,
          outputPath: reconstructed.outputPath,
        });
        return;
      }

      sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const code = err && Number.isInteger(err.statusCode) ? err.statusCode : 400;
      sendJson(
        res,
        code,
        { error: err && err.message ? err.message : 'Internal error' },
        isViewerRoute ? VIEWER_SECURITY_HEADERS : {}
      );
    }
  });

  return server;
}

async function httpJsonRequest(baseUrl, method, routePath, bodyObj = null, timeoutMs = 10000) {
  const target = new URL(routePath, baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
  const payload = bodyObj !== null ? JSON.stringify(bodyObj) : null;

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port || 80,
        path: `${target.pathname}${target.search}`,
        method,
        family: 4,
        timeout: timeoutMs,
        headers: payload
          ? {
              'Content-Type': 'application/json; charset=utf-8',
              'Content-Length': Buffer.byteLength(payload, 'utf8'),
            }
          : {},
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let parsed;
          try {
            parsed = raw ? JSON.parse(raw) : {};
          } catch (_err) {
            parsed = { raw };
          }
          if (res.statusCode >= 400) {
            const err = new Error(parsed.error || `HTTP ${res.statusCode}`);
            err.statusCode = res.statusCode;
            err.body = parsed;
            reject(err);
            return;
          }
          resolve(parsed);
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timeout (${timeoutMs}ms)`));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function runPrivadaCommand(config) {
  const realDir = ensureSafeDataDir(config.dataDir);
  const wallet = loadOrCreateWallet(realDir);
  const walletPath = path.join(realDir, 'wallet.json');
  const nodeId = deriveNodeId(wallet.publicKey);

  if (config.jsonOutput) {
    console.log(JSON.stringify({
      privateKey: wallet.privateKey,
      address: wallet.address,
      nodeId,
      walletFile: walletPath,
      warning: 'NO compartas tu clave privada con nadie.',
    }, null, 2));
    return;
  }

  console.log('\n============================================================');
  console.log('              CLAVE PRIVADA LOCAL (SECRETA)');
  console.log('============================================================');
  console.log(`CLAVE PRIVADA:    ${wallet.privateKey}`);
  console.log(`DIRECCION WALLET: ${wallet.address}`);
  console.log(`NODE ID:          ${nodeId}`);
  console.log(`ARCHIVO:          ${walletPath}`);
  console.log('------------------------------------------------------------');
  console.log('ADVERTENCIA: NO compartas esta clave privada ni wallet.json.');
  console.log('Nunca se envia por P2P ni se expone por la API HTTP local.');
  console.log('============================================================\n');
}

async function runPublicaCommand(config) {
  const realDir = ensureSafeDataDir(config.dataDir);
  const wallet = loadOrCreateWallet(realDir);
  const nodeId = deriveNodeId(wallet.publicKey);
  const profileKeys = loadProfileKeys(realDir);

  let nodeOnline = false;
  let apiPort = config.apiPort > 0 ? config.apiPort : 4001;
  let namesRegistry = {};
  let balance = null;
  let chainHeight = null;

  try {
    const status = await httpJsonRequest(config.api, 'GET', '/status', null, 1500);
    nodeOnline = true;
    if (Number.isInteger(status.apiPort) && status.apiPort > 0) apiPort = status.apiPort;
    balance = status.balance;
    chainHeight = status.chainHeight;
    namesRegistry = await httpJsonRequest(config.api, 'GET', '/names', null, 1500);
  } catch (_err) {
    try {
      const localChain = loadOrCreateBlockchain(config, realDir, { warn() {} });
      namesRegistry = getEnrichedNameRegistry(localChain);
      balance = localChain.getBalance(wallet.address);
      chainHeight = localChain.getLatestBlock().index;
    } catch (_err2) {
      namesRegistry = {};
    }
  }

  let registeredResult = null;
  if (config.name) {
    const normalizedName = String(config.name).trim().toLowerCase();
    if (!isValidVirtualName(normalizedName)) {
      throw new Error(`Nombre de dominio virtual invalido: ${config.name}`);
    }
    if (!nodeOnline) {
      throw new Error(
        `El nodo local (${config.api}) no esta en ejecucion. Inicia primero el nodo con: chain-nodo (o "node index.js nodo").`
      );
    }

    const existing = namesRegistry[normalizedName];
    if (existing && existing.owner !== wallet.address) {
      throw new Error(`El dominio '${normalizedName}' ya pertenece a otra wallet (${existing.owner}).`);
    }

    const isPublic = !config.isPrivateFlag;
    let tempSubdir = null;
    let publishPath = null;
    try {
      if (config.file) {
        publishPath = path.resolve(config.file);
        if (!fs.existsSync(publishPath)) {
          throw new Error(`Archivo o carpeta no encontrado: ${publishPath}`);
        }
        const stPub = fs.statSync(publishPath);
        if (!stPub.isFile() && !stPub.isDirectory()) {
          throw new Error(`Ruta invalida (debe ser archivo o carpeta): ${publishPath}`);
        }
      } else {
        const profileObj = {
          type: 'chain-profile',
          domain: normalizedName,
          title: config.title || normalizedName,
          owner: wallet.address,
          publicKey: wallet.publicKey,
          nodeId,
          updatedAt: new Date().toISOString(),
        };
        tempSubdir = fs.mkdtempSync(path.join(os.tmpdir(), 'chain-profile-'));
        const safeProfileFile = sanitizeFileName(`${normalizedName}.json`);
        publishPath = path.join(tempSubdir, safeProfileFile);
        fs.writeFileSync(publishPath, JSON.stringify(profileObj, null, 2), 'utf8');
      }

      const existingKey = profileKeys[normalizedName] || undefined;
      const reqPayload = {
        name: normalizedName,
        filePath: publishPath,
        encryptionKeyHex: existingKey,
        isPublic,
        title: config.title || undefined,
        autoMine: true,
      };
      if (existing) {
        registeredResult = await httpJsonRequest(config.api, 'POST', '/update-name', reqPayload, 60000);
      } else {
        registeredResult = await httpJsonRequest(config.api, 'POST', '/publish', reqPayload, 60000);
      }
    } finally {
      if (tempSubdir) {
        fs.rmSync(tempSubdir, { recursive: true, force: true });
      }
    }

    if (registeredResult && registeredResult.encryptionKey) {
      saveProfileKey(realDir, normalizedName, registeredResult.encryptionKey);
      profileKeys[normalizedName] = registeredResult.encryptionKey.toLowerCase();
    }
    namesRegistry = await httpJsonRequest(config.api, 'GET', '/names', null, 3000);
    const updatedStatus = await httpJsonRequest(config.api, 'GET', '/status', null, 3000);
    balance = updatedStatus.balance;
    chainHeight = updatedStatus.chainHeight;
  }

  const ownedDomains = [];
  for (const [domain, rec] of Object.entries(namesRegistry)) {
    if (rec && rec.owner === wallet.address) {
      const k = profileKeys[domain] || null;
      const localUrl = rec.isPublic
        ? `http://127.0.0.1:${apiPort}/ver/${domain}`
        : (k ? `http://127.0.0.1:${apiPort}/ver/${domain}?key=${k}` : null);
      ownedDomains.push({
        name: domain,
        isPublic: Boolean(rec.isPublic),
        title: rec.title || null,
        contentHash: rec.contentHash,
        blockIndex: rec.blockIndex,
        localUrl,
      });
    }
  }

  if (config.jsonOutput) {
    console.log(JSON.stringify({
      publicKey: wallet.publicKey,
      address: wallet.address,
      nodeId,
      nodeOnline,
      balance,
      chainHeight,
      directoryUrl: `http://127.0.0.1:${apiPort}/`,
      ownedDomains,
      registered: registeredResult,
    }, null, 2));
    return;
  }

  console.log('\n============================================================');
  console.log('              IDENTIDAD PUBLICA Y ENLACES .CHAIN');
  console.log('============================================================');
  console.log(`CLAVE PUBLICA:    ${wallet.publicKey}`);
  console.log(`DIRECCION WALLET: ${wallet.address}`);
  console.log(`NODE ID:          ${nodeId}`);
  console.log(`NODO LOCAL:       ${nodeOnline ? `EN LINEA (${config.api})` : 'APAGADO (lectura local)'}`);
  console.log(`DIRECTORIO WEB:   http://127.0.0.1:${apiPort}/`);
  if (balance !== null) {
    console.log(`SALDO / ALTURA:   ${formatCoins(balance)} tokens | bloque #${chainHeight}`);
  }
  console.log('------------------------------------------------------------');
  if (ownedDomains.length === 0) {
    console.log('ENLACE(S) .CHAIN PROPIOS: (ninguno todavia)');
    console.log('  Tip: ejecuta "chain-publica mi-web.chain" o "chain-publica mi-web.chain --file mi-pagina.html"');
  } else {
    console.log('ENLACE(S) .CHAIN PROPIOS:');
    for (const d of ownedDomains) {
      const tag = d.isPublic ? '[PUBLICA]' : '[PRIVADA]';
      console.log(`  - ${d.name} ${tag} -> ${d.contentHash.slice(0, 16)}... (bloque #${d.blockIndex})`);
      if (d.localUrl) {
        console.log(`    Ver local: ${d.localUrl}`);
      }
    }
    console.log('  NOTA: Las paginas publicas se ven en el directorio de todos los nodos sin ?key=.');
  }
  if (registeredResult) {
    console.log('------------------------------------------------------------');
    if (registeredResult.queued) {
      console.log(`EN COLA (mempool): ${registeredResult.name} | proximo bloque en ${formatDurationMs(registeredResult.nextBlockInMs)}`);
    } else {
      console.log(`PUBLICADO/ACTUALIZADO: ${registeredResult.name} (bloque #${registeredResult.blockIndex}, gas=${registeredResult.gas}, fee=${formatCoins(registeredResult.fee)})`);
    }
  }
  console.log('============================================================\n');
}

function formatMiningStatus(st) {
  const stateLabel = st.active ? (st.miningNow ? 'MINANDO' : 'ACTIVO (espera)') : 'DETENIDO';
  const reward = st.rewardPerBlock !== undefined ? formatCoins(st.rewardPerBlock) : '2';
  const intervalLabel = formatIntervalMinutes(st.blockIntervalMs !== undefined ? st.blockIntervalMs : DEFAULT_BLOCK_INTERVAL_MS);
  const nextLabel = formatDurationMs(st.nextBlockInMs || 0);
  return [
    `Estado: ${stateLabel}`,
    `Bloque: #${st.chainHeight}`,
    `Minados sesion: ${st.blocksMined || 0}`,
    `Saldo: ${formatCoins(st.balance)}`,
    `Recompensa: ${reward} tokens/bloque`,
    `Intervalo minimo: ${intervalLabel}`,
    `Proximo bloque en: ${nextLabel}`,
    `Tasa: ${st.lastHashrateHps || 0} H/s`,
    `Peers: ${st.peerCount || 0}`,
  ].join(' | ');
}

async function runMinarCommand(config) {
  if (config.stopMining) {
    const res = await httpJsonRequest(config.api, 'POST', '/mining/stop', {});
    if (config.jsonOutput) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`[MINAR] Minado continuo detenido. ${formatMiningStatus(res)}`);
    }
    return;
  }

  if (config.statusOnly) {
    const res = await httpJsonRequest(config.api, 'GET', '/mining/status');
    if (config.jsonOutput) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`[MINAR] ${formatMiningStatus(res)}`);
    }
    return;
  }

  if (config.standalone) {
    const realDir = ensureSafeDataDir(config.dataDir);
    const wallet = loadOrCreateWallet(realDir);
    const blockchain = loadOrCreateBlockchain(config, realDir);
    let stopped = false;

    const onSignal = () => {
      if (stopped) return;
      stopped = true;
      if (!config.jsonOutput) {
        console.log('\n[MINAR] Deteniendo minado standalone...');
      }
    };
    process.once('SIGINT', onSignal);
    process.once('SIGTERM', onSignal);

    if (!config.jsonOutput) {
      console.log(
        `[MINAR] Modo standalone | wallet=${wallet.address} | dificultad=${blockchain.difficulty} | recompensa=${formatCoins(blockchain.miningReward)} tokens/bloque | intervalo=${formatIntervalMinutes(blockchain.minBlockIntervalMs)}`
      );
    }
    let minedCount = 0;
    while (!stopped) {
      const waitMs = blockchain.getMsUntilNextBlock();
      if (waitMs > 0) {
        if (!config.jsonOutput) {
          console.log(`[MINAR] Proximo bloque permitido en ${formatDurationMs(waitMs)}...`);
        }
        await new Promise((r) => {
          const t = setTimeout(r, Math.min(waitMs, 1000));
          t.unref();
        });
        continue;
      }

      const res = await blockchain.minePendingTransactionsAsync(wallet.address, {
        yieldEvery: 2000,
        shouldStop: () => stopped,
      });
      if (res.cancelled || stopped) break;
      if (res.tooSoon) {
        await new Promise((r) => {
          const t = setTimeout(r, Math.min(res.nextBlockInMs || 1000, 1000));
          t.unref();
        });
        continue;
      }
      if (res.mined && res.block) {
        saveBlockchain(realDir, blockchain);
        minedCount += 1;
        const hps = res.durationMs > 0 ? Math.round((res.hashesTried || 0) / (res.durationMs / 1000)) : 0;
        const rewardTx = res.block.transactions.find((t) => t.type === TX_TYPES.REWARD && t.to === wallet.address);
        const rewardAmt = rewardTx ? rewardTx.amount : 0;
        if (config.jsonOutput) {
          console.log(JSON.stringify({
            index: res.block.index,
            hash: res.block.hash,
            reward: rewardAmt,
            hashesTried: res.hashesTried,
            durationMs: res.durationMs,
            hashrateHps: hps,
            balance: blockchain.getBalance(wallet.address),
          }));
        } else {
          console.log(
            `[MINAR] Bloque #${res.block.index} minado | hash=${res.block.hash.slice(0, 16)}... | +${formatCoins(rewardAmt)} tokens | ${hps} H/s | saldo=${formatCoins(blockchain.getBalance(wallet.address))}`
          );
        }
        if (config.once) break;
      }
      if (!stopped && !config.once) {
        await new Promise((r) => {
          const t = setTimeout(r, config.mineIntervalMs);
          t.unref();
        });
      }
    }
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    if (!config.jsonOutput) {
      console.log(`[MINAR] Sesion finalizada (bloques minados: ${minedCount}).`);
    }
    return;
  }

  const startPayload = config.mineIntervalExplicit ? { intervalMs: config.mineIntervalMs } : {};
  let initial;
  try {
    initial = await httpJsonRequest(config.api, 'POST', '/mining/start', startPayload);
  } catch (err) {
    throw new Error(
      `No se pudo contactar al nodo local en ${config.api} (${err.message}). Inicia "chain-nodo" primero o usa "--standalone".`
    );
  }

  if (config.jsonOutput) {
    console.log(JSON.stringify(initial, null, 2));
    return;
  }

  console.log('[MINAR] Minado continuo iniciado en el nodo local. Pulsa Ctrl+C para salir de esta vista.');
  console.log(`[MINAR] ${formatMiningStatus(initial)}`);

  await new Promise((resolve) => {
    let closed = false;
    const poll = setInterval(async () => {
      if (closed) return;
      try {
        const st = await httpJsonRequest(config.api, 'GET', '/mining/status', null, 3000);
        console.log(`[MINAR] ${formatMiningStatus(st)}`);
      } catch (err) {
        console.warn(`[MINAR] No se pudo consultar el nodo: ${err.message}`);
      }
    }, 1000);

    const onExit = async () => {
      if (closed) return;
      closed = true;
      clearInterval(poll);
      if (config.stopOnExit) {
        try {
          await httpJsonRequest(config.api, 'POST', '/mining/stop', {}, 2000);
          console.log('\n[MINAR] Minado detenido en el nodo.');
        } catch (_err) {
          console.log('\n[MINAR] Saliendo...');
        }
      } else {
        console.log('\n[MINAR] Deteniendo vista (el nodo sigue minando). Usa "chain-minar --stop" para detenerlo.');
      }
      resolve();
    };

    process.once('SIGINT', onExit);
    process.once('SIGTERM', onExit);
  });
}

function writePidFile(dataDir) {
  const realDir = ensureSafeDataDir(dataDir);
  const pidPath = path.join(realDir, 'node.pid');
  assertNoSymlinkPath(pidPath, realDir);
  fs.writeFileSync(pidPath, String(process.pid), 'utf8');
  return pidPath;
}

function removePidFileIfOwned(dataDir) {
  try {
    const realDir = ensureSafeDataDir(dataDir);
    const pidPath = path.join(realDir, 'node.pid');
    assertNoSymlinkPath(pidPath, realDir);
    if (!fs.existsSync(pidPath)) return;
    const raw = fs.readFileSync(pidPath, 'utf8').trim();
    if (raw === String(process.pid)) {
      fs.unlinkSync(pidPath);
    }
  } catch (_err) {
    // Ignore cleanup errors
  }
}

function resolveServiceCmd(config) {
  if (config && config.serviceCmd) {
    const resolved = path.resolve(config.serviceCmd);
    return fs.existsSync(resolved) ? resolved : null;
  }
  const candidate = path.resolve(
    __dirname,
    '..',
    'bin',
    process.platform === 'win32' ? 'chain-servicio.cmd' : 'chain-servicio'
  );
  return fs.existsSync(candidate) ? candidate : null;
}

function invokeServiceCmd(serviceCmd, action, { json = false } = {}) {
  const allowedActions = new Set(['enable', 'disable', 'start', 'stop', 'status']);
  if (!allowedActions.has(action)) {
    throw new Error(`Accion de servicio no permitida: ${action}`);
  }
  const lower = serviceCmd.toLowerCase();
  const opts = { encoding: 'utf8', timeout: 15000 };

  if (lower.endsWith('.ps1')) {
    const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', serviceCmd, action];
    if (json) args.push('-Json');
    return execFileSync('powershell.exe', args, opts);
  }
  if (lower.endsWith('.js')) {
    const args = [serviceCmd, action];
    if (json) args.push('--json');
    return execFileSync(process.execPath, args, opts);
  }
  if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(serviceCmd)) {
    const siblingPs1 = path.join(path.dirname(serviceCmd), 'service-ctl.ps1');
    if (path.basename(serviceCmd).toLowerCase() === 'chain-servicio.cmd' && fs.existsSync(siblingPs1)) {
      const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', siblingPs1, action];
      if (json) args.push('-Json');
      return execFileSync('powershell.exe', args, opts);
    }
    const args = ['/d', '/s', '/c', serviceCmd, action];
    if (json) args.push('-Json');
    return execFileSync(process.env.ComSpec || 'cmd.exe', args, opts);
  }
  const args = [action];
  if (json) args.push('--json');
  return execFileSync(serviceCmd, args, opts);
}

function detectAutostartEnabled(config) {
  const serviceCmd = resolveServiceCmd(config);
  if (serviceCmd) {
    try {
      const raw = invokeServiceCmd(serviceCmd, 'status', { json: true }).trim();
      const parsed = JSON.parse(raw);
      return Boolean(parsed.startupEnabled || parsed.enabled);
    } catch (_err) {
      // Fall through to path check
    }
  }
  if (process.platform === 'win32') {
    const startupVbs = path.join(
      process.env.APPDATA || '',
      'Microsoft',
      'Windows',
      'Start Menu',
      'Programs',
      'Startup',
      'mi-chain-nodo.vbs'
    );
    return fs.existsSync(startupVbs);
  }
  if (process.platform === 'darwin') {
    return fs.existsSync(path.join(os.homedir(), 'Library', 'LaunchAgents', 'com.mi-chain.node.plist'));
  }
  return fs.existsSync(path.join(os.homedir(), '.config', 'systemd', 'user', 'mi-chain.service'));
}

function createLineReader() {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: Boolean(process.stdin.isTTY),
  });
  const queue = [];
  const waiters = [];
  let closed = false;

  rl.on('line', (line) => {
    if (waiters.length > 0) {
      waiters.shift()(line);
    } else {
      queue.push(line);
    }
  });
  rl.on('close', () => {
    closed = true;
    while (waiters.length > 0) {
      waiters.shift()(null);
    }
  });

  return {
    ask(promptText) {
      if (queue.length > 0) {
        process.stdout.write(promptText);
        return Promise.resolve(queue.shift());
      }
      if (closed) {
        return Promise.resolve(null);
      }
      process.stdout.write(promptText);
      return new Promise((resolve) => waiters.push(resolve));
    },
    close() {
      rl.close();
    },
  };
}

async function runMenuMode(config) {
  const reader = createLineReader();
  try {
    while (true) {
      let nodeOnline = false;
      let status = null;
      let mining = null;
      let localHeight = null;
      let localBalance = null;
      const apiPort = config.apiPort > 0 ? config.apiPort : 4001;

      try {
        status = await httpJsonRequest(config.api, 'GET', '/status', null, 1200);
        mining = await httpJsonRequest(config.api, 'GET', '/mining/status', null, 1200);
        nodeOnline = true;
      } catch (_err) {
        try {
          const wallet = loadOrCreateWallet(config.dataDir);
          const localChain = loadOrCreateBlockchain(config, config.dataDir, { warn() {} });
          localHeight = localChain.getLatestBlock().index;
          localBalance = localChain.getBalance(wallet.address);
        } catch (_err2) {
          // Ignore unreadable local chain
        }
      }

      const autostart = detectAutostartEnabled(config);

      console.log('\n============================================================');
      console.log('                 MI-CHAIN - MENU PRINCIPAL');
      console.log('============================================================');
      if (nodeOnline && status) {
        const mineriaTxt = mining && mining.active ? 'ACTIVA' : 'DETENIDA';
        const modeTxt = status.effectiveMode ? `${status.profile || 'pc'}/${status.effectiveMode}` : 'pc/full';
        console.log(`Nodo:   ACTIVO (Portal http://127.0.0.1:${status.apiPort}/ | modo=${modeTxt})`);
        console.log(`Estado: peers=${(status.peers || []).length} | altura=#${status.chainHeight} (cabeceras=#${status.headersHeight ?? status.chainHeight}) | saldo=${formatCoins(status.balance)} | mineria=${mineriaTxt}`);
        console.log(`Reglas: ${formatCoins(status.rewardPerBlock)} tokens/bloque | intervalo ${formatIntervalMinutes(status.blockIntervalMs)} | proximo en ${formatDurationMs(status.nextBlockInMs)}`);
      } else {
        const extra = localHeight !== null ? ` | local altura=#${localHeight} | saldo=${formatCoins(localBalance)}` : '';
        console.log(`Nodo:   DETENIDO${extra}`);
      }
      console.log(`Servicio al encender: ${autostart ? 'ACTIVO' : 'INACTIVO'}`);
      console.log('------------------------------------------------------------');
      console.log('  1 - Ver clave privada (secreta, solo local)');
      console.log('  2 - Ver clave publica / publicar pagina .chain');
      console.log('  3 - Proceso de minado');
      console.log('  4 - Servicio en segundo plano / inicio automatico');
      console.log(`  5 - Ver directorio web local (http://127.0.0.1:${nodeOnline && status ? status.apiPort : apiPort}/)`);
      console.log('  6 - Modo hibrido, enlace --join y buzon relay');
      console.log('  0 - Salir');
      console.log('============================================================');

      const choiceRaw = await reader.ask('Elige una opcion [0-6]: ');
      if (choiceRaw === null) {
        console.log('\nSaliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
        break;
      }
      const choice = choiceRaw.trim();

      if (choice === '0') {
        console.log('Saliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
        break;
      }

      if (choice === '1') {
        await runPrivadaCommand({ ...config, jsonOutput: false });
        continue;
      }

      if (choice === '2') {
        await runPublicaCommand({ ...config, name: null, jsonOutput: false });
        const domainRaw = await reader.ask('Escribe un nombre (ej. mi-web.chain) para crear/actualizar pagina publica o Enter para volver: ');
        if (domainRaw === null) {
          console.log('\nSaliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
          break;
        }
        const domain = domainRaw.trim();
        if (domain) {
          try {
            await runPublicaCommand({ ...config, name: domain, isPrivateFlag: false, jsonOutput: false });
          } catch (err) {
            console.error(`[ERROR] ${err.message}`);
          }
        }
        continue;
      }

      if (choice === '3') {
        if (nodeOnline && mining) {
          console.log(`\n[MINAR] ${formatMiningStatus(mining)}`);
          const subRaw = await reader.ask('[v] Ver en vivo | [i] Iniciar mineria | [d] Detener mineria | [Enter] Volver: ');
          if (subRaw === null) {
            console.log('\nSaliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
            break;
          }
          const sub = subRaw.trim().toLowerCase();
          try {
            if (sub === 'i') {
              const res = await httpJsonRequest(config.api, 'POST', '/mining/start', config.mineIntervalExplicit ? { intervalMs: config.mineIntervalMs } : {});
              console.log(`[MINAR] Mineria iniciada. ${formatMiningStatus(res)}`);
            } else if (sub === 'd') {
              const res = await httpJsonRequest(config.api, 'POST', '/mining/stop', {});
              console.log(`[MINAR] Mineria detenida. ${formatMiningStatus(res)}`);
            } else if (sub === 'v') {
              if (process.stdin.isTTY) {
                await runMinarCommand({ ...config, statusOnly: false, stopMining: false, standalone: false, jsonOutput: false });
              } else {
                const res = await httpJsonRequest(config.api, 'GET', '/mining/status');
                console.log(`[MINAR] ${formatMiningStatus(res)}`);
              }
            }
          } catch (err) {
            console.error(`[ERROR] ${err.message}`);
          }
        } else {
          const subRaw = await reader.ask('El nodo esta detenido. ¿Minar 1 bloque en modo standalone? [s/Enter]: ');
          if (subRaw === null) {
            console.log('\nSaliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
            break;
          }
          if (subRaw.trim().toLowerCase() === 's') {
            try {
              await runMinarCommand({ ...config, standalone: true, once: true, jsonOutput: false });
            } catch (err) {
              console.error(`[ERROR] ${err.message}`);
            }
          }
        }
        continue;
      }

      if (choice === '4') {
        const serviceCmd = resolveServiceCmd(config);
        if (!serviceCmd) {
          console.log('\n[SERVICIO] chain-servicio no esta instalado en este entorno.');
          console.log('           Ejecuta install.ps1 (Windows) o install.sh (Linux/macOS) para habilitarlo.');
          await reader.ask('Pulsa Enter para volver: ');
          continue;
        }
        try {
          console.log('\n' + invokeServiceCmd(serviceCmd, 'status').trim());
        } catch (err) {
          console.error(`[ERROR] ${err.message}`);
        }
        const subRaw = await reader.ask(
          '[a] Activar al iniciar PC | [d] Desactivar | [i] Iniciar en segundo plano | [p] Detener nodo | [e] Ver estado | [Enter] Volver: '
        );
        if (subRaw === null) {
          console.log('\nSaliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
          break;
        }
        const sub = subRaw.trim().toLowerCase();
        const actionMap = { a: 'enable', d: 'disable', i: 'start', p: 'stop', e: 'status' };
        if (actionMap[sub]) {
          try {
            const out = invokeServiceCmd(serviceCmd, actionMap[sub]).trim();
            if (out) console.log('\n' + out);
          } catch (err) {
            console.error(`[ERROR] ${err.message}`);
          }
        }
        continue;
      }

      if (choice === '5') {
        const activePort = nodeOnline && status ? status.apiPort : apiPort;
        console.log(`\nPortal local: http://127.0.0.1:${activePort}/`);
        let registry = {};
        if (nodeOnline) {
          try {
            registry = await httpJsonRequest(config.api, 'GET', '/names', null, 1500);
          } catch (_err) {
            registry = {};
          }
        } else {
          try {
            const localChain = loadOrCreateBlockchain(config, config.dataDir, { warn() {} });
            registry = getEnrichedNameRegistry(localChain);
          } catch (_err) {
            registry = {};
          }
        }
        const pubPages = Object.values(registry).filter((d) => d && d.isPublic);
        if (pubPages.length === 0) {
          console.log('No hay paginas .chain publicas registradas todavia.');
        } else {
          console.log('Paginas .chain publicas:');
          for (const d of pubPages) {
            console.log(`  - ${d.name}${d.title ? ` (${d.title})` : ''} -> http://127.0.0.1:${activePort}/ver/${d.name}`);
          }
        }
        continue;
      }

      if (choice === '6') {
        if (!nodeOnline) {
          console.log('\n[HIBRIDO] El nodo local esta detenido. Inicia el nodo para consultar /mode, /connect-info y /relay/mailbox.');
          continue;
        }
        try {
          const [modeInfo, connInfo, mailbox] = await Promise.all([
            httpJsonRequest(config.api, 'GET', '/mode', null, 1500),
            httpJsonRequest(config.api, 'GET', '/connect-info', null, 1500),
            httpJsonRequest(config.api, 'GET', '/relay/mailbox?poll=true', null, 2000),
          ]);
          console.log('\n--- MODO HIBRIDO Y CONEXION ---');
          console.log(`Perfil:         ${modeInfo.profile} | configurado=${modeInfo.configuredMode} | efectivo=${modeInfo.effectiveMode} (${modeInfo.reason})`);
          console.log(`Energia / Red:  charging=${modeInfo.charging} | network=${modeInfo.networkType}`);
          console.log(`Relay capaz:    ${connInfo.relayCapable ? 'SI (puente PC/Wi-Fi)' : 'NO'}`);
          if (connInfo.endpoint) {
            console.log(`Endpoint P2P:   ${connInfo.endpoint}`);
            console.log(`Enlace --join:  ${connInfo.connectString}`);
          } else if (connInfo.hint) {
            console.log(`Conexion:       ${connInfo.hint}`);
          }
          const msgs = Array.isArray(mailbox.messages) ? mailbox.messages : [];
          console.log(`Buzon relay:    ${msgs.length} mensaje(s) recibido(s)`);
          const subRaw = await reader.ask('[m] Cambiar modo (auto/light/full) | [c] Conectar peer (--join/ws) | [Enter] Volver: ');
          if (subRaw === null) {
            console.log('\nSaliendo del menu. Si el nodo esta activo, sigue trabajando en segundo plano.');
            break;
          }
          const sub = subRaw.trim().toLowerCase();
          if (sub === 'm') {
            const nextMode = await reader.ask('Modo [auto/light/full]: ');
            if (nextMode && nextMode.trim()) {
              const updated = await httpJsonRequest(config.api, 'POST', '/mode', { mode: nextMode.trim().toLowerCase() });
              console.log(`[HIBRIDO] Actualizado: efectivo=${updated.effectiveMode} (${updated.reason})`);
            }
          } else if (sub === 'c') {
            const target = await reader.ask('Destino (ws://... o chain://...): ');
            if (target && target.trim()) {
              const res = await httpJsonRequest(config.api, 'POST', '/peers/connect', { target: target.trim() });
              console.log(`[P2P] Conectado: ${JSON.stringify(res.peers)}`);
            }
          }
        } catch (err) {
          console.error(`[ERROR] ${err.message}`);
        }
        continue;
      }

      console.log('Opcion no valida. Escribe 1, 2, 3, 4, 5, 6 o 0.');
    }
  } finally {
    reader.close();
  }
}

async function runClientMode(config) {
  if (config.mode === 'menu') {
    await runMenuMode(config);
    return;
  }
  if (config.mode === 'privada') {
    await runPrivadaCommand(config);
    return;
  }
  if (config.mode === 'publica') {
    await runPublicaCommand(config);
    return;
  }
  if (config.mode === 'minar') {
    await runMinarCommand(config);
    return;
  }

  let result;
  switch (config.mode) {
    case 'status':
      result = await httpJsonRequest(config.api, 'GET', '/status');
      break;
    case 'peers':
      result = await httpJsonRequest(config.api, 'GET', '/peers');
      break;
    case 'mine':
      result = await httpJsonRequest(config.api, 'POST', '/mine', {});
      break;
    case 'transfer':
      if (!config.to || !Number.isFinite(config.amount)) {
        throw new Error('Mode "transfer" requires --to <address> and --amount <number>');
      }
      result = await httpJsonRequest(config.api, 'POST', '/transfer', {
        to: config.to,
        amount: config.amount,
        autoMine: config.autoMine,
      });
      break;
    case 'publish':
      if (!config.file || !config.name) {
        throw new Error('Mode "publish" requires --file <path> and --name <virtual-domain>');
      }
      result = await httpJsonRequest(config.api, 'POST', '/publish', {
        filePath: path.resolve(config.file),
        name: config.name,
        title: config.title || undefined,
        isPublic: !config.isPrivateFlag && Boolean(config.title),
        encryptionKeyHex: config.key || undefined,
        autoMine: config.autoMine,
      });
      break;
    case 'update':
      if (!config.name || (!config.file && !config.contentHash)) {
        throw new Error('Mode "update" requires --name <virtual-domain> and either --file <path> or --content-hash <hash>');
      }
      result = await httpJsonRequest(config.api, 'POST', '/update-name', {
        name: config.name,
        filePath: config.file ? path.resolve(config.file) : undefined,
        contentHash: config.contentHash || undefined,
        title: config.title || undefined,
        isPublic: !config.isPrivateFlag && Boolean(config.title),
        encryptionKeyHex: config.key || undefined,
        autoMine: config.autoMine,
      });
      break;
    case 'fetch':
      if (!config.name || !config.key || !config.out) {
        throw new Error('Mode "fetch" requires --name <virtual-domain> --key <hex-key> --out <output-path>');
      }
      result = await httpJsonRequest(config.api, 'POST', '/fetch', {
        name: config.name,
        encryptionKey: config.key,
        outputPath: path.resolve(config.out),
        timeoutMs: config.timeoutMs,
      });
      break;
    default:
      throw new Error(`Unsupported mode: ${config.mode}`);
  }
  console.log(JSON.stringify(result, null, 2));
}

async function waitFor(predicate, timeoutMs = 10000, label = 'condition') {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`Timeout (${timeoutMs}ms) waiting for ${label}`);
}

function assertDemo(cond, message) {
  if (!cond) {
    throw new Error(`DEMO ASSERTION FAILED: ${message}`);
  }
}

async function runDemo(config) {
  const baseDataDir = config.dataDir && !config.dataDir.endsWith(`node-${config.port}`)
    ? config.dataDir
    : path.resolve(process.cwd(), 'data');
  const dir1 = path.join(baseDataDir, 'demo-node-1');
  const dir2 = path.join(baseDataDir, 'demo-node-2');

  fs.rmSync(dir1, { recursive: true, force: true });
  fs.rmSync(dir2, { recursive: true, force: true });
  fs.mkdirSync(dir1, { recursive: true });
  fs.mkdirSync(dir2, { recursive: true });

  const port1 = config.port;
  const port2 = config.port === 0 ? 0 : config.port + 1;

  // Demo uses blockIntervalMs: 0 solely so it finishes rapidly; production default is 20 min / 2 tokens
  const node1 = createNodeRuntime({
    host: config.host,
    port: port1,
    dataDir: dir1,
    difficulty: config.difficulty,
    chunkSize: config.chunkSize,
    maxBlockSize: config.maxBlockSize,
    blockIntervalMs: 0,
    networkId: config.networkId,
    localMode: true,
    region: 'eu-west',
    latencyMs: 0,
    pingIntervalMs: 1000,
  });

  const node2 = createNodeRuntime({
    host: config.host,
    port: port2,
    dataDir: dir2,
    difficulty: config.difficulty,
    chunkSize: config.chunkSize,
    maxBlockSize: config.maxBlockSize,
    blockIntervalMs: 0,
    networkId: config.networkId,
    localMode: true,
    region: 'us-east',
    latencyMs: 15,
    pingIntervalMs: 1000,
  });

  let node2Api = null;

  try {
    console.log('\n=== DEMO END-TO-END: BLOCKCHAIN P2P ZERO-TRUST + PAGINAS .CHAIN ===');
    console.log('(Reglas de produccion: 2 tokens/bloque cada 20 min; esta demo usa blockIntervalMs=0 para terminar rapido.)\n');

    console.log('[1/9] Iniciando Nodo 1 y Nodo 2 con identidad ECDSA y handshake firmado (RFC 6455)...');
    await node1.p2p.start();
    await node2.p2p.start();
    const peerInfo = await node2.p2p.connectToPeer(`ws://${config.host}:${node1.p2p.port}`);
    assertDemo(peerInfo && peerInfo.handshaked, 'Handshake P2P no se completo');
    await waitFor(
      () =>
        node1.p2p.getPeers().some((p) => p.rttMs !== null) &&
        node2.p2p.getKnownPeers().some((p) => p.nodeId === node1.p2p.nodeId),
      5000,
      'medicion RTT y PEER_EXCHANGE'
    );
    const n1Peer = node1.p2p.getPeersByLatency()[0];
    console.log(`      Nodo 1 (${node1.p2p.region}) nodeId=${node1.p2p.nodeId} | wallet=${node1.wallet.address}`);
    console.log(`      Nodo 2 (${node2.p2p.region}) nodeId=${node2.p2p.nodeId} | wallet=${node2.wallet.address}`);
    console.log(`      Handshake ECDSA completado | RTT medido desde Nodo 1: ${n1Peer.rttMs.toFixed(2)} ms | PEER_EXCHANGE ok.\n`);

    console.log('[2/9] Creando archivo de ejemplo (~150 KB, > 2 chunks de 64 KB) y probando deduplicacion...');
    const sampleFile = path.join(dir1, 'documento-secreto-v1.txt');
    const lineBlock = 'BLOQUE-CONFIDENCIAL-DE-PRUEBA-P2P-BLOCKCHAIN-AES-256-GCM-0123456789ABCDEF\n';
    const header1 = 'VERSION=1 | TITULO=Expediente Secreto Distribuido\n';
    const payloadV1 = Buffer.from(header1 + lineBlock.repeat(2080), 'utf8');
    fs.writeFileSync(sampleFile, payloadV1);

    const encKey = generateEncryptionKey();
    const encKeyHex = encKey.toString('hex');
    const store1 = node1.storage.storeFile(sampleFile, encKey);
    const firstChunkMeta = store1.manifest.chunks[0];
    const firstChunkBuf = node1.storage.getChunk(firstChunkMeta.hash);
    const dedupCheck = node1.storage.saveChunk(firstChunkMeta.hash, firstChunkBuf);
    const store1SecondEncrypt = node1.storage.storeFile(sampleFile, encKey);
    assertDemo(store1.manifest.chunks.length > 2, 'El archivo debe fragmentarse en mas de 2 chunks');
    assertDemo(dedupCheck.deduplicated === true && dedupCheck.stored === false, 'saveChunk debe deduplicar un chunk identico existente');
    console.log(`      Archivo v1: ${payloadV1.length} bytes | chunks: ${store1.manifest.chunks.length}`);
    console.log(`      Re-entrega chunk ${firstChunkMeta.hash.slice(0, 12)}...: deduplicated=${dedupCheck.deduplicated}, stored=${dedupCheck.stored}`);
    console.log(`      2do cifrado (nuevo IV aleatorio AES-GCM): contentHash distinto=${store1SecondEncrypt.contentHash !== store1.contentHash}\n`);

    console.log('[3/9] Cifrado local AES-256-GCM verificado antes de salir de Nodo 1...');
    assertDemo(!JSON.stringify(store1.manifest).includes(encKeyHex), 'La clave NO debe estar en el manifest!');
    console.log(`      Algoritmo: ${store1.manifest.algorithm} | contentHash: ${store1.contentHash}\n`);

    console.log(`[4/9] Nodo 1 mina bloque #1 (PoW dificultad=${config.difficulty}, recompensa=${formatCoins(node1.blockchain.miningReward)} tokens)...`);
    const rewardBlock = node1.blockchain.minePendingTransactions(node1.wallet.address);
    node1.p2p.broadcastBlock(rewardBlock);
    node1.saveChain();
    await waitFor(
      () => node2.blockchain.getLatestBlock().index === rewardBlock.index,
      10000,
      'sincronizacion del bloque recompensa en Nodo 2'
    );
    console.log(`      Bloque #${rewardBlock.index} minado | saldo Nodo 1: ${formatCoins(node1.blockchain.getBalance(node1.wallet.address))} tokens\n`);

    const domain = 'documento-secreto.chain';
    const pubDomain = 'portal-red.chain';
    console.log(`[5/9] Registrando dominio privado '${domain}' y pagina publica '${pubDomain}'...`);
    broadcastStoredContent(node1.p2p, node1.storage, store1.contentHash, store1.manifest);
    const regTx = node1.blockchain.createTransaction(
      {
        type: TX_TYPES.REGISTER_NAME,
        from: node1.wallet.address,
        name: domain,
        contentHash: store1.contentHash,
        data: {
          fileName: store1.manifest.fileName,
          originalSize: store1.manifest.originalSize,
          encryptedSize: store1.manifest.encryptedSize,
          chunkCount: store1.manifest.chunks.length,
        },
        nonce: getNextNonce(node1.blockchain, node1.wallet.address),
      },
      node1.wallet
    );
    node1.blockchain.addTransaction(regTx);

    const htmlPath = path.join(dir1, 'portal-red.html');
    const htmlContent = '<!DOCTYPE html><html><body><h1>Hola desde portal-red.chain</h1></body></html>';
    fs.writeFileSync(htmlPath, htmlContent, 'utf8');
    const pubKey = generateEncryptionKey();
    const pubKeyHex = pubKey.toString('hex');
    const pubStore = node1.storage.storeFile(htmlPath, pubKey);
    broadcastStoredContent(node1.p2p, node1.storage, pubStore.contentHash, pubStore.manifest);
    const pubTx = node1.blockchain.createTransaction(
      {
        type: TX_TYPES.REGISTER_NAME,
        from: node1.wallet.address,
        name: pubDomain,
        contentHash: pubStore.contentHash,
        data: {
          isPublic: true,
          publicReadKey: pubKeyHex,
          title: 'Portal Publico de Red',
          fileName: pubStore.manifest.fileName,
          originalSize: pubStore.manifest.originalSize,
          encryptedSize: pubStore.manifest.encryptedSize,
          chunkCount: pubStore.manifest.chunks.length,
        },
        nonce: getNextNonce(node1.blockchain, node1.wallet.address),
      },
      node1.wallet
    );
    node1.blockchain.addTransaction(pubTx);

    const regBlock = node1.blockchain.minePendingTransactions(node1.wallet.address);
    node1.p2p.broadcastBlock(regBlock);
    node1.saveChain();
    await waitFor(
      () => node2.blockchain.getLatestBlock().index === regBlock.index,
      20000,
      'sincronizacion de REGISTER_NAME en Nodo 2'
    );
    await node2.p2p.syncContent(store1.contentHash, { timeoutMs: 10000 });
    await node2.p2p.syncContent(pubStore.contentHash, { timeoutMs: 10000 });
    console.log(`      Privado: ${domain} (fee=${formatCoins(regTx.fee)}) | Publico: ${pubDomain} (fee=${formatCoins(pubTx.fee)})\n`);

    console.log('[6/9] Probando UPDATE_NAME (v2) y TRANSFER de 0.5 tokens Nodo 1 -> Nodo 2...');
    const sampleFileV2 = path.join(dir1, 'documento-secreto-v2.txt');
    const header2 = 'VERSION=2 | TITULO=Expediente Secreto Actualizado\n';
    const payloadV2 = Buffer.from(header2 + lineBlock.repeat(2080), 'utf8');
    fs.writeFileSync(sampleFileV2, payloadV2);
    const store2 = node1.storage.storeFile(sampleFileV2, encKey);
    broadcastStoredContent(node1.p2p, node1.storage, store2.contentHash, store2.manifest);

    const updTx = node1.blockchain.createTransaction(
      {
        type: TX_TYPES.UPDATE_NAME,
        from: node1.wallet.address,
        name: domain,
        contentHash: store2.contentHash,
        data: {
          fileName: store2.manifest.fileName,
          originalSize: store2.manifest.originalSize,
          encryptedSize: store2.manifest.encryptedSize,
          chunkCount: store2.manifest.chunks.length,
          revision: 2,
        },
        nonce: getNextNonce(node1.blockchain, node1.wallet.address),
      },
      node1.wallet
    );
    const transferAmount = 0.5;
    const xferTx = node1.blockchain.createTransaction(
      {
        type: TX_TYPES.TRANSFER,
        from: node1.wallet.address,
        to: node2.wallet.address,
        amount: transferAmount,
        nonce: getNextNonce(node1.blockchain, node1.wallet.address) + 1,
      },
      node1.wallet
    );
    node1.blockchain.addTransaction(updTx);
    node1.blockchain.addTransaction(xferTx);
    const txBlock = node1.blockchain.minePendingTransactions(node1.wallet.address);
    node1.p2p.broadcastBlock(txBlock);
    node1.saveChain();

    await waitFor(
      () => node2.blockchain.getLatestBlock().index === txBlock.index,
      20000,
      'sincronizacion de UPDATE_NAME y TRANSFER en Nodo 2'
    );
    console.log(`      UPDATE_NAME fee=${formatCoins(updTx.fee)} | TRANSFER ${formatCoins(transferAmount)} tokens (fee=${formatCoins(xferTx.fee)}) | saldo Nodo 2 = ${formatCoins(node2.blockchain.getBalance(node2.wallet.address))}\n`);

    console.log('[7/9] Verificando integridad de cadena, ausencia de IPs y portal publico sin ?key=...');
    assertDemo(node1.blockchain.isChainValid() === true, 'Cadena de Nodo 1 invalida');
    assertDemo(node2.blockchain.isChainValid() === true, 'Cadena de Nodo 2 invalida');
    assertDemo(node1.blockchain.getLatestBlock().hash === node2.blockchain.getLatestBlock().hash, 'Hash de punta no coincide');
    const resolved = node2.blockchain.resolveName(domain);
    assertDemo(resolved && resolved.contentHash === store2.contentHash, 'El dominio no resuelve al contentHash v2 en Nodo 2');
    assertDemo(!JSON.stringify(resolved).includes('127.0.0.1'), 'Se filtro una IP en el registro de nombres!');
    assertDemo(node2.blockchain.getBalance(node2.wallet.address) === transferAmount, 'Saldo de Nodo 2 incorrecto');

    const apiCfg2 = { apiPort: 0, dataDir: dir2 };
    node2Api = createApiServer({ config: apiCfg2, ...node2 });
    await new Promise((r) => node2Api.listen(0, '127.0.0.1', r));
    apiCfg2.apiPort = node2Api.address().port;
    const pubResp = await new Promise((resolve, reject) => {
      http.get({ hostname: '127.0.0.1', port: apiCfg2.apiPort, path: `/ver/${pubDomain}`, family: 4 }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8'), headers: res.headers }));
      }).on('error', reject);
    });
    assertDemo(pubResp.status === 200, 'La pagina publica debe abrir sin ?key=');
    assertDemo(pubResp.body === htmlContent, 'Contenido de pagina publica no coincide');
    assertDemo(Boolean(pubResp.headers['content-security-policy']), 'Falta CSP en visor publico');
    console.log(`      Ambos nodos validos en altura #${node2.blockchain.getLatestBlock().index} | /ver/${pubDomain} abierto sin ?key= OK.\n`);

    console.log('[8/9] Nodo 2 reconstruye y descifra documento privado en memoria...');
    const syncInfo = await node2.p2p.syncContent(resolved.contentHash, { timeoutMs: 10000 });
    assertDemo(syncInfo.verified === true, 'syncContent no verifico el contenido');
    const recMem = node2.storage.reconstructFile(resolved.contentHash, encKeyHex, null);
    assertDemo(recMem.buffer.equals(payloadV2), 'El archivo reconstruido no coincide byte a byte');
    let wrongKeyFailed = false;
    try {
      node2.storage.reconstructFile(resolved.contentHash, generateEncryptionKey().toString('hex'), null);
    } catch (_err) {
      wrongKeyFailed = true;
    }
    assertDemo(wrongKeyFailed, 'Descifrar con clave incorrecta debio fallar!');
    console.log(`      Descifrado privado verificado (${recMem.originalSize} bytes) | clave incorrecta rechazada.\n`);

    console.log('[9/9] Cerrando nodos limpiamente...');
    console.log('      Stats P2P Nodo 1:', JSON.stringify(node1.p2p.getStats()));
    console.log('      Stats P2P Nodo 2:', JSON.stringify(node2.p2p.getStats()));
    console.log('\n=== DEMO COMPLETADA CON EXITO ===\n');
  } finally {
    if (node2Api) await new Promise((r) => node2Api.close(() => r()));
    await node1.miningController.shutdown();
    await node2.miningController.shutdown();
    await node2.p2p.stop();
    await node1.p2p.stop();
  }
}

async function runNodeMode(config) {
  const runtime = createNodeRuntime(config);
  const {
    wallet,
    storage,
    blockchain,
    p2p,
    miningController,
    hybridModeController,
    saveChain,
    saveHeaders: persistHeaders,
    resolveDomainForServing: resolveDomain,
  } = runtime;

  p2p.on('peer:handshake', (peer) => {
    console.log(`[P2P] Handshake ECDSA completado con ${peer.nodeId} (region=${peer.region || 'n/a'}, mode=${peer.operationMode || 'full'})`);
  });
  p2p.on('peer:discovered', (peer) => {
    console.log(`[DISCOVERY] Peer descubierto via PEER_EXCHANGE: ${peer.nodeId} (region=${peer.region || 'n/a'})`);
  });
  p2p.on('chain:replaced', (evt) => {
    console.log(`[CHAIN] Cadena reemplazada (nueva altura=${evt.chainHeight}, longitud=${evt.length})`);
  });
  p2p.on('block:received', (evt) => {
    console.log(`[BLOCK] Nuevo bloque #${evt.block.index} recibido (${evt.block.hash.slice(0, 12)}...)`);
  });
  p2p.on('headers:synced', (evt) => {
    console.log(`[HEADERS] Cabeceras sincronizadas (altura=#${evt.headerHeight})`);
  });
  p2p.on('manifest:received', (evt) => {
    console.log(`[STORAGE] Manifest recibido ${evt.contentHash.slice(0, 12)}... (nuevo=${evt.isNew})`);
  });
  p2p.on('peer:rate_limited', (evt) => {
    console.warn(`[SECURITY] Peer limitado por tasa (${evt.nodeId || evt.peerId}, violaciones=${evt.violations}/${evt.maxViolations})`);
  });
  p2p.on('peer:security_blocked', (evt) => {
    console.warn(`[SECURITY] Mensaje bloqueado (${evt.reason}, peer=${evt.nodeId || evt.peerId})`);
  });
  hybridModeController.on('mode:changed', (evt) => {
    console.log(`[HYBRID] Modo cambiado ${evt.previousMode} -> ${evt.effectiveMode} (perfil=${evt.profile}, razon=${evt.reason})`);
  });

  await p2p.start();
  writePidFile(config.dataDir);
  const initialMode = hybridModeController.getStatus();

  let tlsProxy = null;
  let lanDiscovery = null;
  if (!config.gatewayOnly && config.lanDiscovery !== false && initialMode.profile === 'pc') {
    try {
      const tlsId = loadOrCreateTlsIdentity(config.dataDir, p2p.nodeId);
      const wantedTlsPort = Number.isInteger(config.tlsP2pPort) && config.tlsP2pPort > 0
        ? config.tlsP2pPort
        : (p2p.port > 0 && p2p.port < 65535 ? p2p.port + 1 : 0);
      try {
        tlsProxy = await startTlsWsProxy({
          listenHost: '0.0.0.0',
          listenPort: wantedTlsPort,
          targetHost: '127.0.0.1',
          targetPort: p2p.port,
          certPem: tlsId.certPem,
          keyPem: tlsId.keyPem,
        });
      } catch (_busy) {
        tlsProxy = await startTlsWsProxy({
          listenHost: '0.0.0.0',
          listenPort: 0,
          targetHost: '127.0.0.1',
          targetPort: p2p.port,
          certPem: tlsId.certPem,
          keyPem: tlsId.keyPem,
        });
      }
      lanDiscovery = new LanDiscoveryService({
        wallet,
        networkId: p2p.networkId,
        genesisHash: blockchain.chain[0].hash,
        difficulty: blockchain.difficulty,
        minBlockIntervalMs: blockchain.minBlockIntervalMs,
        tlsPort: tlsProxy.port,
        tlsCertSha256: tlsId.fingerprintSha256,
        getChainHeight: () => blockchain.getHeaderHeight(),
        getRelayEligible: () => Boolean(p2p.relayCapable && hybridModeController.getStatus().effectiveMode === 'full'),
      });
      await lanDiscovery.start();
      console.log(`[VPS-TLS] Proxy TLS cifrado P2P activo en wss://0.0.0.0:${tlsProxy.port} (cert SHA-256: ${tlsId.fingerprintSha256.slice(0, 16)}...)`);
      console.log(`[DISCOVERY] Beacon multicast ECDSA activo en 239.255.77.88:41234 (rotacion VPS automatica)`);
    } catch (err) {
      console.warn(`[DISCOVERY] No se pudo iniciar TLS/multicast LAN: ${err.message}`);
    }
  }
  const p2pScope = p2p.host === '127.0.0.1' ? 'interno (NO expuesto a Internet/Wi-Fi)' : `red (${p2p.host})`;
  console.log(`[NODE] P2P ${p2pScope} en ws://${p2p.host}:${p2p.port} (localMode=${p2p.localMode}, region=${p2p.region || 'n/a'})`);
  console.log(`[NODE] Perfil:  ${initialMode.profile} | modo=${initialMode.effectiveMode} (${initialMode.reason}) | relay=${p2p.relayCapable}`);
  console.log(`[NODE] Node ID: ${p2p.nodeId}`);
  console.log(`[NODE] Wallet:  ${wallet.address}`);
  console.log(`[NODE] Reglas:  ${formatCoins(blockchain.miningReward)} tokens/bloque | intervalo minimo: ${formatIntervalMinutes(blockchain.minBlockIntervalMs)}`);
  console.log(`[NODE] Cadena:  altura #${blockchain.getLatestBlock().index} | cabeceras #${blockchain.getHeaderHeight()}`);

  const connectInfo = getConnectInfo({ config, p2p, hybridModeController });
  if (connectInfo.connectString) {
    console.log(`[JOIN] Token de conexion: ${connectInfo.connectString}`);
  }

  let dnsServer = null;
  const shouldStartDns =
    !config.gatewayOnly &&
    (config.dnsEnabled === true || (config.dnsEnabled === null && initialMode.effectiveMode === 'light'));

  const ensureDnsStarted = async () => {
    if (dnsServer || config.gatewayOnly || config.dnsEnabled === false) return;
    dnsServer = new ChainDnsServer({
      host: config.dnsHost || '127.0.0.1',
      port: Number.isInteger(config.dnsPort) ? config.dnsPort : 0,
      defaultGatewayIp: config.gatewayIp || '127.0.0.1',
      blockchain,
      nameResolver: (domain) => resolveDomain(domain),
      upstreamDns: config.upstreamDns || null,
    });
    await dnsServer.start();
    console.log(`[DNS] Servidor DNS local *.chain escuchando en udp://${dnsServer.host}:${dnsServer.port}`);
  };

  if (shouldStartDns) {
    await ensureDnsStarted();
  }

  hybridModeController.on('mode:changed', (evt) => {
    if (evt.effectiveMode === 'light' && config.dnsEnabled !== false && !dnsServer) {
      ensureDnsStarted().catch((err) => {
        console.warn(`[DNS] No se pudo iniciar servidor DNS embebido: ${err.message}`);
      });
    }
  });

  let apiServer = null;
  if (config.apiPort > 0) {
    apiServer = createApiServer({
      config,
      wallet,
      storage,
      blockchain,
      p2p,
      miningController,
      hybridModeController,
      saveChain,
      saveHeaders: persistHeaders,
      getDnsPort: () => (dnsServer ? dnsServer.port : null),
    });
    await new Promise((resolve, reject) => {
      apiServer.once('error', reject);
      apiServer.listen({ port: config.apiPort, host: '127.0.0.1', ipv6Only: false }, () => {
        apiServer.removeListener('error', reject);
        resolve();
      });
    });
    console.log(`[API] Portal/Visor interno (solo este equipo, NO expuesto a Internet): http://127.0.0.1:${config.apiPort}/`);
  }

  if (config.tunnelRelays && config.tunnelRelays.length > 0 && !(config.gatewayPort > 0)) {
    throw new Error(
      'Cannot start --tunnel-relays without --gateway-port (or --mode gateway). Private control API 4001 is never tunneled.'
    );
  }

  let gatewayServer = null;
  if (config.gatewayPort > 0) {
    gatewayServer = createGatewayServer({
      config,
      storage,
      blockchain,
      p2p,
      hybridModeController,
      resolveDomain,
    });
    await new Promise((resolve, reject) => {
      gatewayServer.once('error', reject);
      gatewayServer.listen({ port: config.gatewayPort, host: config.gatewayHost || '127.0.0.1', ipv6Only: false }, () => {
        gatewayServer.removeListener('error', reject);
        resolve();
      });
    });
    console.log(`[GATEWAY] Gateway publico solo-lectura escuchando en http://${config.gatewayHost || '127.0.0.1'}:${config.gatewayPort}/`);
    if (config.gatewayDomain) {
      console.log(`[GATEWAY] Subdominios habilitados: *.${config.gatewayDomain}`);
    }
    if (config.publicGatewayUrl) {
      console.log(`[GATEWAY] URL anunciada por GATEWAY_EXCHANGE: ${config.publicGatewayUrl}`);
    }
  }

  let tunnelClient = null;
  if (config.tunnelRelays && config.tunnelRelays.length > 0 && config.gatewayPort > 0) {
    tunnelClient = new TunnelClient({
      wallet,
      relays: config.tunnelRelays,
      localGatewayPort: config.gatewayPort,
      region: config.region || null,
      localMode: Boolean(config.localMode),
    });
    await tunnelClient.start();
    console.log(`[TUNNEL] Cliente saliente conectado a ${config.tunnelRelays.length} relay(s) -> 127.0.0.1:${config.gatewayPort}`);
  }

  let shuttingDown = false;
  const reconnectIntervalMs = config.reconnectIntervalMs || 0;
  const bootstrapStates = new Map();
  for (const peerUrl of config.peers) {
    bootstrapStates.set(peerUrl, {
      activePeerId: null,
      activeNodeId: null,
      connecting: false,
      hadSuccess: false,
      delayMs: reconnectIntervalMs > 0 ? reconnectIntervalMs : DEFAULT_RECONNECT_INTERVAL_MS,
      nextAttemptAt: 0,
    });
  }

  p2p.on('peer:disconnected', (evt) => {
    for (const [peerUrl, st] of bootstrapStates.entries()) {
      if (st.activePeerId === evt.peerId || (evt.nodeId && st.activeNodeId === evt.nodeId)) {
        st.activePeerId = null;
        st.activeNodeId = null;
        st.delayMs = reconnectIntervalMs > 0 ? reconnectIntervalMs : DEFAULT_RECONNECT_INTERVAL_MS;
        st.nextAttemptAt = Date.now() + st.delayMs;
        if (!shuttingDown && reconnectIntervalMs > 0) {
          console.log(`[P2P] Desconectado de ${peerUrl}; reintentando en ${st.delayMs} ms`);
        }
      }
    }
  });

  const attemptBootstrap = async (peerUrl) => {
    const st = bootstrapStates.get(peerUrl);
    if (!st || shuttingDown || st.connecting || st.activePeerId) return;
    st.connecting = true;
    try {
      const peerInfo = await p2p.connectToPeer(peerUrl);
      if (peerInfo && peerInfo.id) {
        st.activePeerId = peerInfo.id;
        st.activeNodeId = peerInfo.nodeId || null;
        const wasReconnect = st.hadSuccess;
        st.hadSuccess = true;
        st.delayMs = reconnectIntervalMs > 0 ? reconnectIntervalMs : DEFAULT_RECONNECT_INTERVAL_MS;
        st.nextAttemptAt = 0;
        console.log(`[P2P] ${wasReconnect ? 'Reconectado' : 'Conectado'} a ${peerUrl}`);
      }
    } catch (err) {
      const waitMs = st.delayMs;
      st.nextAttemptAt = Date.now() + waitMs;
      st.delayMs = Math.min(MAX_RECONNECT_BACKOFF_MS, waitMs * 2);
      console.warn(`[P2P] No se pudo conectar a ${peerUrl}: ${err.message}${reconnectIntervalMs > 0 ? ` (reintento en ${waitMs} ms)` : ''}`);
    } finally {
      st.connecting = false;
    }
  };

  for (const peerUrl of config.peers) {
    await attemptBootstrap(peerUrl);
  }

  let reconnectTimer = null;
  if (reconnectIntervalMs > 0 && bootstrapStates.size > 0) {
    const sweepMs = Math.min(500, reconnectIntervalMs);
    reconnectTimer = setInterval(() => {
      if (shuttingDown) return;
      const now = Date.now();
      for (const [peerUrl, st] of bootstrapStates.entries()) {
        if (!st.activePeerId && !st.connecting && now >= st.nextAttemptAt) {
          attemptBootstrap(peerUrl).catch(() => {});
        }
      }
    }, sweepMs);
    reconnectTimer.unref();
  }

  if (config.mineLoop && hybridModeController.getStatus().miningAllowed === true) {
    miningController.start(config.mineIntervalMs);
    console.log(`[MINER] Minado continuo automatico activado (cadencia=${formatIntervalMinutes(blockchain.minBlockIntervalMs)})`);
  } else if (config.mineLoop) {
    console.log(`[MINER] Minado automatico en espera: modo actual=${hybridModeController.getStatus().effectiveMode} (${hybridModeController.getStatus().reason})`);
  }

  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (reconnectTimer) {
      clearInterval(reconnectTimer);
      reconnectTimer = null;
    }
    console.log(`\n[NODE] Recibido ${signal}, cerrando y guardando estado...`);
    await miningController.shutdown();
    try {
      saveChain();
    } catch (_err) {
      // Ignore save error during shutdown
    }
    if (lanDiscovery) {
      lanDiscovery.stop();
    }
    if (tlsProxy) {
      await tlsProxy.stop();
    }
    if (dnsServer) {
      await dnsServer.stop();
    }
    if (tunnelClient) {
      await tunnelClient.stop();
    }
    if (gatewayServer) {
      await new Promise((resolve) => gatewayServer.close(() => resolve()));
    }
    if (apiServer) {
      await new Promise((resolve) => apiServer.close(() => resolve()));
    }
    await p2p.stop();
    removePidFileIfOwned(config.dataDir);
    process.exit(0);
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

async function runGatewayMode(config) {
  const gwConfig = {
    ...config,
    gatewayOnly: true,
    apiPort: 0,
    mineLoop: false,
    gatewayPort: config.gatewayPort > 0 ? config.gatewayPort : 4002,
  };
  console.log('[GATEWAY] Iniciando en modo federado SOLO LECTURA (sin API privada, sin mineria).');
  if (gwConfig.tunnelRelays && gwConfig.tunnelRelays.length > 0) {
    console.log(`[GATEWAY] Tunel inverso propio activo hacia: ${gwConfig.tunnelRelays.join(', ')}`);
  } else {
    console.log('[GATEWAY] Sugerencia de tunel (SOLO puerto del gateway, NUNCA 4001):');
    console.log(`          node index.js gateway --tunnel-relays wss://<tu-relay>/tunnel`);
    console.log(`          (o cloudflared tunnel --url http://127.0.0.1:${gwConfig.gatewayPort})`);
  }
  await runNodeMode(gwConfig);
}

async function runRelayMode(config) {
  const relay = new TunnelRelayServer({
    host: config.relayHost,
    port: config.relayPort,
    relayDomain: config.relayDomain,
    region: config.region || null,
    localMode: Boolean(config.localMode),
    tlsKeyPath: config.tlsKeyPath,
    tlsCertPath: config.tlsCertPath,
  });

  await relay.start();
  const scheme = config.tlsKeyPath && config.tlsCertPath ? 'wss' : 'ws';
  const httpScheme = config.tlsKeyPath && config.tlsCertPath ? 'https' : 'http';
  console.log('\n============================================================');
  console.log('       MI-CHAIN - RELAY DE TUNEL INVERSO (SOLO LECTURA)');
  console.log('============================================================');
  console.log(`HTTP publico: ${httpScheme}://${config.relayHost}:${relay.port}/`);
  console.log(`WS tuneles:   ${scheme}://${config.relayHost}:${relay.port}/tunnel`);
  if (config.relayDomain) {
    console.log(`Dominio base: *.${config.relayDomain}`);
  }
  console.log('Sin wallet.json, sin mineria y sin API privada.');
  console.log('------------------------------------------------------------');
  console.log('Conecta un nodo domestico sin abrir puertos en el router:');
  console.log(`  node index.js gateway --tunnel-relays ${scheme}://<tu-relay>:${relay.port}/tunnel${config.localMode ? ' --local' : ''}`);
  console.log('============================================================\n');

  let closing = false;
  const shutdown = async (signal) => {
    if (closing) return;
    closing = true;
    console.log(`\n[RELAY] Recibido ${signal}, cerrando...`);
    await relay.stop();
    process.exit(0);
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

function readChainReadOnly(config, dataDir) {
  const minBlockIntervalMs = config.blockIntervalMs !== undefined
    ? config.blockIntervalMs
    : DEFAULT_BLOCK_INTERVAL_MS;
  const chainPath = path.join(dataDir, 'chain.json');
  if (!fs.existsSync(chainPath)) {
    return new Blockchain({
      difficulty: config.difficulty,
      maxBlockSize: config.maxBlockSize,
      minBlockIntervalMs,
    });
  }
  assertNoSymlinkPath(dataDir);
  const realDir = fs.realpathSync(dataDir);
  const realChainPath = path.join(realDir, 'chain.json');
  assertNoSymlinkPath(realChainPath, realDir);
  const parsed = JSON.parse(fs.readFileSync(realChainPath, 'utf8'));
  return Blockchain.fromJSON(parsed, {
    difficulty: config.difficulty,
    maxBlockSize: config.maxBlockSize,
    minBlockIntervalMs: Number.isInteger(parsed.minBlockIntervalMs) ? parsed.minBlockIntervalMs : minBlockIntervalMs,
    validate: true,
  });
}

async function runDnsMode(config) {
  let blockchain = null;
  let gatewayUrls = [];

  if (config.dnsSources && config.dnsSources.length > 0) {
    gatewayUrls = config.dnsSources;
  } else {
    blockchain = readChainReadOnly(config, config.dataDir);
  }

  const dnsServer = new ChainDnsServer({
    host: config.dnsHost,
    port: config.dnsPort,
    defaultGatewayIp: config.gatewayIp,
    blockchain,
    gatewayUrls,
    upstreamDns: config.upstreamDns,
  });

  await dnsServer.start();
  console.log('\n============================================================');
  console.log('        MI-CHAIN - SERVIDOR DNS UDP .CHAIN (RFC 1035)');
  console.log('============================================================');
  console.log(`Escuchando:   udp://${config.dnsHost}:${dnsServer.port}`);
  console.log(`Gateway IP:   ${config.gatewayIp}`);
  console.log(`Fuente:       ${gatewayUrls.length > 0 ? gatewayUrls.join(', ') : `chain.json local (solo lectura, altura #${blockchain.getLatestBlock().index})`}`);
  console.log(`Upstream DNS: ${config.upstreamDns || '(ninguno; no-.chain devuelve REFUSED)'}`);
  console.log('------------------------------------------------------------');
  console.log('Pruebas rapidas:');
  console.log(`  nslookup -port=${dnsServer.port} web.chain ${config.dnsHost}`);
  console.log(`  nslookup -port=${dnsServer.port} -type=TXT web.chain ${config.dnsHost}`);
  console.log(`  dig @${config.dnsHost} -p ${dnsServer.port} web.chain A`);
  console.log(`  dig @${config.dnsHost} -p ${dnsServer.port} web.chain TXT`);
  console.log('============================================================\n');

  let closing = false;
  const shutdown = async (signal) => {
    if (closing) return;
    closing = true;
    console.log(`\n[DNS] Recibido ${signal}, cerrando...`);
    await dnsServer.stop();
    process.exit(0);
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

async function main() {
  const config = buildConfig(process.argv.slice(2), process.env);

  if (config.mode === 'demo') {
    await runDemo(config);
    return;
  }
  if (config.mode === 'relay') {
    await runRelayMode(config);
    return;
  }
  if (config.mode === 'dns') {
    await runDnsMode(config);
    return;
  }
  if (config.mode === 'gateway') {
    await runGatewayMode(config);
    return;
  }
  if (config.mode === 'node') {
    await runNodeMode(config);
    return;
  }
  await runClientMode(config);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`[ERROR] ${err && err.stack ? err.stack : err}`);
    process.exit(1);
  });
}

module.exports = {
  VALID_PROFILES,
  VALID_HYBRID_MODES,
  VALID_NETWORK_TYPES,
  resolveEffectiveMode,
  createHybridModeController,
  buildJoinToken,
  parseJoinTarget,
  getConnectInfo,
  getEnrichedNameRegistry,
  resolveDomainForServing,
  loadHeaders,
  saveHeaders,
  buildConfig,
  createNodeRuntime,
  createApiServer,
  createGatewayServer,
  runDemo,
  runClientMode,
  runMenuMode,
  runGatewayMode,
  runRelayMode,
  runDnsMode,
  loadOrCreateWallet,
  loadOrCreateBlockchain,
  saveBlockchain,
  loadProfileKeys,
  saveProfileKey,
  escapeHtml,
  VIEWER_SECURITY_HEADERS,
  PORTAL_SECURITY_HEADERS,
};
