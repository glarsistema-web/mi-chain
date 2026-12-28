'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const dgram = require('node:dgram');
const crypto = require('node:crypto');

const { Wallet } = require('../wallet');
const { DistributedStorage, generateEncryptionKey, sha256 } = require('../storage');
const {
  Blockchain,
  Block,
  TX_TYPES,
  computeMerkleProof,
  calculateMerkleRoot,
} = require('../blockchain');
const {
  ChainDnsServer,
  encodeDomainName,
  decodeDomainName,
  DNS_TYPES,
  DNS_RCODES,
} = require('../dns');
const {
  resolveEffectiveMode,
  createNodeRuntime,
  createApiServer,
  saveBlockchain,
} = require('../index');

const SILENT_LOGGER = Object.freeze({
  log() {},
  info() {},
  warn() {},
  error() {},
});

const tempDirs = [];

function makeTempDir(prefix = 'mi-chain-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

async function waitFor(predicate, timeoutMs = 10000, label = 'condition') {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise((r) => {
      const t = setTimeout(r, 40);
      t.unref();
    });
  }
  throw new Error(`Timeout (${timeoutMs}ms) waiting for ${label}`);
}

function httpRequest(port, method, routePath, bodyObj = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj !== null ? JSON.stringify(bodyObj) : null;
    const headers = { ...extraHeaders };
    if (payload !== null) {
      headers['Content-Type'] = 'application/json; charset=utf-8';
      headers['Content-Length'] = Buffer.byteLength(payload, 'utf8');
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: routePath,
        method,
        family: 4,
        timeout: 10000,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {
            json = null;
          }
          resolve({
            status: res.statusCode,
            headers: res.headers,
            buffer: buf,
            text,
            json,
          });
        });
      }
    );

    req.on('timeout', () => req.destroy(new Error(`HTTP timeout on ${method} ${routePath}`)));
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function buildDnsQueryPacket(qname, qtype = DNS_TYPES.A, id = 0x1234) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // RD=1
  header.writeUInt16BE(1, 4); // qdcount=1
  const nameBuf = encodeDomainName(qname);
  const meta = Buffer.alloc(4);
  meta.writeUInt16BE(qtype, 0);
  meta.writeUInt16BE(1, 2); // IN
  return Buffer.concat([header, nameBuf, meta]);
}

function parseDnsResponsePacket(buf) {
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const rcode = flags & 0x0f;
  const qdcount = buf.readUInt16BE(4);
  const ancount = buf.readUInt16BE(6);

  let offset = 12;
  for (let i = 0; i < qdcount; i += 1) {
    const dec = decodeDomainName(buf, offset);
    offset = dec.nextOffset + 4;
  }

  const answers = [];
  for (let i = 0; i < ancount; i += 1) {
    const dec = decodeDomainName(buf, offset);
    offset = dec.nextOffset;
    const type = buf.readUInt16BE(offset);
    const rrClass = buf.readUInt16BE(offset + 2);
    const ttl = buf.readUInt32BE(offset + 4);
    const rdlength = buf.readUInt16BE(offset + 8);
    offset += 10;
    const rdata = buf.subarray(offset, offset + rdlength);
    offset += rdlength;

    let value = null;
    if (type === DNS_TYPES.A && rdata.length === 4) {
      value = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
    } else if (type === DNS_TYPES.TXT) {
      const parts = [];
      let p = 0;
      while (p < rdata.length) {
        const len = rdata[p];
        p += 1;
        parts.push(rdata.subarray(p, p + len).toString('utf8'));
        p += len;
      }
      value = parts.join('');
    }
    answers.push({ name: dec.name, type, class: rrClass, ttl, value });
  }

  return { id, flags, rcode, qdcount, ancount, answers };
}

function sendUdpDnsQuery(port, qname, qtype = DNS_TYPES.A, timeoutMs = 4000) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const id = crypto.randomInt(1, 0xffff);
    const pkt = buildDnsQueryPacket(qname, qtype, id);
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        socket.close();
      } catch {
        // Ignore
      }
      reject(new Error(`UDP DNS query timeout for ${qname}`));
    }, timeoutMs);
    timer.unref();

    socket.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // Ignore
      }
      reject(err);
    });

    socket.on('message', (msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // Ignore
      }
      resolve(parseDnsResponsePacket(msg));
    });

    socket.send(pkt, port, '127.0.0.1');
  });
}

async function startNodeWithApi(opts) {
  const runtime = createNodeRuntime(
    {
      host: '127.0.0.1',
      port: 0,
      apiHost: '127.0.0.1',
      apiPort: 0,
      difficulty: 2,
      chunkSize: 65536,
      maxBlockSize: 1024 * 1024,
      blockIntervalMs: 0,
      networkId: opts.networkId || 'test-hybrid-net',
      localMode: true,
      pingIntervalMs: 1000,
      autoConnectDiscovered: false,
      ...opts,
    },
    { logger: SILENT_LOGGER }
  );

  await runtime.p2p.start();
  const apiConfig = {
    dataDir: opts.dataDir,
    localMode: true,
    apiPort: 0,
    profile: runtime.hybridModeController.getStatus().profile,
    hybridMode: runtime.hybridModeController.getStatus().configuredMode,
    charging: runtime.hybridModeController.getStatus().charging,
    networkType: runtime.hybridModeController.getStatus().networkType,
    mineLoop: Boolean(opts.mineLoop),
    mineIntervalMs: opts.mineIntervalMs || 150,
  };

  let dnsServer = null;
  if (opts.withDns) {
    dnsServer = new ChainDnsServer({
      host: '127.0.0.1',
      port: 0,
      defaultGatewayIp: '127.0.0.1',
      blockchain: runtime.blockchain,
      nameResolver: (domain) => runtime.resolveDomainForServing(domain),
      logger: SILENT_LOGGER,
    });
    await dnsServer.start();
  }

  const apiServer = createApiServer({
    config: apiConfig,
    wallet: runtime.wallet,
    storage: runtime.storage,
    blockchain: runtime.blockchain,
    p2p: runtime.p2p,
    miningController: runtime.miningController,
    hybridModeController: runtime.hybridModeController,
    saveChain: runtime.saveChain,
    saveHeaders: runtime.saveHeaders,
    getDnsPort: () => (dnsServer ? dnsServer.port : null),
  });

  await new Promise((resolve, reject) => {
    apiServer.once('error', reject);
    apiServer.listen({ port: 0, host: '127.0.0.1', ipv6Only: false }, () => {
      apiServer.removeListener('error', reject);
      resolve();
    });
  });
  apiConfig.apiPort = apiServer.address().port;

  return {
    ...runtime,
    apiConfig,
    apiPort: apiConfig.apiPort,
    apiServer,
    dnsServer,
    async close() {
      await runtime.miningController.shutdown();
      if (dnsServer) {
        await dnsServer.stop();
      }
      await new Promise((resolve) => apiServer.close(() => resolve()));
      await runtime.p2p.stop();
    },
  };
}

describe('AC1 & AC2: Hybrid Modes (Light Mode, Cache, DNS, Merkle Proofs, Power/Network Gating)', () => {
  it('AC1: Light node syncs v2 headers only, rejects 409 writes, resolves .chain via UDP DNS & HTTP, caches in-memory with TTL/LRU', async () => {
    const fullDir = makeTempDir('mi-chain-full-');
    const lightDir = makeTempDir('mi-chain-light-');
    const networkId = `net-ac1-${Date.now()}`;

    const fullNode = await startNodeWithApi({
      dataDir: fullDir,
      profile: 'pc',
      networkId,
    });

    const lightNode = await startNodeWithApi({
      dataDir: lightDir,
      profile: 'mobile',
      hybridMode: 'auto',
      charging: false,
      networkType: 'cellular',
      cacheMaxBytes: 220 * 1024,
      cacheTtlMs: 1200,
      cacheMaxEntries: 128,
      withDns: true,
      networkId,
    });

    try {
      // Mine reward block on full node and verify headerVersion === 2
      const mineRes = await httpRequest(fullNode.apiPort, 'POST', '/mine', {});
      assert.equal(mineRes.status, 200);
      assert.equal(fullNode.blockchain.chain[1].headerVersion, 2);

      // Publish >= 150 KB public .chain site and a private .chain page on full node
      const line = '<html><!-- MI-CHAIN-HYBRID-LIGHT-TEST-PAYLOAD-0123456789ABCDEF --></html>\n';
      const siteHtml = `<!DOCTYPE html><html><body><h1>Site Chain</h1>\n${line.repeat(2200)}</body></html>`;
      const siteBuffer = Buffer.from(siteHtml, 'utf8');
      assert.ok(siteBuffer.length >= 150 * 1024, 'Public site must be >= 150 KB');
      const siteFilePath = path.join(fullDir, 'site.html');
      fs.writeFileSync(siteFilePath, siteBuffer);

      const pubRes = await httpRequest(fullNode.apiPort, 'POST', '/publish', {
        filePath: siteFilePath,
        name: 'site.chain',
        isPublic: true,
        title: 'Public Hybrid Site',
        autoMine: true,
      });
      assert.equal(pubRes.status, 200);
      assert.equal(pubRes.json.mined, true);
      assert.ok(pubRes.json.chunkCount >= 3);

      const privSecret = Buffer.from('CONFIDENTIAL-PRIVATE-DATA-' + 'X'.repeat(2048), 'utf8');
      const privFilePath = path.join(fullDir, 'priv.txt');
      fs.writeFileSync(privFilePath, privSecret);
      const privRes = await httpRequest(fullNode.apiPort, 'POST', '/publish', {
        filePath: privFilePath,
        name: 'priv.chain',
        isPublic: false,
        autoMine: true,
      });
      assert.equal(privRes.status, 200);
      const privKeyHex = privRes.json.encryptionKey;

      // Connect Light node to Full node -> header-only sync
      await lightNode.p2p.connectToPeer(`ws://127.0.0.1:${fullNode.p2p.port}`);
      const fullHeight = fullNode.blockchain.getLatestBlock().index;
      await waitFor(
        () => lightNode.blockchain.getHeaderHeight() === fullHeight,
        10000,
        'light node header sync'
      );

      assert.equal(lightNode.blockchain.getHeaderHeight(), fullHeight);
      assert.equal(lightNode.blockchain.chain.length, 1, 'Light node must keep genesis-only full chain');

      // 409 LIGHT_MODE_ACTIVE on write/mine endpoints
      const lightMine = await httpRequest(lightNode.apiPort, 'POST', '/mine', {});
      assert.equal(lightMine.status, 409);
      assert.equal(lightMine.json.code, 'LIGHT_MODE_ACTIVE');

      const lightMineStart = await httpRequest(lightNode.apiPort, 'POST', '/mining/start', {});
      assert.equal(lightMineStart.status, 409);
      assert.equal(lightMineStart.json.code, 'LIGHT_MODE_ACTIVE');

      const lightPublish = await httpRequest(lightNode.apiPort, 'POST', '/publish', {
        filePath: siteFilePath,
        name: 'forged.chain',
      });
      assert.equal(lightPublish.status, 409);
      assert.equal(lightPublish.json.code, 'LIGHT_MODE_ACTIVE');

      // Reject forged-merkleRoot header without valid v2 PoW (and legacy v1 without transactions)
      const tipHdr = lightNode.blockchain.getLatestHeader();
      const forgedV2Header = {
        headerVersion: 2,
        index: tipHdr.index + 1,
        timestamp: Date.now() + 1000,
        previousHash: tipHdr.hash,
        merkleRoot: 'a'.repeat(64),
        nonce: 0,
        difficulty: lightNode.blockchain.difficulty,
        hash: tipHdr.hash, // invalid hash/PoW commitment for forged merkleRoot
      };
      const forgedV2Check = lightNode.blockchain.addHeader(forgedV2Header);
      assert.equal(forgedV2Check.added, false);

      const forgedV1Header = {
        headerVersion: 1,
        index: tipHdr.index + 1,
        timestamp: Date.now() + 1000,
        previousHash: tipHdr.hash,
        merkleRoot: 'b'.repeat(64),
        nonce: 0,
        difficulty: lightNode.blockchain.difficulty,
        hash: '0'.repeat(64),
      };
      const forgedV1Check = lightNode.blockchain.addHeader(forgedV1Header);
      assert.equal(forgedV1Check.added, false);

      // Embedded UDP ChainDnsServer resolution (A, TXT, NXDOMAIN)
      const dnsPort = lightNode.dnsServer.port;
      const dnsA = await sendUdpDnsQuery(dnsPort, 'site.chain', DNS_TYPES.A);
      assert.equal(dnsA.rcode, DNS_RCODES.NOERROR);
      assert.equal(dnsA.answers.length, 1);
      assert.equal(dnsA.answers[0].value, '127.0.0.1');

      const dnsTxt = await sendUdpDnsQuery(dnsPort, 'site.chain', DNS_TYPES.TXT);
      assert.equal(dnsTxt.rcode, DNS_RCODES.NOERROR);
      assert.equal(dnsTxt.answers.length, 1);
      assert.ok(dnsTxt.answers[0].value.includes(`contentHash=${pubRes.json.contentHash}`));
      assert.ok(dnsTxt.answers[0].value.includes('public=true'));

      const dnsNx = await sendUdpDnsQuery(dnsPort, 'does-not-exist.chain', DNS_TYPES.A);
      assert.equal(dnsNx.rcode, DNS_RCODES.NXDOMAIN);
      assert.equal(dnsNx.answers.length, 0);

      // HTTP /dns/site.chain, /ver/site.chain, Host: site.chain, and private page
      const httpDns = await httpRequest(lightNode.apiPort, 'GET', '/dns/site.chain');
      assert.equal(httpDns.status, 200);
      assert.equal(httpDns.json.name, 'site.chain');
      assert.equal(httpDns.json.contentHash, pubRes.json.contentHash);
      assert.equal(httpDns.json.isPublic, true);
      assert.equal(httpDns.json.url, '/ver/site.chain');

      const httpVer = await httpRequest(lightNode.apiPort, 'GET', '/ver/site.chain');
      assert.equal(httpVer.status, 200);
      assert.equal(httpVer.buffer.equals(siteBuffer), true);
      assert.ok(httpVer.headers['content-security-policy']);

      // Zero permanent chunks or manifests written to Light node disk
      assert.equal(lightNode.storage.listChunks().length, 0);
      assert.equal(lightNode.storage.listManifests().length, 0);

      // Second read is a cache hit (even via Host: site.chain)
      const hitsBefore = lightNode.storage.getCacheStats().hits;
      const httpHost = await httpRequest(lightNode.apiPort, 'GET', '/', null, { Host: 'site.chain' });
      assert.equal(httpHost.status, 200);
      assert.equal(httpHost.buffer.equals(siteBuffer), true);
      const hitsAfter = lightNode.storage.getCacheStats().hits;
      assert.ok(hitsAfter > hitsBefore, 'Second read must be served from temporary cache');

      // Private page on Light node
      const privNoKey = await httpRequest(lightNode.apiPort, 'GET', '/ver/priv.chain');
      assert.equal(privNoKey.status, 400);
      const privWithKey = await httpRequest(lightNode.apiPort, 'GET', `/ver/priv.chain?key=${privKeyHex}`);
      assert.equal(privWithKey.status, 200);
      assert.equal(privWithKey.buffer.equals(privSecret), true);

      // Wait for TTL expiry -> cache misses & re-fetch from full node cleanly
      await new Promise((r) => setTimeout(r, 1350));
      lightNode.storage.pruneCache();
      assert.equal(lightNode.storage.hasChunk(pubRes.json.contentHash), false);
      const statsBeforeRefetch = lightNode.storage.getCacheStats();
      assert.equal(statsBeforeRefetch.chunkCount, 0);

      const refetchRes = await httpRequest(lightNode.apiPort, 'GET', '/ver/site.chain');
      assert.equal(refetchRes.status, 200);
      assert.equal(refetchRes.buffer.equals(siteBuffer), true);
      assert.equal(lightNode.storage.listChunks().length, 0);
      assert.equal(lightNode.storage.listManifests().length, 0);
    } finally {
      await lightNode.close();
      await fullNode.close();
    }
  });

  it('AC1: ChainDnsServer returns SERVFAIL on nameResolver rejection without misclassifying as malformedPackets', async () => {
    const dns = new ChainDnsServer({
      host: '127.0.0.1',
      port: 0,
      nameResolver: async () => {
        throw new Error('simulated resolver failure');
      },
      logger: SILENT_LOGGER,
    });
    await dns.start();
    try {
      const resp = await sendUdpDnsQuery(dns.port, 'broken.chain', DNS_TYPES.A);
      assert.equal(resp.rcode, DNS_RCODES.SERVFAIL);
      const st = dns.getStats();
      assert.equal(st.upstreamErrors, 1);
      assert.equal(st.malformedPackets, 0);
    } finally {
      await dns.stop();
    }
  });

  it('AC1: RTT-ordered chunk fetching falls back when fastest peer serves a tampered chunk & verifies SHA-256', async () => {
    const dirFast = makeTempDir('mi-chain-fast-');
    const dirSlow = makeTempDir('mi-chain-slow-');
    const dirLight = makeTempDir('mi-chain-light-rtt-');
    const networkId = `net-rtt-${Date.now()}`;

    const fastNode = await startNodeWithApi({
      dataDir: dirFast,
      profile: 'pc',
      latencyMs: 0,
      pingIntervalMs: 150,
      networkId,
    });
    const slowNode = await startNodeWithApi({
      dataDir: dirSlow,
      profile: 'pc',
      latencyMs: 220,
      pingIntervalMs: 150,
      networkId,
    });
    const lightNode = await startNodeWithApi({
      dataDir: dirLight,
      profile: 'mobile',
      charging: false,
      networkType: 'cellular',
      pingIntervalMs: 150,
      networkId,
    });

    try {
      // Publish >= 150 KB file on fastNode and sync to slowNode
      const payloadBuf = Buffer.from('RTT-FALLBACK-TEST-'.repeat(9000), 'utf8');
      assert.ok(payloadBuf.length >= 150 * 1024);
      const filePath = path.join(dirFast, 'rtt-site.html');
      fs.writeFileSync(filePath, payloadBuf);

      const pubRes = await httpRequest(fastNode.apiPort, 'POST', '/publish', {
        filePath,
        name: 'rtt.chain',
        isPublic: true,
        autoMine: true,
      });
      assert.equal(pubRes.status, 200);
      const { contentHash, encryptionKey } = pubRes.json;

      await slowNode.p2p.connectToPeer(`ws://127.0.0.1:${fastNode.p2p.port}`);
      await waitFor(
        () => slowNode.blockchain.getLatestBlock().index === fastNode.blockchain.getLatestBlock().index,
        10000,
        'slowNode chain sync'
      );
      await slowNode.p2p.syncContent(contentHash, { timeoutMs: 10000 });

      // Light node connects to both fastNode (0ms) and slowNode (80ms)
      await lightNode.p2p.connectToPeer(`ws://127.0.0.1:${fastNode.p2p.port}`);
      await lightNode.p2p.connectToPeer(`ws://127.0.0.1:${slowNode.p2p.port}`);

      await waitFor(
        () => {
          const peers = lightNode.p2p.getPeers();
          return (
            peers.length === 2 &&
            peers.every((p) => p.rttMs !== null && p.pingCount >= 2) &&
            lightNode.blockchain.getHeaderHeight() === fastNode.blockchain.getLatestBlock().index
          );
        },
        10000,
        'RTT measurement on both peers'
      );

      const ordered = lightNode.p2p.getPeersByLatency();
      assert.equal(ordered[0].nodeId, fastNode.p2p.nodeId, 'Fast peer must be ordered first by RTT');

      // Sabotage chunk 0 on fastNode wire response so fastNode returns corrupted bytes
      const manifest = fastNode.storage.getManifest(contentHash);
      const tamperedHash = manifest.chunks[0].hash;
      const origReadNetworkChunk = fastNode.storage.readNetworkChunk.bind(fastNode.storage);
      fastNode.storage.readNetworkChunk = (hash, opts) => {
        if (hash === tamperedHash) {
          return Buffer.from('CORRUPTED-CHUNK-PAYLOAD-FOR-SHA256-TEST', 'utf8');
        }
        return origReadNetworkChunk(hash, opts);
      };

      const syncRes = await lightNode.p2p.syncContent(contentHash, { timeoutMs: 10000, perPeerTimeoutMs: 2000 });
      assert.equal(syncRes.verified, true);
      assert.ok(syncRes.fallbacksTriggered >= 1);
      assert.equal(syncRes.sources[tamperedHash], slowNode.p2p.nodeId);
      assert.ok(lightNode.p2p.stats.chunkVerificationFailures >= 1);

      const reconstructed = lightNode.storage.reconstructFile(contentHash, encryptionKey, null);
      assert.equal(reconstructed.buffer.equals(payloadBuf), true);
    } finally {
      await lightNode.close();
      await slowNode.close();
      await fastNode.close();
    }
  });

  it('AC1: Bounded LRU cache eviction & mid-sync manifest pinning, plus header reorg invalidation & anti-rollback', async () => {
    // 1) Bounded LRU byte eviction & mid-sync manifest pinning
    const cacheDir = makeTempDir('mi-chain-cache-');
    const storage = new DistributedStorage({
      storageDir: cacheDir,
      chunkSize: 1024,
      mode: 'light',
      cacheMaxBytes: 2500,
      cacheTtlMs: 5000,
      cacheMaxEntries: 16,
    });

    const key = generateEncryptionKey();
    const fullDiskDir = makeTempDir('mi-chain-src-');
    const fullStorage = new DistributedStorage({ storageDir: fullDiskDir, chunkSize: 1024, mode: 'full' });
    const storedA = fullStorage.storeBuffer(Buffer.alloc(900, 0x41), 'a.bin', key);
    const storedB = fullStorage.storeBuffer(Buffer.alloc(900, 0x42), 'b.bin', key);

    // Pin manifest A and cache it; write chunks from B to exceed 2500 bytes
    storage.cacheManifest(storedA.contentHash, storedA.manifest);
    storage.pinManifest(storedA.contentHash);
    storage.cacheManifest(storedB.contentHash, storedB.manifest);

    // Prune at future time -> pinned manifest A must survive while unpinned B is evicted
    storage.pruneCache(Date.now() + 10000);
    assert.equal(storage.hasManifest(storedA.contentHash), true, 'Pinned manifest must survive TTL prune');
    assert.equal(storage.hasManifest(storedB.contentHash), false, 'Unpinned manifest must be evicted on TTL');

    storage.unpinManifest(storedA.contentHash);
    storage.pruneCache(Date.now() + 10000);
    assert.equal(storage.hasManifest(storedA.contentHash), false, 'Unpinned manifest must be evicted after unpin');

    // LRU byte eviction on chunks
    const c1 = Buffer.alloc(1000, 0x01);
    const c2 = Buffer.alloc(1000, 0x02);
    const c3 = Buffer.alloc(1000, 0x03);
    const h1 = sha256(c1);
    const h2 = sha256(c2);
    const h3 = sha256(c3);
    storage.cacheChunk(h1, c1);
    storage.cacheChunk(h2, c2);
    // Access h1 so h2 becomes oldest LRU
    assert.ok(storage.getChunk(h1));
    // Insert h3 (total 3000 > 2500) -> h2 evicted, h1 & h3 kept
    storage.cacheChunk(h3, c3);
    assert.equal(storage.hasChunk(h1), true);
    assert.equal(storage.hasChunk(h2), false);
    assert.equal(storage.hasChunk(h3), true);

    // 2) Header reorg invalidation & anti-rollback protection
    const owner = Wallet.generate();
    const attacker = Wallet.generate();
    const fullChainA = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 });
    const fullChainB = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 });
    const lightChain = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 });

    // Mine block 1 on A to fund owner
    fullChainA.minePendingTransactions(owner.address);
    const contentHash1 = sha256('v1');
    const contentHash2 = sha256('v2');
    const regTx = fullChainA.createTransaction(
      {
        type: TX_TYPES.REGISTER_NAME,
        from: owner.address,
        name: 'reorg.chain',
        contentHash: contentHash1,
        data: { isPublic: true, publicReadKey: sha256('pub') },
        nonce: 0,
      },
      owner
    );
    fullChainA.addTransaction(regTx);
    fullChainA.minePendingTransactions(owner.address); // block 2

    const updTx = fullChainA.createTransaction(
      {
        type: TX_TYPES.UPDATE_NAME,
        from: owner.address,
        name: 'reorg.chain',
        contentHash: contentHash2,
        data: { isPublic: true, publicReadKey: sha256('pub') },
        nonce: 1,
      },
      owner
    );
    fullChainA.addTransaction(updTx);
    fullChainA.minePendingTransactions(owner.address); // block 3

    // Sync headers from A to lightChain
    const hdrResA = lightChain.replaceHeaders(fullChainA.exportHeadersJSON().headers);
    assert.equal(hdrResA.replaced, true);

    const mp2 = computeMerkleProof(fullChainA.chain[2].transactions, regTx.id);
    const mp3 = computeMerkleProof(fullChainA.chain[3].transactions, updTx.id);

    // Apply latest proof (block 3)
    const applyLatest = lightChain.applyVerifiedNameProof({
      tx: updTx,
      blockIndex: 3,
      txIndex: mp3.txIndex,
      merkleProof: mp3.proof,
    });
    assert.equal(applyLatest.applied, true);
    assert.equal(lightChain.resolveNameRecord('reorg.chain').contentHash, contentHash2);

    // Anti-rollback: older proof (block 2) must be rejected
    const applyStale = lightChain.applyVerifiedNameProof({
      tx: regTx,
      blockIndex: 2,
      txIndex: mp2.txIndex,
      merkleProof: mp2.proof,
    });
    assert.equal(applyStale.applied, false);
    assert.match(applyStale.reason, /Stale name proof rejected/);

    // Attacker UPDATE_NAME proof on wrong block/non-owner must fail
    const evilTx = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 }).createTransaction(
      {
        type: TX_TYPES.UPDATE_NAME,
        from: attacker.address,
        name: 'reorg.chain',
        contentHash: sha256('evil'),
        nonce: 0,
      },
      attacker
    );
    assert.equal(
      lightChain.applyVerifiedNameProof({
        tx: evilTx,
        blockIndex: 3,
        txIndex: 0,
        merkleProof: [],
      }).applied,
      false
    );

    // Build heavier fork B (4 mined blocks -> cumulative work > A's 3 mined blocks)
    for (let i = 0; i < 4; i += 1) {
      fullChainB.minePendingTransactions(attacker.address);
    }
    const forkRes = lightChain.replaceHeaders(fullChainB.exportHeadersJSON().headers);
    assert.equal(forkRes.replaced, true);
    assert.equal(forkRes.forkIndex, 1);
    assert.equal(lightChain.verifiedNameCache.has('reorg.chain'), false);
    assert.equal(lightChain.resolveNameRecord('reorg.chain'), null);

    // Verify calculateMerkleRoot works with legacy v1 Block as well
    const legacyBlock = new Block({
      index: 1,
      timestamp: Date.now(),
      transactions: [fullChainA.chain[1].transactions[0]],
      previousHash: lightChain.chain[0].hash,
      difficulty: 0,
      headerVersion: 1,
    });
    assert.equal(legacyBlock.merkleRoot, calculateMerkleRoot(legacyBlock.transactions));
  });

  it('AC2: Power/network policy gates pc vs mobile, blocks boot auto-mine in light mode, and handles full <-> light transitions', async () => {
    // 1) Policy matrix checks
    assert.equal(resolveEffectiveMode({ profile: 'pc', charging: false, networkType: 'cellular' }).effectiveMode, 'full');
    assert.equal(resolveEffectiveMode({ profile: 'pc', charging: false, networkType: 'offline' }).miningAllowed, true);
    assert.equal(resolveEffectiveMode({ profile: 'pc', configuredMode: 'light', charging: true, networkType: 'wifi' }).effectiveMode, 'light');

    assert.equal(resolveEffectiveMode({ profile: 'mobile', charging: true, networkType: 'wifi' }).effectiveMode, 'full');
    assert.equal(resolveEffectiveMode({ profile: 'mobile', charging: true, networkType: 'wifi' }).miningAllowed, true);
    assert.equal(resolveEffectiveMode({ profile: 'mobile', charging: false, networkType: 'wifi' }).effectiveMode, 'light');
    assert.equal(resolveEffectiveMode({ profile: 'mobile', charging: true, networkType: 'cellular' }).effectiveMode, 'light');
    assert.equal(resolveEffectiveMode({ profile: 'mobile', charging: false, networkType: 'cellular' }).effectiveMode, 'light');
    assert.equal(resolveEffectiveMode({ profile: 'mobile', configuredMode: 'light', charging: true, networkType: 'wifi' }).effectiveMode, 'light');

    // 2) Mobile node booted in light mode with mineLoop: true must NOT auto-mine
    const bootDir = makeTempDir('mi-chain-mobile-boot-');
    const bootRuntime = createNodeRuntime(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: bootDir,
        profile: 'mobile',
        hybridMode: 'auto',
        charging: false,
        networkType: 'cellular',
        mineLoop: true,
        mineIntervalMs: 100,
        difficulty: 1,
        blockIntervalMs: 0,
        localMode: true,
      },
      { logger: SILENT_LOGGER }
    );
    const bootStatus = bootRuntime.hybridModeController.getStatus();
    assert.equal(bootStatus.effectiveMode, 'light');
    assert.equal(bootStatus.miningAllowed, false);
    // Simulate runNodeMode startup gate
    if (bootStatus.miningAllowed === true) {
      bootRuntime.miningController.start(100);
    }
    assert.equal(bootRuntime.miningController.getStatus().active, false);
    await bootRuntime.miningController.shutdown();

    // 3) Dynamic full -> light -> full transition with active mining & full peer sync
    const fullDir = makeTempDir('mi-chain-ac2-full-');
    const mobileDir = makeTempDir('mi-chain-ac2-mobile-');
    const networkId = `net-ac2-${Date.now()}`;

    const fullPeer = await startNodeWithApi({
      dataDir: fullDir,
      profile: 'pc',
      difficulty: 1,
      blockIntervalMs: 0,
      networkId,
    });

    const mobileNode = await startNodeWithApi({
      dataDir: mobileDir,
      profile: 'mobile',
      hybridMode: 'auto',
      charging: true,
      networkType: 'wifi',
      mineLoop: true,
      mineIntervalMs: 100,
      difficulty: 1,
      blockIntervalMs: 0,
      networkId,
    });

    try {
      await mobileNode.p2p.connectToPeer(`ws://127.0.0.1:${fullPeer.p2p.port}`);

      // Start mining on mobile (allowed because charging=true && networkType='wifi')
      assert.equal(mobileNode.hybridModeController.getStatus().effectiveMode, 'full');
      mobileNode.miningController.start(100);
      await waitFor(() => mobileNode.blockchain.chain.length >= 3, 10000, 'mobile initial mining');
      saveBlockchain(mobileDir, mobileNode.blockchain);

      const chainHeightBeforeDrop = mobileNode.blockchain.chain.length;
      const chainJsonPath = path.join(mobileDir, 'chain.json');
      assert.equal(fs.existsSync(chainJsonPath), true);

      // Transition full -> light (unplugged or on cellular)
      const toLightRes = await httpRequest(mobileNode.apiPort, 'POST', '/mode', {
        charging: false,
        networkType: 'cellular',
      });
      assert.equal(toLightRes.status, 200);
      assert.equal(toLightRes.json.effectiveMode, 'light');
      assert.equal(mobileNode.miningController.getStatus().active, false, 'Mining must stop immediately on full -> light');

      // chain.json full blocks must stay intact on disk; headers.json saved separately
      const persistedChain = JSON.parse(fs.readFileSync(chainJsonPath, 'utf8'));
      assert.ok(persistedChain.chain.length >= chainHeightBeforeDrop);
      assert.equal(fs.existsSync(path.join(mobileDir, 'headers.json')), true);

      // Wait for fullPeer to catch up or mine ahead while mobile is in light mode
      await waitFor(
        () => fullPeer.blockchain.getLatestBlock().index >= mobileNode.blockchain.getLatestBlock().index,
        10000,
        'fullPeer sync'
      );
      const m1 = await httpRequest(fullPeer.apiPort, 'POST', '/mine', {});
      assert.equal(m1.status, 200);
      const m2 = await httpRequest(fullPeer.apiPort, 'POST', '/mine', {});
      assert.equal(m2.status, 200);

      const aheadHeight = fullPeer.blockchain.getLatestBlock().index;
      await waitFor(
        () => mobileNode.blockchain.getHeaderHeight() >= aheadHeight,
        10000,
        'mobile light header catch-up'
      );
      assert.ok(
        mobileNode.blockchain.getLatestBlock().index < aheadHeight,
        'Mobile in light mode should only sync headers, not full blocks'
      );

      // Transition light -> full (plugged in + Wi-Fi)
      const toFullRes = await httpRequest(mobileNode.apiPort, 'POST', '/mode', {
        charging: true,
        networkType: 'wifi',
      });
      assert.equal(toFullRes.status, 200);
      assert.equal(toFullRes.json.effectiveMode, 'full');
      assert.equal(mobileNode.miningController.getStatus().active, true, 'Mining must resume on light -> full');

      await waitFor(
        () => mobileNode.blockchain.getLatestBlock().index >= aheadHeight,
        10000,
        'mobile full chain catch-up after light -> full'
      );
    } finally {
      await mobileNode.close();
      await fullPeer.close();
    }
  });
});
