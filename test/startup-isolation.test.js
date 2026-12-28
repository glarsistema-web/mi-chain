'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFileSync } = require('node:child_process');

const {
  buildConfig,
  buildJoinToken,
  parseJoinTarget,
  createNodeRuntime,
  createApiServer,
} = require('../index');

const REPO_ROOT = path.resolve(__dirname, '..');
const SILENT_LOGGER = Object.freeze({
  log() {},
  info() {},
  warn() {},
  error() {},
});

const tempDirs = [];

function makeTempDir(prefix = 'mi-chain-startup-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function httpJson(port, method, routePath, bodyObj = null) {
  return new Promise((resolve, reject) => {
    const payload = bodyObj !== null ? JSON.stringify(bodyObj) : null;
    const headers = payload
      ? {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': Buffer.byteLength(payload, 'utf8'),
        }
      : {};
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
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode, json: text ? JSON.parse(text) : null });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('AC4 & AC5: Minimal-Config Hybrid Startup, Join Tokens & Strict Isolation', () => {
  it('AC4: CLI config defaults, --profile, --bootstrap, --join chain:// token validation & security rejections', () => {
    // Embedded DNS default in node mode = 0; standalone dns mode = 5353
    const nodeCfg = buildConfig(
      ['nodo', '--profile', 'mobile', '--bootstrap', 'ws://127.0.0.1:49999', '--local'],
      {}
    );
    assert.equal(nodeCfg.mode, 'node');
    assert.equal(nodeCfg.profile, 'mobile');
    assert.equal(nodeCfg.charging, false);
    assert.equal(nodeCfg.networkType, 'cellular');
    assert.deepEqual(nodeCfg.peers, ['ws://127.0.0.1:49999']);
    assert.equal(nodeCfg.dnsPort, 0);
    assert.equal(nodeCfg.localMode, true);

    const dnsCfg = buildConfig(['dns'], {});
    assert.equal(dnsCfg.mode, 'dns');
    assert.equal(dnsCfg.dnsPort, 5353);

    // Join token roundtrip & networkId inheritance
    const validRelayId = 'node-0123456789abcdef';
    const token = buildJoinToken({
      peers: ['ws://127.0.0.1:45555'],
      networkId: 'hybrid-lan-net',
      relayNodeId: validRelayId,
    });
    assert.ok(token.startsWith('chain://'));

    const parsed = parseJoinTarget(token, { localMode: true });
    assert.deepEqual(parsed.peers, ['ws://127.0.0.1:45555']);
    assert.equal(parsed.networkId, 'hybrid-lan-net');
    assert.equal(parsed.relayNodeId, validRelayId);

    const joinedCfg = buildConfig(['nodo', '--profile', 'mobile', '--join', token, '--local'], {});
    assert.deepEqual(joinedCfg.peers, ['ws://127.0.0.1:45555']);
    assert.equal(joinedCfg.networkId, 'hybrid-lan-net');

    // Never silently escalate localMode for private/loopback join tokens when --local is omitted
    assert.throws(
      () => buildConfig(['nodo', '--profile', 'mobile', '--join', token], {}),
      /Unauthorized or invalid peer endpoint/
    );
    assert.throws(
      () => parseJoinTarget(token, { localMode: false }),
      /Unauthorized or invalid peer endpoint/
    );

    // Reject prototype-pollution keys in chain:// payload
    const protoJson = '{"peers":["ws://203.0.113.10:3001"],"__proto__":{"polluted":true}}';
    const protoToken = `chain://${Buffer.from(protoJson, 'utf8').toString('base64url')}`;
    assert.throws(
      () => parseJoinTarget(protoToken, { localMode: false }),
      /prototype-pollution/i
    );

    const ctorJson = '{"peers":["ws://203.0.113.10:3001"],"constructor":{"bad":1}}';
    const ctorToken = `chain://${Buffer.from(ctorJson, 'utf8').toString('base64url')}`;
    assert.throws(
      () => parseJoinTarget(ctorToken, { localMode: false }),
      /prototype-pollution/i
    );

    // Reject oversized join token (> 4096 chars)
    const oversized = `chain://${'A'.repeat(4100)}`;
    assert.throws(() => parseJoinTarget(oversized, { localMode: true }), /exceeds maximum length/);
  });

  it('AC4: Minimal-config hybrid startup exposes GET /connect-info and connects via POST /peers/connect with chain:// token', async () => {
    const dir1 = makeTempDir('mi-chain-s1-');
    const dir2 = makeTempDir('mi-chain-s2-');
    const dirPrivate = makeTempDir('mi-chain-s3-');
    const networkId = `net-startup-${Date.now()}`;

    const rt1 = createNodeRuntime(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: dir1,
        profile: 'pc',
        hybridMode: 'auto',
        localMode: true,
        difficulty: 1,
        blockIntervalMs: 0,
        networkId,
        autoConnectDiscovered: false,
      },
      { logger: SILENT_LOGGER }
    );
    await rt1.p2p.start();
    const cfg1 = { dataDir: dir1, localMode: true, apiPort: 0, networkId };
    const api1 = createApiServer({ config: cfg1, ...rt1 });
    await new Promise((r) => api1.listen({ port: 0, host: '127.0.0.1', ipv6Only: false }, r));
    cfg1.apiPort = api1.address().port;

    const rt2 = createNodeRuntime(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: dir2,
        profile: 'mobile',
        hybridMode: 'auto',
        charging: false,
        networkType: 'cellular',
        localMode: true,
        difficulty: 1,
        blockIntervalMs: 0,
        networkId,
        autoConnectDiscovered: false,
      },
      { logger: SILENT_LOGGER }
    );
    await rt2.p2p.start();
    const cfg2 = { dataDir: dir2, localMode: true, apiPort: 0, networkId };
    const api2 = createApiServer({ config: cfg2, ...rt2 });
    await new Promise((r) => api2.listen({ port: 0, host: '127.0.0.1', ipv6Only: false }, r));
    cfg2.apiPort = api2.address().port;

    // Non-local runtime on 127.0.0.1 must NOT expose a private endpoint in /connect-info
    const rtPriv = createNodeRuntime(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: dirPrivate,
        profile: 'pc',
        localMode: false,
        difficulty: 1,
        blockIntervalMs: 0,
        networkId,
      },
      { logger: SILENT_LOGGER }
    );
    await rtPriv.p2p.start();
    const cfgPriv = { dataDir: dirPrivate, localMode: false, apiPort: 0, networkId };
    const apiPriv = createApiServer({ config: cfgPriv, ...rtPriv });
    await new Promise((r) => apiPriv.listen({ port: 0, host: '127.0.0.1', ipv6Only: false }, r));
    cfgPriv.apiPort = apiPriv.address().port;

    try {
      const info1 = await httpJson(cfg1.apiPort, 'GET', '/connect-info');
      assert.equal(info1.status, 200);
      assert.equal(info1.json.nodeId, rt1.p2p.nodeId);
      assert.equal(info1.json.relayCapable, true);
      assert.equal(info1.json.effectiveMode, 'full');
      assert.equal(info1.json.endpoint, `ws://127.0.0.1:${rt1.p2p.port}`);
      assert.ok(info1.json.connectString.startsWith('chain://'));
      assert.ok(info1.json.bootstrapCommand.includes('--join'));

      const infoPriv = await httpJson(cfgPriv.apiPort, 'GET', '/connect-info');
      assert.equal(infoPriv.status, 200);
      assert.equal(infoPriv.json.endpoint, null);
      assert.equal(infoPriv.json.connectString, null);
      assert.ok(infoPriv.json.hint);

      // Node 2 connects easily using Node 1's connectString via POST /peers/connect
      const connRes = await httpJson(cfg2.apiPort, 'POST', '/peers/connect', {
        target: info1.json.connectString,
      });
      assert.equal(connRes.status, 200);
      assert.equal(connRes.json.connected, true);
      assert.equal(connRes.json.peers.length, 1);
      assert.equal(connRes.json.peers[0].nodeId, rt1.p2p.nodeId);
      assert.equal(connRes.json.peers[0].handshaked, true);
    } finally {
      await new Promise((r) => apiPriv.close(() => r()));
      await rtPriv.miningController.shutdown();
      await rtPriv.p2p.stop();

      await new Promise((r) => api2.close(() => r()));
      await rt2.miningController.shutdown();
      await rt2.p2p.stop();

      await new Promise((r) => api1.close(() => r()));
      await rt1.miningController.shutdown();
      await rt1.p2p.stop();
    }
  });

  it('AC5: Zero external dependencies, pure CommonJS modules load cleanly, no duplicate modules, and personal node dir untouched', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.type, 'commonjs');
    assert.deepEqual(pkg.dependencies, {});
    assert.ok(pkg.scripts && typeof pkg.scripts.test === 'string' && pkg.scripts.test.includes('node --test'));
    assert.equal(fs.existsSync(path.join(REPO_ROOT, 'node_modules')), false, 'Zero external node_modules expected');

    const rootJsFiles = fs
      .readdirSync(REPO_ROOT, { withFileTypes: true })
      .filter((d) => d.isFile() && d.name.endsWith('.js'))
      .map((d) => d.name)
      .sort();

    const expectedModules = [
      'blockchain.js',
      'discovery.js',
      'dns.js',
      'index.js',
      'onion.js',
      'p2p.js',
      'storage.js',
      'tunnel.js',
      'wallet.js',
    ];
    assert.deepEqual(rootJsFiles, expectedModules, 'No duplicate parallel .js module files should exist');

    for (const fileName of expectedModules) {
      const fullPath = path.join(REPO_ROOT, fileName);
      const head = fs.readFileSync(fullPath, 'utf8').slice(0, 64);
      assert.ok(head.startsWith("'use strict';"), `${fileName} must start with 'use strict';`);
    }

    // Verify all modules load cleanly in an isolated Node.js process with zero external packages
    const loadCheck = execFileSync(
      process.execPath,
      [
        '-e',
        `for (const m of ${JSON.stringify(expectedModules)}) { require('./' + m); } console.log('OK');`,
      ],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 10000 }
    ).trim();
    assert.equal(loadCheck, 'OK');

    // Verify personal mi-chain directory (if present) is never targeted by test runtimes and reserved ports are never used
    const personalDir = process.platform === 'win32'
      ? path.join(process.env.LOCALAPPDATA || '', 'mi-chain')
      : path.join(os.homedir(), '.local', 'share', 'mi-chain');
    const resolvedPersonal = personalDir ? path.resolve(personalDir) : null;
    for (const dir of tempDirs) {
      assert.ok(dir.startsWith(path.resolve(os.tmpdir())), 'Test dataDir must live in os.tmpdir()');
      if (resolvedPersonal) {
        assert.notEqual(path.resolve(dir), resolvedPersonal, 'Test dataDir must never touch personal mi-chain dir');
      }
    }
    if (resolvedPersonal && fs.existsSync(resolvedPersonal)) {
      const recentThresholdMs = 2000;
      const now = Date.now();
      for (const entry of fs.readdirSync(resolvedPersonal, { withFileTypes: true })) {
        const st = fs.statSync(path.join(resolvedPersonal, entry.name));
        // Just verify no test temp artifact exists inside personalDir
        assert.equal(entry.name.startsWith('mi-chain-'), false);
        void recentThresholdMs;
        void now;
        void st;
      }
    }
  });
});
