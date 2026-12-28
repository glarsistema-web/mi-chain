'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Wallet } = require('../wallet');
const { DistributedStorage, sha256 } = require('../storage');
const {
  Blockchain,
  Block,
  TX_TYPES,
  extractBlockHeader,
  computeMerkleProof,
} = require('../blockchain');
const { P2PNode } = require('../p2p');
const { createNodeRuntime } = require('../index');

const SILENT_LOGGER = Object.freeze({
  log() {},
  info() {},
  warn() {},
  error() {},
});

const tempDirs = [];

function makeTempDir(prefix = 'mi-chain-challenger-') {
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
      const t = setTimeout(r, 30);
      t.unref();
    });
  }
  throw new Error(`Timeout (${timeoutMs}ms) waiting for ${label}`);
}

describe('Gate 2 Challenger Regressions', () => {
  it('REG-1: replaceHeaders rejects spoofed genesis header with inflated difficulty', () => {
    const owner = Wallet.generate();
    const full = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 });
    full.minePendingTransactions(owner.address);
    full.minePendingTransactions(owner.address);

    const light = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 });
    const initialSync = light.replaceHeaders(full.exportHeadersJSON().headers);
    assert.equal(initialSync.replaced, true);
    assert.equal(light.getHeaderHeight(), 2);

    const spoofedGenesis = {
      ...extractBlockHeader(light.chain[0]),
      difficulty: 50,
    };
    const res = light.replaceHeaders([spoofedGenesis]);
    assert.equal(res.replaced, false, 'Spoofed genesis header with non-genesis difficulty must be rejected');
    assert.equal(light.getHeaderHeight(), 2);
  });

  it('REG-2: P2P Light node completes multi-page (>500 blocks) reorg header sync', async () => {
    const dirFull = makeTempDir('mi-chain-reg2-full-');
    const dirLight = makeTempDir('mi-chain-reg2-light-');
    const networkId = `reg2-${Date.now()}`;

    const wFull = Wallet.generate();
    const wFork = Wallet.generate();
    const fullBc = new Blockchain({ difficulty: 0, minBlockIntervalMs: 0 });
    const lightBc = new Blockchain({ difficulty: 0, minBlockIntervalMs: 0 });

    for (let i = 0; i < 600; i += 1) {
      fullBc.minePendingTransactions(wFull.address);
    }
    for (let i = 0; i < 10; i += 1) {
      const b = lightBc.minePendingTransactions(wFork.address);
      lightBc.headers[i + 1] = extractBlockHeader(b);
    }

    const fullStorage = new DistributedStorage({ storageDir: path.join(dirFull, 'storage'), mode: 'full' });
    const lightStorage = new DistributedStorage({ storageDir: path.join(dirLight, 'storage'), mode: 'light' });

    const fullP2p = new P2PNode({
      host: '127.0.0.1',
      port: 0,
      wallet: wFull,
      networkId,
      blockchain: fullBc,
      storage: fullStorage,
      localMode: true,
      autoConnectDiscovered: false,
      logger: SILENT_LOGGER,
    });
    const lightP2p = new P2PNode({
      host: '127.0.0.1',
      port: 0,
      wallet: wFork,
      networkId,
      blockchain: lightBc,
      storage: lightStorage,
      localMode: true,
      autoConnectDiscovered: false,
      operationMode: 'light',
      profile: 'mobile',
      logger: SILENT_LOGGER,
    });

    await fullP2p.start();
    await lightP2p.start();

    try {
      await lightP2p.connectToPeer(`ws://127.0.0.1:${fullP2p.port}`);
      await waitFor(
        () => lightBc.getHeaderHeight() === 600,
        5000,
        'multi-page (>500) reorg header sync to height 600'
      );
      assert.equal(lightBc.getHeaderHeight(), 600);
      assert.equal(lightP2p.stats.securityBlockedCount, 0);
    } finally {
      await lightP2p.stop();
      await fullP2p.stop();
    }
  });

  it('REG-3a: rapid full -> light -> full toggle during active mining must not spawn duplicate concurrent mining loops', async () => {
    const dir = makeTempDir('mi-chain-reg3a-');
    const rt = createNodeRuntime(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: dir,
        profile: 'mobile',
        hybridMode: 'auto',
        charging: true,
        networkType: 'wifi',
        mineLoop: true,
        mineIntervalMs: 100,
        difficulty: 6,
        blockIntervalMs: 0,
        localMode: true,
      },
      { logger: SILENT_LOGGER }
    );

    let activeMineCalls = 0;
    let maxConcurrentMineCalls = 0;
    const origMine = rt.blockchain.minePendingTransactionsAsync.bind(rt.blockchain);
    rt.blockchain.minePendingTransactionsAsync = async (addr, opts) => {
      activeMineCalls += 1;
      maxConcurrentMineCalls = Math.max(maxConcurrentMineCalls, activeMineCalls);
      try {
        return await origMine(addr, opts);
      } finally {
        activeMineCalls -= 1;
      }
    };

    try {
      await rt.p2p.start();
      rt.miningController.start(100);
      await waitFor(() => activeMineCalls === 1, 2000, 'initial mining start');

      // Rapid full -> light -> full toggle while loop is yielded in minePendingTransactionsAsync
      rt.hybridModeController.applyDeviceState({ charging: false });
      rt.hybridModeController.applyDeviceState({ charging: true });

      await new Promise((r) => setTimeout(r, 80));
      assert.equal(maxConcurrentMineCalls, 1, 'Must never run two concurrent mining loops after rapid toggle');

      rt.hybridModeController.applyDeviceState({ charging: false });
      await waitFor(() => activeMineCalls === 0, 2000, 'mining loop stops after full -> light');
    } finally {
      await rt.miningController.shutdown();
      await rt.p2p.stop();
    }
  });

  it('REG-3b: miningController.shutdown() resolves promptly after stop() during sleepChunk', async () => {
    const dir = makeTempDir('mi-chain-reg3b-');
    const rt = createNodeRuntime(
      {
        host: '127.0.0.1',
        port: 0,
        dataDir: dir,
        profile: 'mobile',
        hybridMode: 'auto',
        charging: true,
        networkType: 'wifi',
        mineLoop: true,
        mineIntervalMs: 5000,
        difficulty: 1,
        blockIntervalMs: 0,
        localMode: true,
      },
      { logger: SILENT_LOGGER }
    );

    try {
      await rt.p2p.start();
      rt.miningController.start(5000);
      await waitFor(
        () => rt.blockchain.chain.length >= 2 && !rt.miningController.getStatus().miningNow,
        3000,
        'mining loop enters sleepChunk'
      );

      const t0 = Date.now();
      rt.hybridModeController.applyDeviceState({ charging: false });
      await rt.miningController.shutdown();
      const elapsed = Date.now() - t0;
      assert.ok(elapsed < 500, `shutdown() should resolve promptly without waiting 1500ms timeout (took ${elapsed}ms)`);
    } finally {
      await rt.p2p.stop();
    }
  });

  it('REG-4: applyVerifiedNameProof rejects duplicate REGISTER_NAME overwrite by non-owner in later block', () => {
    const owner = Wallet.generate();
    const attacker = Wallet.generate();
    const full = new Blockchain({ difficulty: 0, minBlockIntervalMs: 0 });
    full.minePendingTransactions(owner.address); // block 1

    const origHash = sha256('original-site');
    const regTx = full.createTransaction(
      {
        type: TX_TYPES.REGISTER_NAME,
        from: owner.address,
        name: 'target.chain',
        contentHash: origHash,
        nonce: 0,
      },
      owner
    );
    full.addTransaction(regTx);
    const b2 = full.minePendingTransactions(owner.address); // block 2

    const light = new Blockchain({ difficulty: 0, minBlockIntervalMs: 0 });
    light.replaceHeaders(full.exportHeadersJSON().headers);
    const mp2 = computeMerkleProof(b2.transactions, regTx.id);
    const first = light.applyVerifiedNameProof({
      tx: regTx,
      blockIndex: 2,
      txIndex: mp2.txIndex,
      merkleProof: mp2.proof,
    });
    assert.equal(first.applied, true);

    const dupTx = full.createTransaction(
      {
        type: TX_TYPES.REGISTER_NAME,
        from: attacker.address,
        name: 'target.chain',
        contentHash: sha256('hijacked-site'),
        nonce: 0,
      },
      attacker
    );
    const b3 = new Block({
      index: 3,
      timestamp: b2.timestamp + 10,
      transactions: [dupTx],
      previousHash: b2.hash,
      difficulty: 0,
    });
    b3.mineBlock(0);
    assert.equal(light.addHeader(extractBlockHeader(b3)).added, true);

    const mp3 = computeMerkleProof(b3.transactions, dupTx.id);
    const hijack = light.applyVerifiedNameProof({
      tx: dupTx,
      blockIndex: 3,
      txIndex: mp3.txIndex,
      merkleProof: mp3.proof,
    });
    assert.equal(hijack.applied, false, 'Duplicate REGISTER_NAME for already-verified domain must be rejected');
    assert.equal(light.resolveNameRecord('target.chain').contentHash, origHash);
  });
});
