'use strict';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { Wallet } = require('../wallet');
const { DistributedStorage, generateEncryptionKey, sha256 } = require('../storage');
const { Blockchain } = require('../blockchain');
const { P2PNode } = require('../p2p');
const { generateOnionKeyPair, decryptRelayEnvelope } = require('../onion');

const SILENT_LOGGER = Object.freeze({
  log() {},
  info() {},
  warn() {},
  error() {},
});

const tempDirs = [];

function makeTempDir(prefix = 'mi-chain-relay-test-') {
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
      const t = setTimeout(r, 35);
      t.unref();
    });
  }
  throw new Error(`Timeout (${timeoutMs}ms) waiting for ${label}`);
}

function createBareNode({
  dataDir,
  profile = 'pc',
  operationMode = 'full',
  networkId,
  maxMailboxPerPeer = 50,
  maxMailboxBytesPerPeer = 2 * 1024 * 1024,
  maxMailboxTotalBytes = 10 * 1024 * 1024,
}) {
  const wallet = Wallet.generate();
  const storage = new DistributedStorage({
    storageDir: path.join(dataDir, 'storage'),
    chunkSize: 65536,
    mode: operationMode,
  });
  const blockchain = new Blockchain({ difficulty: 1, minBlockIntervalMs: 0 });
  const p2p = new P2PNode({
    host: '127.0.0.1',
    port: 0,
    wallet,
    networkId,
    blockchain,
    storage,
    logger: SILENT_LOGGER,
    localMode: true,
    autoConnectDiscovered: false,
    pingIntervalMs: 1000,
    peerExchangeIntervalMs: 5000,
    profile,
    operationMode,
    maxMailboxPerPeer,
    maxMailboxBytesPerPeer,
    maxMailboxTotalBytes,
  });
  return { wallet, storage, blockchain, p2p };
}

describe('AC3: Hybrid PC-Relay Bridge ("Buzon de Paso", E2E Encryption, Attestation, Quotas, Chunk Relay)', () => {
  it('AC3: PEER_EXCHANGE discovery with signed ONION_KEY_ATTESTATION, anti-MITM tamper rejection, E2E live messaging & replay drop', async () => {
    const dirR = makeTempDir('mi-chain-r-');
    const dirA = makeTempDir('mi-chain-a-');
    const dirB = makeTempDir('mi-chain-b-');
    const networkId = `net-relay-1-${Date.now()}`;

    const R = createBareNode({ dataDir: dirR, profile: 'pc', operationMode: 'full', networkId });
    const A = createBareNode({ dataDir: dirA, profile: 'mobile', operationMode: 'light', networkId });
    const B = createBareNode({ dataDir: dirB, profile: 'pc', operationMode: 'full', networkId });

    await R.p2p.start();
    await A.p2p.start();
    await B.p2p.start();

    try {
      // Connect A -> R and B -> R (NO direct connection between A and B)
      await A.p2p.connectToPeer(`ws://127.0.0.1:${R.p2p.port}`);
      await B.p2p.connectToPeer(`ws://127.0.0.1:${R.p2p.port}`);

      await waitFor(
        () =>
          A.p2p.getKnownPeers().some((p) => p.nodeId === B.p2p.nodeId && p.onionPublicKey) &&
          B.p2p.getKnownPeers().some((p) => p.nodeId === A.p2p.nodeId && p.onionPublicKey),
        10000,
        'PEER_EXCHANGE discovery between A and B via R'
      );

      // Assert no direct WebSocket connection between A and B
      assert.deepEqual(A.p2p.getPeers().map((p) => p.nodeId), [R.p2p.nodeId]);
      assert.deepEqual(B.p2p.getPeers().map((p) => p.nodeId), [R.p2p.nodeId]);

      const bSeenByA = A.p2p.getKnownPeers().find((p) => p.nodeId === B.p2p.nodeId);
      assert.ok(bSeenByA.viaRelayNodeIds.includes(R.p2p.nodeId));
      assert.equal(bSeenByA.onionPublicKey, B.p2p.onionPublicKey);
      assert.ok(bSeenByA.onionKeySignature);

      // Tampered third-party onionPublicKey in gossip must be rejected & increment securityBlockedCount
      const rogueOnion = generateOnionKeyPair();
      const secBefore = A.p2p.stats.securityBlockedCount;
      const peerRFromA = Array.from(A.p2p.peers.values())[0];
      A.p2p._dispatchProtocolMessage(
        peerRFromA,
        'PEER_EXCHANGE',
        {
          peers: [
            {
              nodeId: B.p2p.nodeId,
              publicKey: B.p2p.publicKey,
              onionPublicKey: rogueOnion.publicKey, // tampered X25519 key!
              onionKeyTimestamp: bSeenByA.onionKeyTimestamp + 100,
              onionKeySignature: bSeenByA.onionKeySignature, // invalid sig for rogueOnion
              mode: 'full',
              profile: 'pc',
              relayCapable: true,
              viaRelayNodeIds: [R.p2p.nodeId],
            },
          ],
          ttl: 1,
          hops: [R.p2p.nodeId],
        },
        'tampered-px-1'
      );
      assert.ok(A.p2p.stats.securityBlockedCount > secBefore);
      assert.equal(
        A.p2p.getKnownPeers().find((p) => p.nodeId === B.p2p.nodeId).onionPublicKey,
        B.p2p.onionPublicKey,
        'Tampered onionPublicKey must NOT overwrite verified key'
      );

      // Spy on RELAY_SEND arriving at R to prove R never sees plaintext and cannot decrypt it
      let interceptedEnvelope = null;
      const origHandleRelaySend = R.p2p._handleRelaySend.bind(R.p2p);
      R.p2p._handleRelaySend = (peer, payload) => {
        interceptedEnvelope = payload && payload.envelope ? JSON.parse(JSON.stringify(payload.envelope)) : null;
        return origHandleRelaySend(peer, payload);
      };

      const secretText = `SECRET-E2E-PAYLOAD-${Date.now()}-NO-RELAY-ACCESS`;
      const receivedOnB = [];
      B.p2p.on('relay:message', (evt) => receivedOnB.push(evt));

      const sendResult = await A.p2p.sendEncryptedViaRelay(B.p2p.nodeId, secretText, {
        relayNodeId: R.p2p.nodeId,
        timeoutMs: 5000,
      });
      assert.equal(sendResult.status, 'delivered');
      assert.equal(sendResult.relayNodeId, R.p2p.nodeId);

      assert.ok(interceptedEnvelope, 'Relay R must have seen the encrypted envelope');
      assert.equal(JSON.stringify(interceptedEnvelope).includes(secretText), false, 'Plaintext must never appear in relay envelope');

      // Relay R attempting to decrypt with its own private key must fail
      const rDecryptAttempt = decryptRelayEnvelope(interceptedEnvelope, R.p2p._onionPrivateKey);
      assert.equal(rDecryptAttempt.valid, false);
      assert.equal(R.p2p.getReceivedRelayMessages().length, 0);

      await waitFor(() => receivedOnB.length === 1, 5000, 'B receives E2E relay message');
      assert.equal(receivedOnB[0].fromNodeId, A.p2p.nodeId);
      assert.equal(receivedOnB[0].msgId, sendResult.msgId);
      assert.equal(receivedOnB[0].body, secretText);

      // Replay the exact same envelope to B -> dropped without duplicate delivery
      const replaysBefore = B.p2p.stats.relayDroppedReplays;
      const peerRFromB = Array.from(B.p2p.peers.values())[0];
      B.p2p._handleRelayDeliver(peerRFromB, { envelope: interceptedEnvelope });
      assert.equal(B.p2p.stats.relayDroppedReplays, replaysBefore + 1);
      assert.equal(B.p2p.getReceivedRelayMessages().length, 1);
    } finally {
      await B.p2p.stop();
      await A.p2p.stop();
      await R.p2p.stop();
    }
  });

  it('AC3: Store-and-forward mailbox ("buzon de paso"), per-peer quota isolation, authenticated RELAY_POLL & E2E chunk transfer', async () => {
    const dirR = makeTempDir('mi-chain-r2-');
    const dirA = makeTempDir('mi-chain-a2-');
    const dirB = makeTempDir('mi-chain-b2-');
    const dirC = makeTempDir('mi-chain-c2-');
    const networkId = `net-relay-2-${Date.now()}`;

    // Configure bounded per-peer mailbox quota on R to verify isolation
    const R = createBareNode({
      dataDir: dirR,
      profile: 'pc',
      operationMode: 'full',
      networkId,
      maxMailboxPerPeer: 2,
      maxMailboxBytesPerPeer: 32 * 1024,
      maxMailboxTotalBytes: 128 * 1024,
    });
    const A = createBareNode({ dataDir: dirA, profile: 'mobile', operationMode: 'light', networkId });
    const B = createBareNode({ dataDir: dirB, profile: 'pc', operationMode: 'full', networkId });
    const C = createBareNode({ dataDir: dirC, profile: 'mobile', operationMode: 'light', networkId });

    await R.p2p.start();
    await A.p2p.start();
    await B.p2p.start();
    await C.p2p.start();

    try {
      await A.p2p.connectToPeer(`ws://127.0.0.1:${R.p2p.port}`);
      await B.p2p.connectToPeer(`ws://127.0.0.1:${R.p2p.port}`);
      await C.p2p.connectToPeer(`ws://127.0.0.1:${R.p2p.port}`);

      await waitFor(
        () =>
          A.p2p.getKnownPeers().some((p) => p.nodeId === B.p2p.nodeId && p.onionPublicKey) &&
          A.p2p.getKnownPeers().some((p) => p.nodeId === C.p2p.nodeId && p.onionPublicKey),
        10000,
        'A learns B and C via R'
      );

      // Disconnect B and C so both are offline behind NAT
      for (const peer of Array.from(B.p2p.peers.values())) {
        B.p2p._closePeer(peer, 1000, 'offline test');
      }
      for (const peer of Array.from(C.p2p.peers.values())) {
        C.p2p._closePeer(peer, 1000, 'offline test');
      }
      await waitFor(() => R.p2p.getPeers().length === 1, 5000, 'only A remains connected to R');

      // Queue offline message for B -> status: 'queued'
      const offlineMsg = { text: 'offline-mailbox-hello', seq: 1 };
      const qRes = await A.p2p.sendEncryptedViaRelay(B.p2p.nodeId, offlineMsg, {
        relayNodeId: R.p2p.nodeId,
        timeoutMs: 5000,
      });
      assert.equal(qRes.status, 'queued');
      assert.equal(R.p2p.getRelayStatus().mailboxMessages, 1);

      // Fill C's quota (maxMailboxPerPeer = 2) and verify 3rd message to C is rejected WITHOUT affecting B's mailbox
      const c1 = await A.p2p.sendEncryptedViaRelay(C.p2p.nodeId, 'c-msg-1', { relayNodeId: R.p2p.nodeId });
      const c2 = await A.p2p.sendEncryptedViaRelay(C.p2p.nodeId, 'c-msg-2', { relayNodeId: R.p2p.nodeId });
      assert.equal(c1.status, 'queued');
      assert.equal(c2.status, 'queued');

      await assert.rejects(
        () => A.p2p.sendEncryptedViaRelay(C.p2p.nodeId, 'c-msg-3-over-quota', { relayNodeId: R.p2p.nodeId }),
        (err) => err && err.reason === 'MAILBOX_PEER_QUOTA_EXCEEDED'
      );

      // Reconnect B -> auto-drain on handshake delivers offlineMsg
      const deliveredToB = [];
      B.p2p.on('relay:message', (evt) => deliveredToB.push(evt));
      await B.p2p.connectToPeer(`ws://127.0.0.1:${R.p2p.port}`);
      await waitFor(() => deliveredToB.length === 1, 5000, 'B receives queued mailbox message on reconnect');
      assert.deepEqual(deliveredToB[0].body, offlineMsg);

      // Explicit authenticated RELAY_POLL from B returns 0 extra messages now, and spoofed poll for C is blocked
      assert.equal(B.p2p.pollRelayMailbox(R.p2p.nodeId), 1);
      const rSecBefore = R.p2p.stats.securityBlockedCount;
      const bToRPeer = Array.from(B.p2p.peers.values())[0];
      B.p2p.sendToPeer(bToRPeer, 'RELAY_POLL', { toNodeId: C.p2p.nodeId });
      await waitFor(() => R.p2p.stats.securityBlockedCount > rSecBefore, 5000, 'R blocks unauthorized RELAY_POLL');

      // E2E encrypted chunk transfer B -> R -> A (chunk stored ONLY on B, NOT on R)
      const fileData = Buffer.from('E2E-RELAY-CHUNK-TEST-'.repeat(4500), 'utf8'); // ~94 KB -> 2 chunks
      const fileKey = generateEncryptionKey();
      const stored = B.storage.storeBuffer(fileData, 'relay-doc.txt', fileKey);
      const chunk0Hash = stored.manifest.chunks[0].hash;
      const chunk0PlainCipher = B.storage.getChunk(chunk0Hash);

      assert.equal(R.storage.hasManifest(stored.contentHash), false);
      assert.equal(R.storage.hasChunk(chunk0Hash), false);

      const chunkRes = await A.p2p.requestChunkViaRelay(B.p2p.nodeId, chunk0Hash, {
        relayNodeId: R.p2p.nodeId,
        timeoutMs: 8000,
      });
      assert.equal(chunkRes.hash, chunk0Hash);
      assert.equal(chunkRes.fromNodeId, B.p2p.nodeId);
      assert.equal(chunkRes.buffer.equals(chunk0PlainCipher), true);
      assert.equal(sha256(chunkRes.buffer), chunk0Hash);
      assert.equal(R.storage.hasChunk(chunk0Hash), false, 'Relay R must never cache or store E2E relayed chunk');

      // Negative fast-fail { ok: false } when chunk does not exist on B
      const missingHash = sha256('nonexistent-chunk-on-b');
      const t0 = Date.now();
      await assert.rejects(
        () => A.p2p.requestChunkViaRelay(B.p2p.nodeId, missingHash, {
          relayNodeId: R.p2p.nodeId,
          timeoutMs: 8000,
        }),
        /CHUNK_NOT_IN_MANIFEST|CHUNK_NOT_FOUND/
      );
      assert.ok(Date.now() - t0 < 3000, 'Unavailable chunk via relay must fail fast without waiting full timeout');

      // Tampered chunk in CHUNK_RES -> rejected by SHA-256 verification on A
      const origReadChunk = B.storage.readNetworkChunk.bind(B.storage);
      B.storage.readNetworkChunk = (hash, opts) => {
        if (hash === chunk0Hash) {
          return Buffer.from('TAMPERED-RELAY-CHUNK-BYTES', 'utf8');
        }
        return origReadChunk(hash, opts);
      };

      const failBefore = A.p2p.stats.chunkVerificationFailures;
      await assert.rejects(
        () => A.p2p.requestChunkViaRelay(B.p2p.nodeId, chunk0Hash, {
          relayNodeId: R.p2p.nodeId,
          timeoutMs: 5000,
        }),
        /SHA-256 verification failed/
      );
      assert.equal(A.p2p.stats.chunkVerificationFailures, failBefore + 1);
    } finally {
      await C.p2p.stop();
      await B.p2p.stop();
      await A.p2p.stop();
      await R.p2p.stop();
    }
  });
});
