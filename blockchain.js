'use strict';

const {
  stableStringify,
  hashData,
  deriveAddress,
  verifySignature,
} = require('./wallet');

const TX_TYPES = Object.freeze({
  TRANSFER: 'TRANSFER',
  REGISTER_NAME: 'REGISTER_NAME',
  UPDATE_NAME: 'UPDATE_NAME',
  REWARD: 'REWARD',
});

const VALID_TX_TYPES = new Set(Object.values(TX_TYPES));

const DEFAULT_DIFFICULTY = 3;
const DEFAULT_MAX_BLOCK_SIZE = 1024 * 1024; // 1 MB
const DEFAULT_GAS_PER_BYTE = 10;
const DEFAULT_BASE_GAS = Object.freeze({
  TRANSFER: 210,
  REGISTER_NAME: 500,
  UPDATE_NAME: 300,
  REWARD: 0,
});
const DEFAULT_GAS_PRICE = 0.00001;
const DEFAULT_MINING_REWARD = 2;
const DEFAULT_BLOCK_INTERVAL_MS = 20 * 60 * 1000; // 1200000 ms (20 minutes)
const MAX_REWARD_SPLITS = 32;
const COIN_SCALE = 1e8;
const DEFAULT_GENESIS_TIMESTAMP = 1700000000000;
const MAX_BACKWARDS_TIMESTAMP_DRIFT_MS = 60000;

function roundCoins(value) {
  const rounded = Math.round(value * COIN_SCALE) / COIN_SCALE;
  return rounded === 0 ? 0 : rounded;
}

function splitRewardAmounts(totalReward, primaryMinerAddress, activeMiners = []) {
  const unique = [];
  const seen = new Set();
  const pushValid = (addr) => {
    if (typeof addr !== 'string') return;
    const norm = addr.trim().toLowerCase();
    if (!isValidAddress(norm) || seen.has(norm)) return;
    if (unique.length >= MAX_REWARD_SPLITS) return;
    seen.add(norm);
    unique.push(norm);
  };
  pushValid(primaryMinerAddress);
  if (Array.isArray(activeMiners)) {
    const others = [];
    for (const a of activeMiners) {
      if (typeof a === 'string') {
        const norm = a.trim().toLowerCase();
        if (isValidAddress(norm) && !seen.has(norm)) {
          others.push(norm);
        }
      }
    }
    others.sort();
    for (const a of others) pushValid(a);
  }
  const totalUnits = Math.round(roundCoins(totalReward) * COIN_SCALE);
  if (totalUnits <= 0 || unique.length === 0) return [];
  const count = unique.length;
  const baseUnits = Math.floor(totalUnits / count);
  const remainder = totalUnits - baseUnits * count;
  const payouts = [];
  for (let i = 0; i < count; i += 1) {
    const units = i === 0 ? baseUnits + remainder : baseUnits;
    if (units > 0) {
      payouts.push({
        address: unique[i],
        amount: roundCoins(units / COIN_SCALE),
      });
    }
  }
  return payouts;
}

const ADDRESS_REGEX = /^[a-f0-9]{40}$/;
const CONTENT_HASH_REGEX = /^[a-f0-9]{64}$/;
const VIRTUAL_NAME_REGEX = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/;

const FORBIDDEN_IP_KEYS = new Set([
  // IP & network metadata keys
  'ip',
  'ipv4',
  'ipv6',
  'ipaddress',
  'addressip',
  'host',
  'hostname',
  'realip',
  'peerip',
  'remoteip',
  'remoteaddress',
  'clientip',
  'serverip',
  'publicip',
  'privateip',
  'localip',
  'nodeip',
  'sourceip',
  'listenip',
  'endpoint',
  'networkinterfaces',
  'interfaces',
  // Command execution keys
  'cmd',
  'command',
  'exec',
  'shell',
  'eval',
  'spawn',
  'script',
  'code',
  // Local path & OS/system info keys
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
]);

function isValidAddress(addr) {
  return typeof addr === 'string' && ADDRESS_REGEX.test(addr);
}

function isValidContentHash(hash) {
  return typeof hash === 'string' && CONTENT_HASH_REGEX.test(hash);
}

function normalizeVirtualName(name) {
  if (typeof name !== 'string') {
    return null;
  }
  const normalized = name.trim().toLowerCase();
  return normalized.length === 0 ? null : normalized;
}

function isIPv4Literal(name) {
  const labels = name.split('.');
  if (labels.length !== 4) {
    return false;
  }
  return labels.every((label) => {
    if (!/^\d+$/.test(label)) {
      return false;
    }
    const octet = Number(label);
    return Number.isInteger(octet) && octet >= 0 && octet <= 255;
  });
}

function isValidVirtualName(name) {
  if (typeof name !== 'string') {
    return false;
  }
  const normalized = name.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 63) {
    return false;
  }
  if (/\s/.test(normalized)) {
    return false;
  }
  if (normalized.includes('://') || normalized.includes(':')) {
    return false;
  }
  if (normalized.includes('..')) {
    return false;
  }
  if (
    normalized.startsWith('.') ||
    normalized.endsWith('.') ||
    normalized.startsWith('-') ||
    normalized.endsWith('-')
  ) {
    return false;
  }
  if (!VIRTUAL_NAME_REGEX.test(normalized)) {
    return false;
  }
  if (isIPv4Literal(normalized)) {
    return false;
  }
  const labels = normalized.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.startsWith('-') || label.endsWith('-')) {
      return false;
    }
  }
  return true;
}

function normalizeForbiddenKey(key) {
  return String(key).toLowerCase().replace(/[_-]/g, '');
}

function findForbiddenDataKey(value, seen = new WeakSet()) {
  if (value === null || typeof value !== 'object') {
    return null;
  }
  if (seen.has(value)) {
    return null;
  }
  seen.add(value);

  const target =
    !Array.isArray(value) && typeof value.toJSON === 'function'
      ? value.toJSON()
      : value;

  if (target === null || typeof target !== 'object') {
    return null;
  }
  if (target !== value) {
    return findForbiddenDataKey(target, seen);
  }

  if (Array.isArray(target)) {
    for (const item of target) {
      const found = findForbiddenDataKey(item, seen);
      if (found !== null) {
        return found;
      }
    }
    return null;
  }

  for (const key of Object.keys(target)) {
    if (FORBIDDEN_IP_KEYS.has(normalizeForbiddenKey(key))) {
      return key;
    }
    const found = findForbiddenDataKey(target[key], seen);
    if (found !== null) {
      return found;
    }
  }
  return null;
}

function normalizeBaseGasMap(baseGasMap) {
  if (!baseGasMap || typeof baseGasMap !== 'object') {
    throw new TypeError('baseGasMap must be an object');
  }
  const normalized = {};
  for (const type of Object.values(TX_TYPES)) {
    const val = baseGasMap[type];
    if (typeof val !== 'number' || !Number.isFinite(val) || val < 0) {
      throw new RangeError(`Invalid base gas for transaction type ${type}`);
    }
    normalized[type] = val;
  }
  if (normalized.REWARD !== 0) {
    throw new RangeError('Base gas for REWARD transactions must be 0');
  }
  return Object.freeze(normalized);
}

function buildGasPayload(tx, fallbackGasPrice = DEFAULT_GAS_PRICE) {
  const isReward = tx.type === TX_TYPES.REWARD;
  const rawName = tx.name;
  const normalizedName =
    rawName === undefined || rawName === null || rawName === ''
      ? null
      : typeof rawName === 'string'
        ? rawName.trim().toLowerCase() || null
        : rawName;
  const rawContentHash = tx.contentHash;
  const normalizedContentHash =
    rawContentHash === undefined ||
    rawContentHash === null ||
    rawContentHash === ''
      ? null
      : typeof rawContentHash === 'string'
        ? rawContentHash.trim().toLowerCase() || null
        : rawContentHash;

  return {
    type: tx.type,
    from: isReward ? 'NETWORK' : tx.from ?? null,
    to: tx.to ?? null,
    amount: tx.amount === undefined || tx.amount === null ? 0 : tx.amount,
    name: normalizedName,
    contentHash: normalizedContentHash,
    data: tx.data === undefined ? null : tx.data,
    nonce: tx.nonce === undefined || tx.nonce === null ? 0 : tx.nonce,
    timestamp: tx.timestamp === undefined || tx.timestamp === null ? 0 : tx.timestamp,
    publicKey: isReward ? null : tx.publicKey ?? null,
    gasPrice: isReward ? 0 : fallbackGasPrice,
  };
}

function calculateGas(tx, options = {}) {
  if (!tx || typeof tx !== 'object') {
    throw new TypeError('Transaction must be an object');
  }
  if (!VALID_TX_TYPES.has(tx.type)) {
    throw new Error(`Invalid transaction type: ${tx.type}`);
  }

  if (tx.type === TX_TYPES.REWARD) {
    return {
      byteSize: 0,
      baseGas: 0,
      gasPerByte: 0,
      gas: 0,
      gasPrice: 0,
      fee: 0,
    };
  }

  const gasPerByte =
    options.gasPerByte !== undefined ? options.gasPerByte : DEFAULT_GAS_PER_BYTE;
  const baseGasMap =
    options.baseGasMap !== undefined ? options.baseGasMap : DEFAULT_BASE_GAS;
  const effectiveGasPrice =
    options.gasPrice !== undefined
      ? options.gasPrice
      : tx.gasPrice !== undefined && tx.gasPrice !== null
        ? tx.gasPrice
        : DEFAULT_GAS_PRICE;

  if (typeof gasPerByte !== 'number' || !Number.isFinite(gasPerByte) || gasPerByte < 0) {
    throw new RangeError('gasPerByte must be a non-negative finite number');
  }
  if (
    typeof effectiveGasPrice !== 'number' ||
    !Number.isFinite(effectiveGasPrice) ||
    effectiveGasPrice < 0
  ) {
    throw new RangeError('gasPrice must be a non-negative finite number');
  }
  const baseGas = baseGasMap[tx.type];
  if (typeof baseGas !== 'number' || !Number.isFinite(baseGas) || baseGas < 0) {
    throw new RangeError(`Invalid baseGas for transaction type ${tx.type}`);
  }

  const basePayload = buildGasPayload(tx, effectiveGasPrice);
  const byteSize = Buffer.byteLength(stableStringify(basePayload), 'utf8');
  const gas = baseGas + byteSize * gasPerByte;
  const fee = roundCoins(gas * effectiveGasPrice);

  return {
    byteSize,
    baseGas,
    gasPerByte,
    gas,
    gasPrice: effectiveGasPrice,
    fee,
  };
}

class Transaction {
  constructor({
    type,
    from = null,
    to = null,
    amount = 0,
    name = null,
    contentHash = null,
    data = null,
    nonce = 0,
    timestamp = Date.now(),
    publicKey = null,
    byteSize = null,
    gas = null,
    gasPrice = null,
    fee = null,
    id = null,
    signature = null,
  } = {}) {
    this.type = type;
    this.from = type === TX_TYPES.REWARD ? (from === null ? 'NETWORK' : from) : from;
    this.to = to === undefined ? null : to;
    this.amount = amount === undefined || amount === null ? 0 : amount;
    this.name =
      name === undefined || name === null || name === ''
        ? null
        : typeof name === 'string'
          ? name.trim().toLowerCase() || null
          : name;
    this.contentHash =
      contentHash === undefined || contentHash === null || contentHash === ''
        ? null
        : typeof contentHash === 'string'
          ? contentHash.trim().toLowerCase() || null
          : contentHash;
    this.data = data === undefined ? null : data;
    this.nonce = nonce === undefined || nonce === null ? 0 : nonce;
    this.timestamp = timestamp;
    this.publicKey = type === TX_TYPES.REWARD ? publicKey : publicKey ?? null;
    this.gasPrice =
      type === TX_TYPES.REWARD
        ? gasPrice === null || gasPrice === undefined
          ? 0
          : gasPrice
        : gasPrice === null || gasPrice === undefined
          ? DEFAULT_GAS_PRICE
          : gasPrice;

    const hasExplicitGas =
      byteSize !== null &&
      byteSize !== undefined &&
      gas !== null &&
      gas !== undefined &&
      fee !== null &&
      fee !== undefined;

    if (hasExplicitGas) {
      this.byteSize = byteSize;
      this.gas = gas;
      this.fee = fee;
    } else if (VALID_TX_TYPES.has(this.type)) {
      const computed = calculateGas(this, { gasPrice: this.gasPrice });
      this.byteSize = byteSize !== null && byteSize !== undefined ? byteSize : computed.byteSize;
      this.gas = gas !== null && gas !== undefined ? gas : computed.gas;
      this.fee = fee !== null && fee !== undefined ? fee : computed.fee;
    } else {
      this.byteSize = byteSize ?? 0;
      this.gas = gas ?? 0;
      this.fee = fee ?? 0;
    }

    this.signature = signature === undefined ? null : signature;
    this.id = id !== null && id !== undefined ? id : this.calculateId();
  }

  getGasPayload() {
    return buildGasPayload(this, this.gasPrice);
  }

  getSigningPayload() {
    const base = this.getGasPayload();
    return {
      ...base,
      byteSize: this.byteSize,
      gas: this.gas,
      gasPrice: this.gasPrice,
      fee: this.fee,
    };
  }

  calculateId() {
    return hashData(this.getSigningPayload());
  }

  computeGas(gasOptions = {}) {
    if (this.type === TX_TYPES.REWARD) {
      this.publicKey = null;
      this.gasPrice = 0;
      this.byteSize = 0;
      this.gas = 0;
      this.fee = 0;
      this.id = this.calculateId();
      return this;
    }

    const effectiveGasPrice =
      gasOptions.gasPrice !== undefined ? gasOptions.gasPrice : this.gasPrice;
    const computed = calculateGas(this, {
      ...gasOptions,
      gasPrice: effectiveGasPrice,
    });
    this.gasPrice = computed.gasPrice;
    this.byteSize = computed.byteSize;
    this.gas = computed.gas;
    this.fee = computed.fee;
    this.id = this.calculateId();
    return this;
  }

  sign(wallet, gasOptions = {}) {
    if (this.type === TX_TYPES.REWARD) {
      throw new Error('REWARD transactions cannot be signed');
    }
    if (
      !wallet ||
      typeof wallet !== 'object' ||
      typeof wallet.address !== 'string' ||
      typeof wallet.publicKey !== 'string'
    ) {
      throw new TypeError('Valid wallet instance is required to sign transaction');
    }
    if (!this.from) {
      this.from = wallet.address;
    }
    if (wallet.address !== this.from) {
      throw new Error('Wallet address does not match transaction sender');
    }
    this.publicKey = wallet.publicKey;
    this.computeGas(gasOptions);

    if (typeof wallet.signTransaction === 'function') {
      this.signature = wallet.signTransaction(this);
    } else if (typeof wallet.sign === 'function') {
      this.signature = wallet.sign(this.getSigningPayload());
    } else {
      throw new TypeError('Wallet must provide signTransaction() or sign()');
    }
    return this;
  }

  validateDetailed({
    gasPerByte = DEFAULT_GAS_PER_BYTE,
    baseGasMap = DEFAULT_BASE_GAS,
    gasPrice = DEFAULT_GAS_PRICE,
    requireExpectedGasConfig = false,
  } = {}) {
    if (!VALID_TX_TYPES.has(this.type)) {
      return { valid: false, reason: `Invalid transaction type: ${this.type}` };
    }
    if (!Number.isInteger(this.nonce) || this.nonce < 0) {
      return { valid: false, reason: 'Transaction nonce must be a non-negative integer' };
    }
    if (
      typeof this.timestamp !== 'number' ||
      !Number.isFinite(this.timestamp) ||
      this.timestamp < 0
    ) {
      return { valid: false, reason: 'Transaction timestamp must be a non-negative finite number' };
    }

    if (this.type === TX_TYPES.REWARD) {
      if (this.from !== 'NETWORK') {
        return { valid: false, reason: 'REWARD transaction sender must be NETWORK' };
      }
      if (!isValidAddress(this.to)) {
        return { valid: false, reason: 'REWARD transaction recipient must be a valid address' };
      }
      if (typeof this.amount !== 'number' || !Number.isFinite(this.amount) || this.amount <= 0) {
        return { valid: false, reason: 'REWARD transaction amount must be a positive finite number' };
      }
      if (
        this.fee !== 0 ||
        this.gas !== 0 ||
        this.gasPrice !== 0 ||
        this.byteSize !== 0
      ) {
        return { valid: false, reason: 'REWARD transaction gas, byteSize, gasPrice, and fee must be 0' };
      }
      if (this.publicKey !== null || this.signature !== null) {
        return { valid: false, reason: 'REWARD transaction must not have publicKey or signature' };
      }
      if (this.name !== null || this.contentHash !== null) {
        return { valid: false, reason: 'REWARD transaction must not include name or contentHash' };
      }
      if (typeof this.id !== 'string' || this.id !== this.calculateId()) {
        return { valid: false, reason: 'REWARD transaction id mismatch' };
      }
      return { valid: true, reason: null };
    }

    // Non-REWARD checks
    if (typeof this.publicKey !== 'string' || this.publicKey.length === 0) {
      return { valid: false, reason: 'Transaction publicKey is required' };
    }
    if (!isValidAddress(this.from)) {
      return { valid: false, reason: 'Transaction sender address is invalid' };
    }
    let derivedFrom;
    try {
      derivedFrom = deriveAddress(this.publicKey);
    } catch {
      return { valid: false, reason: 'Transaction publicKey is malformed' };
    }
    if (derivedFrom !== this.from) {
      return { valid: false, reason: 'Transaction publicKey does not match sender address' };
    }

    if (
      typeof this.gasPrice !== 'number' ||
      !Number.isFinite(this.gasPrice) ||
      this.gasPrice < 0
    ) {
      return { valid: false, reason: 'Transaction gasPrice must be a non-negative finite number' };
    }
    if (requireExpectedGasConfig && this.gasPrice !== gasPrice) {
      return {
        valid: false,
        reason: `Transaction gasPrice (${this.gasPrice}) does not match expected gasPrice (${gasPrice})`,
      };
    }

    const effectiveGasPrice = requireExpectedGasConfig ? gasPrice : this.gasPrice;
    let expectedGas;
    try {
      expectedGas = calculateGas(this, {
        gasPerByte,
        baseGasMap,
        gasPrice: effectiveGasPrice,
      });
    } catch (err) {
      return { valid: false, reason: err.message };
    }

    if (
      this.byteSize !== expectedGas.byteSize ||
      this.gas !== expectedGas.gas ||
      this.fee !== expectedGas.fee
    ) {
      return { valid: false, reason: 'Transaction gas, byteSize, or fee does not match calculation' };
    }

    if (typeof this.id !== 'string' || this.id !== this.calculateId()) {
      return { valid: false, reason: 'Transaction id mismatch' };
    }

    if (typeof this.signature !== 'string' || this.signature.length === 0) {
      return { valid: false, reason: 'Transaction signature is required' };
    }
    if (!verifySignature(this.publicKey, this.getSigningPayload(), this.signature)) {
      return { valid: false, reason: 'Transaction signature is invalid' };
    }

    const forbiddenKey = findForbiddenDataKey(this.data);
    if (forbiddenKey !== null) {
      return {
        valid: false,
        reason: `Forbidden IP/system/command metadata key in transaction data: '${forbiddenKey}'`,
      };
    }

    if (this.type === TX_TYPES.TRANSFER) {
      if (!isValidAddress(this.to)) {
        return { valid: false, reason: 'TRANSFER recipient must be a valid address' };
      }
      if (typeof this.amount !== 'number' || !Number.isFinite(this.amount) || this.amount <= 0) {
        return { valid: false, reason: 'TRANSFER amount must be a positive finite number' };
      }
      if (roundCoins(this.amount) !== this.amount) {
        return { valid: false, reason: 'TRANSFER amount must have at most 8 decimal places' };
      }
    } else if (
      this.type === TX_TYPES.REGISTER_NAME ||
      this.type === TX_TYPES.UPDATE_NAME
    ) {
      if (this.to !== null) {
        return { valid: false, reason: `${this.type} transaction must not set recipient 'to'` };
      }
      if (this.amount !== 0) {
        return { valid: false, reason: `${this.type} transaction amount must be 0` };
      }
      if (!isValidVirtualName(this.name)) {
        return { valid: false, reason: `Invalid virtual domain name: ${this.name}` };
      }
      if (!isValidContentHash(this.contentHash)) {
        return { valid: false, reason: `Invalid contentHash: ${this.contentHash}` };
      }
      if (
        this.data &&
        typeof this.data === 'object' &&
        !Array.isArray(this.data) &&
        this.data.publicReadKey !== undefined &&
        this.data.publicReadKey !== null &&
        !isValidContentHash(this.data.publicReadKey)
      ) {
        return {
          valid: false,
          reason: 'Invalid data.publicReadKey: must be a 64-char lowercase hex string',
        };
      }
    }

    return { valid: true, reason: null };
  }

  isValid(options = {}) {
    return this.validateDetailed(options).valid;
  }

  getSizeBytes() {
    return Buffer.byteLength(stableStringify(this.toJSON()), 'utf8');
  }

  toJSON() {
    return {
      id: this.id,
      type: this.type,
      from: this.from,
      to: this.to,
      amount: this.amount,
      name: this.name,
      contentHash: this.contentHash,
      data: this.data,
      nonce: this.nonce,
      timestamp: this.timestamp,
      publicKey: this.publicKey,
      byteSize: this.byteSize,
      gas: this.gas,
      gasPrice: this.gasPrice,
      fee: this.fee,
      signature: this.signature,
    };
  }

  static fromJSON(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new TypeError('Transaction JSON must be a plain object');
    }
    return new Transaction(obj);
  }
}

function calculateMerkleRoot(transactions) {
  if (!Array.isArray(transactions) || transactions.length === 0) {
    return hashData('');
  }
  let level = transactions.map((tx) => {
    if (tx instanceof Transaction) {
      return typeof tx.id === 'string' && tx.id.length > 0 ? tx.id : tx.calculateId();
    }
    const parsed = Transaction.fromJSON(tx);
    return typeof parsed.id === 'string' && parsed.id.length > 0
      ? parsed.id
      : parsed.calculateId();
  });

  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(hashData(left + right));
    }
    level = next;
  }
  return level[0];
}

function calculateHeaderHash(header) {
  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    throw new TypeError('Header must be a plain object');
  }
  return hashData({
    headerVersion: 2,
    index: header.index,
    timestamp: header.timestamp,
    previousHash: header.previousHash,
    merkleRoot: header.merkleRoot,
    nonce: header.nonce,
    difficulty: header.difficulty,
  });
}

function extractBlockHeader(block) {
  if (!block || typeof block !== 'object' || Array.isArray(block)) {
    throw new TypeError('Block must be an object');
  }
  const headerVersion = block.index === 0 ? 1 : (block.headerVersion === 2 ? 2 : 1);
  const txCount = Array.isArray(block.transactions)
    ? block.transactions.length
    : Number.isInteger(block.txCount) && block.txCount >= 0
      ? block.txCount
      : 0;

  const header = {
    headerVersion,
    index: block.index,
    timestamp: block.timestamp,
    previousHash: block.previousHash,
    merkleRoot: block.merkleRoot,
    nonce: block.nonce,
    difficulty: block.difficulty,
    hash: block.hash,
    txCount,
  };

  if (block.index > 0 && headerVersion !== 2 && Array.isArray(block.transactions)) {
    header.transactions = block.transactions.map((tx) =>
      typeof tx.toJSON === 'function' ? tx.toJSON() : tx
    );
  }

  return header;
}

function computeMerkleProof(transactions, txId) {
  if (
    !Array.isArray(transactions) ||
    transactions.length === 0 ||
    typeof txId !== 'string' ||
    txId.length === 0
  ) {
    return null;
  }

  let level = transactions.map((tx) => {
    if (tx instanceof Transaction) {
      return typeof tx.id === 'string' && tx.id.length > 0 ? tx.id : tx.calculateId();
    }
    const parsed = Transaction.fromJSON(tx);
    return typeof parsed.id === 'string' && parsed.id.length > 0
      ? parsed.id
      : parsed.calculateId();
  });

  const txIndex = level.indexOf(txId);
  if (txIndex === -1) {
    return null;
  }

  const proof = [];
  let idx = txIndex;

  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      if (i === idx || i + 1 === idx) {
        if (idx % 2 === 0) {
          proof.push({ side: 'right', hash: right });
        } else {
          proof.push({ side: 'left', hash: left });
        }
      }
      next.push(hashData(left + right));
    }
    idx = Math.floor(idx / 2);
    level = next;
  }

  return { txIndex, proof };
}

function verifyMerkleProof(txId, merkleRoot, proof, txIndex = null) {
  if (!isValidContentHash(txId) || !isValidContentHash(merkleRoot) || !Array.isArray(proof)) {
    return false;
  }

  const checkIndex = txIndex !== null && txIndex !== undefined;
  let idx = 0;
  if (checkIndex) {
    if (!Number.isInteger(txIndex) || txIndex < 0) {
      return false;
    }
    idx = txIndex;
  }

  let current = txId;
  for (const step of proof) {
    if (!step || typeof step !== 'object' || Array.isArray(step)) {
      return false;
    }
    if (step.side !== 'left' && step.side !== 'right') {
      return false;
    }
    if (!isValidContentHash(step.hash)) {
      return false;
    }
    if (checkIndex) {
      const expectedSide = idx % 2 === 0 ? 'right' : 'left';
      if (step.side !== expectedSide) {
        return false;
      }
      idx = Math.floor(idx / 2);
    }
    current =
      step.side === 'left'
        ? hashData(step.hash + current)
        : hashData(current + step.hash);
  }

  if (checkIndex && idx !== 0) {
    return false;
  }

  return current === merkleRoot;
}

class Block {
  constructor({
    index = 0,
    timestamp = Date.now(),
    transactions = [],
    previousHash = '0'.repeat(64),
    nonce = 0,
    difficulty = DEFAULT_DIFFICULTY,
    merkleRoot = null,
    hash = null,
    headerVersion = null,
  } = {}) {
    if (!Array.isArray(transactions)) {
      throw new TypeError('Block transactions must be an array');
    }
    if (index === 0) {
      if (headerVersion !== null && headerVersion !== undefined && headerVersion !== 1) {
        throw new RangeError(`Genesis block headerVersion must be 1, got ${headerVersion}`);
      }
      this.headerVersion = 1;
    } else if (headerVersion === null || headerVersion === undefined) {
      this.headerVersion = 2;
    } else if (headerVersion === 1 || headerVersion === 2) {
      this.headerVersion = headerVersion;
    } else {
      throw new RangeError(`Unsupported block headerVersion: ${headerVersion}`);
    }

    this.index = index;
    this.timestamp = timestamp;
    this.transactions = transactions.map((tx) =>
      tx instanceof Transaction ? tx : Transaction.fromJSON(tx)
    );
    this.previousHash = previousHash;
    this.nonce = nonce;
    this.difficulty = difficulty;
    this.merkleRoot =
      merkleRoot !== null && merkleRoot !== undefined
        ? merkleRoot
        : calculateMerkleRoot(this.transactions);
    this.hash = hash !== null && hash !== undefined ? hash : this.calculateHash();
  }

  calculateHash() {
    if (this.index > 0 && this.headerVersion === 2) {
      return calculateHeaderHash(this);
    }
    return hashData({
      index: this.index,
      timestamp: this.timestamp,
      previousHash: this.previousHash,
      merkleRoot: this.merkleRoot,
      nonce: this.nonce,
      difficulty: this.difficulty,
      transactions: this.transactions.map((tx) => tx.toJSON()),
    });
  }

  getSizeBytes() {
    return Buffer.byteLength(stableStringify(this.toJSON()), 'utf8');
  }

  mineBlock(difficulty = this.difficulty) {
    if (!Number.isInteger(difficulty) || difficulty < 0) {
      throw new RangeError('difficulty must be a non-negative integer');
    }
    this.difficulty = difficulty;
    this.merkleRoot = calculateMerkleRoot(this.transactions);
    const target = '0'.repeat(difficulty);
    this.nonce = 0;
    this.hash = this.calculateHash();
    while (!this.hash.startsWith(target)) {
      this.nonce += 1;
      this.hash = this.calculateHash();
    }
    return this;
  }

  async mineBlockAsync(
    difficulty = this.difficulty,
    { yieldEvery = 2000, shouldStop = () => false } = {}
  ) {
    if (!Number.isInteger(difficulty) || difficulty < 0) {
      throw new RangeError('difficulty must be a non-negative integer');
    }
    if (!Number.isInteger(yieldEvery) || yieldEvery < 1) {
      throw new RangeError('yieldEvery must be a positive integer');
    }
    const checkStop = typeof shouldStop === 'function' ? shouldStop : () => false;

    this.difficulty = difficulty;
    this.merkleRoot = calculateMerkleRoot(this.transactions);
    const target = '0'.repeat(difficulty);
    const startTime = process.hrtime.bigint();
    const elapsedMs = () => Number(process.hrtime.bigint() - startTime) / 1e6;

    this.nonce = 0;
    let hashesTried = 0;

    if (checkStop()) {
      return {
        mined: false,
        cancelled: true,
        hashesTried,
        durationMs: elapsedMs(),
      };
    }

    while (true) {
      this.hash = this.calculateHash();
      hashesTried += 1;

      if (this.hash.startsWith(target)) {
        return {
          mined: true,
          cancelled: false,
          hashesTried,
          durationMs: elapsedMs(),
          block: this,
        };
      }

      this.nonce += 1;
      if (hashesTried % yieldEvery === 0) {
        await new Promise((resolve) => setImmediate(resolve));
        if (checkStop()) {
          return {
            mined: false,
            cancelled: true,
            hashesTried,
            durationMs: elapsedMs(),
          };
        }
      }
    }
  }

  toJSON() {
    const obj = {
      index: this.index,
      timestamp: this.timestamp,
      transactions: this.transactions.map((tx) => tx.toJSON()),
      previousHash: this.previousHash,
      nonce: this.nonce,
      difficulty: this.difficulty,
      merkleRoot: this.merkleRoot,
      hash: this.hash,
    };
    if (this.index > 0 && this.headerVersion === 2) {
      obj.headerVersion = 2;
    }
    return obj;
  }

  static fromJSON(obj) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      throw new TypeError('Block JSON must be a plain object');
    }
    if (!Array.isArray(obj.transactions)) {
      throw new TypeError('Block JSON transactions must be an array');
    }
    return new Block({
      index: obj.index,
      timestamp: obj.timestamp,
      transactions: obj.transactions.map((tx) => Transaction.fromJSON(tx)),
      previousHash: obj.previousHash,
      nonce: obj.nonce,
      difficulty: obj.difficulty,
      merkleRoot: obj.merkleRoot,
      hash: obj.hash,
      headerVersion:
        obj.index === 0
          ? 1
          : obj.headerVersion === undefined || obj.headerVersion === null
            ? 1
            : obj.headerVersion,
    });
  }
}

function createEmptyState() {
  return {
    balances: new Map(),
    names: new Map(),
    usedTxIds: new Set(),
  };
}

function cloneState(snapshot) {
  const src = snapshot || createEmptyState();
  const balances =
    src.balances instanceof Map
      ? new Map(src.balances)
      : new Map(Object.entries(src.balances || {}));
  const names = new Map();
  if (src.names instanceof Map) {
    for (const [key, val] of src.names.entries()) {
      names.set(key, { ...val });
    }
  } else if (src.names && typeof src.names === 'object') {
    for (const [key, val] of Object.entries(src.names)) {
      names.set(key, { ...val });
    }
  }
  const usedTxIds =
    src.usedTxIds instanceof Set
      ? new Set(src.usedTxIds)
      : new Set(Array.isArray(src.usedTxIds) ? src.usedTxIds : []);
  return { balances, names, usedTxIds };
}

function applyTransactionToState(tx, state, blockIndex) {
  if (state.usedTxIds.has(tx.id)) {
    return { ok: false, reason: `Duplicate transaction id: ${tx.id}` };
  }

  if (tx.type === TX_TYPES.REWARD) {
    const prev = state.balances.get(tx.to) || 0;
    const next = roundCoins(prev + tx.amount);
    if (!Number.isFinite(next)) {
      return { ok: false, reason: 'Balance overflow on reward' };
    }
    state.balances.set(tx.to, next);
  } else if (tx.type === TX_TYPES.TRANSFER) {
    const senderBalance = state.balances.get(tx.from) || 0;
    const totalCost = roundCoins(tx.amount + tx.fee);
    if (!Number.isFinite(totalCost) || senderBalance < totalCost) {
      return {
        ok: false,
        reason: `Insufficient balance for TRANSFER (have ${senderBalance}, need ${totalCost})`,
      };
    }
    state.balances.set(tx.from, roundCoins(senderBalance - totalCost));
    const recipientBalance = state.balances.get(tx.to) || 0;
    const nextRecipientBalance = roundCoins(recipientBalance + tx.amount);
    if (!Number.isFinite(nextRecipientBalance)) {
      return { ok: false, reason: 'Balance overflow on transfer recipient' };
    }
    state.balances.set(tx.to, nextRecipientBalance);
  } else if (tx.type === TX_TYPES.REGISTER_NAME) {
    const senderBalance = state.balances.get(tx.from) || 0;
    if (senderBalance < tx.fee) {
      return {
        ok: false,
        reason: `Insufficient balance for REGISTER_NAME fee (have ${senderBalance}, need ${tx.fee})`,
      };
    }
    if (state.names.has(tx.name)) {
      return { ok: false, reason: `Virtual name '${tx.name}' is already registered` };
    }
    state.balances.set(tx.from, roundCoins(senderBalance - tx.fee));
    state.names.set(tx.name, {
      name: tx.name,
      contentHash: tx.contentHash,
      owner: tx.from,
      updatedAt: tx.timestamp,
      blockIndex,
      txId: tx.id,
    });
  } else if (tx.type === TX_TYPES.UPDATE_NAME) {
    const senderBalance = state.balances.get(tx.from) || 0;
    if (senderBalance < tx.fee) {
      return {
        ok: false,
        reason: `Insufficient balance for UPDATE_NAME fee (have ${senderBalance}, need ${tx.fee})`,
      };
    }
    const existing = state.names.get(tx.name);
    if (!existing) {
      return { ok: false, reason: `Virtual name '${tx.name}' is not registered` };
    }
    if (existing.owner !== tx.from) {
      return {
        ok: false,
        reason: `Address '${tx.from}' is not the owner of '${tx.name}'`,
      };
    }
    state.balances.set(tx.from, roundCoins(senderBalance - tx.fee));
    state.names.set(tx.name, {
      name: tx.name,
      contentHash: tx.contentHash,
      owner: tx.from,
      updatedAt: tx.timestamp,
      blockIndex,
      txId: tx.id,
    });
  } else {
    return { ok: false, reason: `Unsupported transaction type: ${tx.type}` };
  }

  state.usedTxIds.add(tx.id);
  return { ok: true, reason: null };
}

class Blockchain {
  constructor({
    difficulty = DEFAULT_DIFFICULTY,
    maxBlockSize = DEFAULT_MAX_BLOCK_SIZE,
    gasPerByte = DEFAULT_GAS_PER_BYTE,
    baseGasMap = DEFAULT_BASE_GAS,
    gasPrice = DEFAULT_GAS_PRICE,
    miningReward = DEFAULT_MINING_REWARD,
    minBlockIntervalMs = DEFAULT_BLOCK_INTERVAL_MS,
    genesisBalances = {},
    genesisTimestamp = DEFAULT_GENESIS_TIMESTAMP,
  } = {}) {
    if (!Number.isInteger(difficulty) || difficulty < 0) {
      throw new RangeError('difficulty must be a non-negative integer');
    }
    if (!Number.isInteger(maxBlockSize) || maxBlockSize < 512) {
      throw new RangeError('maxBlockSize must be an integer >= 512');
    }
    if (typeof gasPerByte !== 'number' || !Number.isFinite(gasPerByte) || gasPerByte < 0) {
      throw new RangeError('gasPerByte must be a non-negative finite number');
    }
    if (typeof gasPrice !== 'number' || !Number.isFinite(gasPrice) || gasPrice < 0) {
      throw new RangeError('gasPrice must be a non-negative finite number');
    }
    if (
      typeof miningReward !== 'number' ||
      !Number.isFinite(miningReward) ||
      miningReward < 0
    ) {
      throw new RangeError('miningReward must be a non-negative finite number');
    }
    if (!Number.isInteger(minBlockIntervalMs) || minBlockIntervalMs < 0) {
      throw new RangeError('minBlockIntervalMs must be a non-negative integer');
    }
    if (
      typeof genesisTimestamp !== 'number' ||
      !Number.isFinite(genesisTimestamp) ||
      genesisTimestamp < 0
    ) {
      throw new RangeError('genesisTimestamp must be a non-negative finite number');
    }
    if (!genesisBalances || typeof genesisBalances !== 'object' || Array.isArray(genesisBalances)) {
      throw new TypeError('genesisBalances must be a plain object');
    }

    const validatedGenesisBalances = {};
    for (const addr of Object.keys(genesisBalances).sort()) {
      const val = genesisBalances[addr];
      if (!isValidAddress(addr)) {
        throw new Error(`Invalid genesis balance address: ${addr}`);
      }
      if (typeof val !== 'number' || !Number.isFinite(val) || val <= 0) {
        throw new RangeError(`Genesis balance for ${addr} must be a positive finite number`);
      }
      validatedGenesisBalances[addr] = val;
    }

    this.difficulty = difficulty;
    this.maxBlockSize = maxBlockSize;
    this.gasPerByte = gasPerByte;
    this.baseGasMap = normalizeBaseGasMap(baseGasMap);
    this.gasPrice = gasPrice;
    this.miningReward = miningReward;
    this.minBlockIntervalMs = minBlockIntervalMs;
    this.genesisBalances = Object.freeze(validatedGenesisBalances);
    this.genesisTimestamp = genesisTimestamp;

    this.chain = [this.createGenesisBlock()];
    this.headers = this.chain.map(extractBlockHeader);
    this.verifiedNameCache = new Map();
    this.pendingTransactions = [];
  }

  _syncHeadersAfterBlockAdded(block) {
    const hdr = extractBlockHeader(block);
    if (this.headers.length === block.index) {
      this.headers.push(hdr);
    } else if (block.index < this.headers.length) {
      const diverged = this.headers[block.index].hash !== hdr.hash;
      this.headers[block.index] = hdr;
      if (diverged) {
        this.headers = this.chain.map(extractBlockHeader);
        for (const [domain, rec] of this.verifiedNameCache.entries()) {
          if (rec.blockIndex >= block.index) {
            this.verifiedNameCache.delete(domain);
          }
        }
      }
    }
  }

  getLatestHeader() {
    return this.headers[this.headers.length - 1];
  }

  getHeaderHeight() {
    const latest = this.getLatestHeader();
    return latest ? latest.index : 0;
  }

  getHeaderCumulativeWork(headers = this.headers) {
    if (!Array.isArray(headers)) {
      throw new TypeError('headers must be an array');
    }
    let work = 0n;
    for (const h of headers) {
      if (!h || typeof h !== 'object' || !Number.isInteger(h.difficulty) || h.difficulty < 0) {
        throw new TypeError('Each header must have a valid non-negative integer difficulty');
      }
      work += 16n ** BigInt(h.difficulty);
    }
    return work;
  }

  validateHeader(header, prevHeader, { isGenesis = false } = {}) {
    if (!header || typeof header !== 'object' || Array.isArray(header)) {
      return { valid: false, reason: 'Header must be a plain object' };
    }
    if (!Number.isInteger(header.index) || header.index < 0) {
      return { valid: false, reason: 'Header index must be a non-negative integer' };
    }
    if (
      typeof header.timestamp !== 'number' ||
      !Number.isFinite(header.timestamp) ||
      header.timestamp < 0
    ) {
      return { valid: false, reason: 'Header timestamp must be a non-negative finite number' };
    }
    if (!Number.isInteger(header.nonce) || header.nonce < 0) {
      return { valid: false, reason: 'Header nonce must be a non-negative integer' };
    }
    if (!Number.isInteger(header.difficulty) || header.difficulty < 0) {
      return { valid: false, reason: 'Header difficulty must be a non-negative integer' };
    }
    if (!isValidContentHash(header.previousHash)) {
      return { valid: false, reason: 'Header previousHash must be a 64-char hex hash' };
    }
    if (!isValidContentHash(header.merkleRoot)) {
      return { valid: false, reason: 'Header merkleRoot must be a 64-char hex hash' };
    }
    if (!isValidContentHash(header.hash)) {
      return { valid: false, reason: 'Header hash must be a 64-char hex hash' };
    }

    if (isGenesis) {
      const genesis = this.chain[0];
      if (header.index !== 0) {
        return { valid: false, reason: 'Genesis header index must be 0' };
      }
      if (header.previousHash !== genesis.previousHash) {
        return { valid: false, reason: 'Genesis header previousHash must match local genesis previousHash' };
      }
      if (header.difficulty !== genesis.difficulty) {
        return { valid: false, reason: 'Genesis header difficulty must match local genesis difficulty' };
      }
      if (header.timestamp !== genesis.timestamp) {
        return { valid: false, reason: 'Genesis header timestamp must match local genesis timestamp' };
      }
      if (header.nonce !== genesis.nonce) {
        return { valid: false, reason: 'Genesis header nonce must match local genesis nonce' };
      }
      if (header.merkleRoot !== genesis.merkleRoot) {
        return { valid: false, reason: 'Genesis header merkleRoot must match local genesis merkleRoot' };
      }
      if (header.hash !== genesis.hash) {
        return { valid: false, reason: 'Genesis header hash does not match local genesis hash' };
      }
      if (header.headerVersion !== undefined && header.headerVersion !== 1) {
        return { valid: false, reason: 'Genesis header headerVersion must be 1' };
      }
      return { valid: true, reason: null };
    }

    if (!prevHeader || typeof prevHeader !== 'object') {
      return { valid: false, reason: 'Previous header is required for validation' };
    }
    if (header.index !== prevHeader.index + 1) {
      return {
        valid: false,
        reason: `Header index mismatch (expected ${prevHeader.index + 1}, got ${header.index})`,
      };
    }
    if (header.previousHash !== prevHeader.hash) {
      return { valid: false, reason: 'Header previousHash does not match previous header hash' };
    }
    if (header.difficulty < this.difficulty) {
      return {
        valid: false,
        reason: `Header difficulty (${header.difficulty}) is below required (${this.difficulty})`,
      };
    }
    if (header.timestamp < prevHeader.timestamp - MAX_BACKWARDS_TIMESTAMP_DRIFT_MS) {
      return {
        valid: false,
        reason: 'Header timestamp is too far behind previous header timestamp',
      };
    }
    if (
      this.minBlockIntervalMs > 0 &&
      prevHeader.index >= 1 &&
      header.timestamp < prevHeader.timestamp + this.minBlockIntervalMs
    ) {
      const earliestAllowed = prevHeader.timestamp + this.minBlockIntervalMs;
      return {
        valid: false,
        reason: `Header timestamp violates minimum block interval (${this.minBlockIntervalMs}ms; earliest allowed ${earliestAllowed}, got ${header.timestamp})`,
      };
    }

    const target = '0'.repeat(header.difficulty);
    if (!header.hash.startsWith(target)) {
      return { valid: false, reason: 'Header hash does not meet PoW difficulty target' };
    }

    if (header.headerVersion === 2) {
      const expectedHash = calculateHeaderHash(header);
      if (header.hash !== expectedHash) {
        return { valid: false, reason: 'Header hash does not match calculated v2 header hash' };
      }
      return { valid: true, reason: null };
    }

    // Legacy v1 header commitment validation requires full transactions
    if (!Array.isArray(header.transactions)) {
      return {
        valid: false,
        reason: 'Legacy v1 header requires transactions array to verify merkleRoot commitment',
      };
    }

    let legacyBlock;
    try {
      legacyBlock = Block.fromJSON({
        index: header.index,
        timestamp: header.timestamp,
        transactions: header.transactions,
        previousHash: header.previousHash,
        nonce: header.nonce,
        difficulty: header.difficulty,
        merkleRoot: header.merkleRoot,
        hash: header.hash,
        headerVersion: 1,
      });
    } catch (err) {
      return { valid: false, reason: `Malformed legacy v1 header transactions: ${err.message}` };
    }

    const expectedMerkle = calculateMerkleRoot(legacyBlock.transactions);
    if (header.merkleRoot !== expectedMerkle) {
      return { valid: false, reason: 'Legacy v1 header merkleRoot does not match transactions' };
    }
    if (header.hash !== legacyBlock.calculateHash()) {
      return { valid: false, reason: 'Legacy v1 header hash does not match calculated block hash' };
    }

    return { valid: true, reason: null };
  }

  addHeader(header) {
    const prevHeader = this.getLatestHeader();
    const validation = this.validateHeader(header, prevHeader);
    if (!validation.valid) {
      return { added: false, reason: validation.reason };
    }
    const normalized = extractBlockHeader(header);
    this.headers.push(normalized);
    return { added: true, header: normalized };
  }

  replaceHeaders(candidateHeaders) {
    if (!Array.isArray(candidateHeaders) || candidateHeaders.length === 0) {
      return {
        replaced: false,
        reason: 'Candidate headers must be a non-empty array',
        length: this.headers.length,
      };
    }

    const genesisCheck = this.validateHeader(candidateHeaders[0], null, { isGenesis: true });
    if (!genesisCheck.valid) {
      return {
        replaced: false,
        reason: `Candidate genesis header invalid: ${genesisCheck.reason}`,
        length: this.headers.length,
      };
    }

    const normalized = [extractBlockHeader(candidateHeaders[0])];
    for (let i = 1; i < candidateHeaders.length; i += 1) {
      const check = this.validateHeader(candidateHeaders[i], candidateHeaders[i - 1]);
      if (!check.valid) {
        return {
          replaced: false,
          reason: `Candidate header invalid at index ${i}: ${check.reason}`,
          length: this.headers.length,
        };
      }
      normalized.push(extractBlockHeader(candidateHeaders[i]));
    }

    const candidateWork = this.getHeaderCumulativeWork(normalized);
    const localWork = this.getHeaderCumulativeWork(this.headers);

    if (
      !(
        candidateWork > localWork ||
        (candidateWork === localWork && normalized.length > this.headers.length)
      )
    ) {
      return {
        replaced: false,
        reason: 'Candidate headers do not have greater cumulative work',
        length: this.headers.length,
      };
    }

    const minLen = Math.min(this.headers.length, normalized.length);
    let forkIndex = minLen;
    for (let i = 0; i < minLen; i += 1) {
      if (this.headers[i].hash !== normalized[i].hash) {
        forkIndex = i;
        break;
      }
    }

    for (const [domain, record] of this.verifiedNameCache.entries()) {
      if (record.blockIndex >= forkIndex) {
        this.verifiedNameCache.delete(domain);
      }
    }

    this.headers = normalized;
    return { replaced: true, length: this.headers.length, forkIndex };
  }

  applyVerifiedNameProof({ tx, blockIndex, txIndex = 0, merkleProof } = {}) {
    if (!Number.isInteger(blockIndex) || blockIndex < 0 || blockIndex >= this.headers.length) {
      return { applied: false, reason: `Header blockIndex out of range: ${blockIndex}` };
    }
    if (!Number.isInteger(txIndex) || txIndex < 0) {
      return { applied: false, reason: `Invalid txIndex: ${txIndex}` };
    }

    let parsedTx;
    try {
      parsedTx =
        tx instanceof Transaction
          ? Transaction.fromJSON(tx.toJSON())
          : Transaction.fromJSON(tx);
    } catch (err) {
      return { applied: false, reason: `Malformed transaction: ${err.message}` };
    }

    if (
      parsedTx.type !== TX_TYPES.REGISTER_NAME &&
      parsedTx.type !== TX_TYPES.UPDATE_NAME
    ) {
      return {
        applied: false,
        reason: `Unsupported transaction type for name proof: ${parsedTx.type}`,
      };
    }

    const txValidation = parsedTx.validateDetailed({
      ...this._getGasOptions(),
      requireExpectedGasConfig: true,
    });
    if (!txValidation.valid) {
      return { applied: false, reason: `Invalid transaction: ${txValidation.reason}` };
    }

    const header = this.headers[blockIndex];
    if (!verifyMerkleProof(parsedTx.id, header.merkleRoot, merkleProof, txIndex)) {
      return { applied: false, reason: 'Invalid Merkle proof for name transaction' };
    }

    const existing = this.verifiedNameCache.get(parsedTx.name) || null;
    if (existing) {
      if (
        blockIndex < existing.blockIndex ||
        (blockIndex === existing.blockIndex && txIndex <= existing.txIndex)
      ) {
        return {
          applied: false,
          reason: `Stale name proof rejected for '${parsedTx.name}' (${blockIndex}:${txIndex} <= ${existing.blockIndex}:${existing.txIndex})`,
        };
      }
      if (parsedTx.type === TX_TYPES.REGISTER_NAME) {
        return {
          applied: false,
          reason: `Virtual name '${parsedTx.name}' is already registered`,
        };
      }
      if (parsedTx.type === TX_TYPES.UPDATE_NAME && parsedTx.from !== existing.owner) {
        return {
          applied: false,
          reason: `Address '${parsedTx.from}' is not the verified owner of '${parsedTx.name}'`,
        };
      }
    } else {
      const chainRecord = this.resolveName(parsedTx.name);
      if (
        chainRecord &&
        chainRecord.blockIndex < this.headers.length &&
        this.chain[chainRecord.blockIndex] &&
        this.headers[chainRecord.blockIndex].hash === this.chain[chainRecord.blockIndex].hash
      ) {
        if (blockIndex < chainRecord.blockIndex) {
          return {
            applied: false,
            reason: `Stale name proof rejected for '${parsedTx.name}' against confirmed chain`,
          };
        }
        if (
          parsedTx.type === TX_TYPES.REGISTER_NAME &&
          (chainRecord.blockIndex < blockIndex || parsedTx.id !== chainRecord.txId)
        ) {
          return {
            applied: false,
            reason: `Virtual name '${parsedTx.name}' is already registered`,
          };
        }
        if (
          parsedTx.type === TX_TYPES.UPDATE_NAME &&
          chainRecord.blockIndex < blockIndex &&
          parsedTx.from !== chainRecord.owner
        ) {
          return {
            applied: false,
            reason: `Address '${parsedTx.from}' is not the owner of '${parsedTx.name}'`,
          };
        }
      }
    }

    const data =
      parsedTx.data && typeof parsedTx.data === 'object' && !Array.isArray(parsedTx.data)
        ? parsedTx.data
        : {};
    const publicReadKey =
      typeof data.publicReadKey === 'string' && isValidContentHash(data.publicReadKey.toLowerCase())
        ? data.publicReadKey.toLowerCase()
        : null;
    const isPublic = Boolean(data.isPublic && publicReadKey);
    const title = typeof data.title === 'string' ? data.title : null;
    const fileName = typeof data.fileName === 'string' ? data.fileName : null;

    const record = {
      name: parsedTx.name,
      contentHash: parsedTx.contentHash,
      owner: parsedTx.from,
      updatedAt: parsedTx.timestamp,
      blockIndex,
      txIndex,
      txId: parsedTx.id,
      isPublic,
      publicReadKey,
      title,
      fileName,
      verifiedAtHeaderHeight: this.getHeaderHeight(),
    };

    this.verifiedNameCache.set(parsedTx.name, record);
    return { applied: true, record: { ...record } };
  }

  exportHeadersJSON() {
    return {
      genesisHash: this.chain[0].hash,
      difficulty: this.difficulty,
      minBlockIntervalMs: this.minBlockIntervalMs,
      headers: this.headers.map((h) => extractBlockHeader(h)),
    };
  }

  loadHeadersJSON(data, { validate = true } = {}) {
    const parsed = typeof data === 'string' ? JSON.parse(data) : data;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new TypeError('Headers JSON data must be an object');
    }
    if (!Array.isArray(parsed.headers) || parsed.headers.length === 0) {
      throw new TypeError('Headers JSON must contain a non-empty headers array');
    }
    if (parsed.genesisHash !== undefined && parsed.genesisHash !== this.chain[0].hash) {
      return {
        loaded: false,
        reason: 'Headers JSON genesisHash does not match local genesis hash',
        length: this.headers.length,
      };
    }

    if (validate) {
      const res = this.replaceHeaders(parsed.headers);
      return {
        loaded: res.replaced,
        reason: res.reason || null,
        length: res.length,
      };
    }

    if (parsed.headers[0].hash !== this.chain[0].hash) {
      return {
        loaded: false,
        reason: 'Headers JSON genesis header hash does not match local genesis hash',
        length: this.headers.length,
      };
    }

    this.headers = parsed.headers.map(extractBlockHeader);
    return { loaded: true, reason: null, length: this.headers.length };
  }

  getNextBlockAllowedAt() {
    const prev = this.getLatestBlock();
    if (!prev || prev.index === 0 || this.minBlockIntervalMs === 0) {
      return 0;
    }
    return prev.timestamp + this.minBlockIntervalMs;
  }

  getMsUntilNextBlock(now = Date.now()) {
    const allowedAt = this.getNextBlockAllowedAt();
    if (allowedAt === 0) {
      return 0;
    }
    return Math.max(0, allowedAt - now);
  }

  _getGasOptions() {
    return {
      gasPerByte: this.gasPerByte,
      baseGasMap: this.baseGasMap,
      gasPrice: this.gasPrice,
    };
  }

  _getNoncePreview() {
    if (this.difficulty === 0) {
      return 0;
    }
    const digits = Math.min(12, Math.max(6, this.difficulty + 3));
    return 10 ** digits - 1;
  }

  _buildRewardTransaction(minerAddress, amount, nonce, timestamp) {
    const tx = new Transaction({
      type: TX_TYPES.REWARD,
      from: 'NETWORK',
      to: minerAddress,
      amount,
      nonce,
      timestamp,
      publicKey: null,
      byteSize: 0,
      gas: 0,
      gasPrice: 0,
      fee: 0,
      signature: null,
    });
    tx.id = tx.calculateId();
    return tx;
  }

  createGenesisBlock() {
    const transactions = Object.keys(this.genesisBalances)
      .sort()
      .map((address, idx) =>
        this._buildRewardTransaction(
          address,
          this.genesisBalances[address],
          idx,
          this.genesisTimestamp
        )
      );

    const genesis = new Block({
      index: 0,
      timestamp: this.genesisTimestamp,
      transactions,
      previousHash: '0'.repeat(64),
      nonce: 0,
      difficulty: 0,
    });
    genesis.merkleRoot = calculateMerkleRoot(genesis.transactions);
    genesis.hash = genesis.calculateHash();
    return genesis;
  }

  getLatestBlock() {
    return this.chain[this.chain.length - 1];
  }

  getCumulativeWork(chain = this.chain) {
    if (!Array.isArray(chain)) {
      throw new TypeError('chain must be an array');
    }
    let work = 0n;
    for (const block of chain) {
      work += 16n ** BigInt(block.difficulty);
    }
    return work;
  }

  calculateGas(tx) {
    return calculateGas(tx, this._getGasOptions());
  }

  createTransaction(params = {}, wallet = null) {
    if (!params || typeof params !== 'object') {
      throw new TypeError('Transaction parameters must be an object');
    }
    const isReward = params.type === TX_TYPES.REWARD;
    const tx = new Transaction({
      ...params,
      from: isReward
        ? 'NETWORK'
        : params.from !== undefined && params.from !== null
          ? params.from
          : wallet
            ? wallet.address
            : null,
      gasPrice: isReward ? 0 : this.gasPrice,
    });
    tx.computeGas(this._getGasOptions());
    if (wallet) {
      tx.sign(wallet, this._getGasOptions());
    }
    return tx;
  }

  getConfirmedState() {
    const state = createEmptyState();
    for (const block of this.chain) {
      const nonReward = [];
      const rewards = [];
      for (const tx of block.transactions) {
        if (tx.type === TX_TYPES.REWARD) {
          rewards.push(tx);
        } else {
          nonReward.push(tx);
        }
      }
      for (const tx of nonReward) {
        applyTransactionToState(tx, state, block.index);
      }
      for (const tx of rewards) {
        applyTransactionToState(tx, state, block.index);
      }
    }
    return state;
  }

  getPendingState() {
    const state = this.getConfirmedState();
    const nextBlockIndex = this.chain.length;
    for (const tx of this.pendingTransactions) {
      if (tx.type === TX_TYPES.REWARD) {
        continue;
      }
      const trial = cloneState(state);
      const applied = applyTransactionToState(tx, trial, nextBlockIndex);
      if (applied.ok) {
        state.balances = trial.balances;
        state.names = trial.names;
        state.usedTxIds = trial.usedTxIds;
      }
    }
    return state;
  }

  _doesSingleTxFitBlock(tx) {
    const blockIndex = this.chain.length;
    const prevBlock = this.getLatestBlock();
    const timestamp = Math.max(Date.now(), prevBlock.timestamp);
    const txs = [tx];
    const rewardAmount = this.miningReward + tx.fee;
    if (rewardAmount > 0) {
      txs.push(
        this._buildRewardTransaction(
          'f'.repeat(40),
          rewardAmount,
          blockIndex,
          timestamp
        )
      );
    }
    const candidate = new Block({
      index: blockIndex,
      timestamp,
      transactions: txs,
      previousHash: prevBlock.hash,
      nonce: this._getNoncePreview(),
      difficulty: this.difficulty,
    });
    return candidate.getSizeBytes() <= this.maxBlockSize;
  }

  addTransaction(txInput) {
    const tx =
      txInput instanceof Transaction
        ? Transaction.fromJSON(txInput.toJSON())
        : Transaction.fromJSON(txInput);

    if (tx.type === TX_TYPES.REWARD) {
      throw new Error('REWARD transactions cannot be added to the mempool');
    }

    const validation = tx.validateDetailed({
      ...this._getGasOptions(),
      requireExpectedGasConfig: true,
    });
    if (!validation.valid) {
      throw new Error(`Invalid transaction: ${validation.reason}`);
    }

    const confirmedState = this.getConfirmedState();
    if (confirmedState.usedTxIds.has(tx.id)) {
      throw new Error(`Duplicate transaction already confirmed: ${tx.id}`);
    }
    if (this.pendingTransactions.some((p) => p.id === tx.id)) {
      throw new Error(`Duplicate transaction already in mempool: ${tx.id}`);
    }

    if (!this._doesSingleTxFitBlock(tx)) {
      throw new Error(
        `Transaction exceeds maxBlockSize (${this.maxBlockSize} bytes) including block and reward overhead`
      );
    }

    const pendingState = this.getPendingState();
    const applied = applyTransactionToState(
      tx,
      cloneState(pendingState),
      this.chain.length
    );
    if (!applied.ok) {
      throw new Error(`Transaction rejected: ${applied.reason}`);
    }

    this.pendingTransactions.push(tx);
    return tx;
  }

  _prunePendingTransactions() {
    const state = this.getConfirmedState();
    const gasOpts = {
      ...this._getGasOptions(),
      requireExpectedGasConfig: true,
    };
    const nextBlockIndex = this.chain.length;
    const kept = [];

    for (const tx of this.pendingTransactions) {
      if (tx.type === TX_TYPES.REWARD) {
        continue;
      }
      if (!tx.validateDetailed(gasOpts).valid) {
        continue;
      }
      const trial = cloneState(state);
      const applied = applyTransactionToState(tx, trial, nextBlockIndex);
      if (!applied.ok) {
        continue;
      }
      state.balances = trial.balances;
      state.names = trial.names;
      state.usedTxIds = trial.usedTxIds;
      kept.push(tx);
    }

    this.pendingTransactions = kept;
  }

  _buildRewardTransactions(primaryMinerAddress, totalRewardAmount, blockIndex, timestamp, activeMiners = []) {
    const payouts = splitRewardAmounts(totalRewardAmount, primaryMinerAddress, activeMiners);
    return payouts.map((p, idx) =>
      this._buildRewardTransaction(
        p.address,
        p.amount,
        idx === 0 ? blockIndex : blockIndex * 1000 + idx,
        timestamp
      )
    );
  }

  _preparePendingBlock(minerAddress, activeMiners = []) {
    if (!isValidAddress(minerAddress)) {
      throw new Error(`Invalid miner address: ${minerAddress}`);
    }

    const blockIndex = this.chain.length;
    const prevBlock = this.getLatestBlock();
    const blockTimestamp = Math.max(Date.now(), prevBlock.timestamp);
    const gasOpts = {
      ...this._getGasOptions(),
      requireExpectedGasConfig: true,
    };
    const noncePreview = this._getNoncePreview();

    let state = this.getConfirmedState();
    const included = [];
    const includedIds = new Set();
    let totalFees = 0;

    for (const tx of this.pendingTransactions) {
      if (tx.type === TX_TYPES.REWARD) {
        continue;
      }
      if (!tx.validateDetailed(gasOpts).valid) {
        continue;
      }
      const trial = cloneState(state);
      const applied = applyTransactionToState(tx, trial, blockIndex);
      if (!applied.ok) {
        continue;
      }

      const nextFees = roundCoins(totalFees + tx.fee);
      const candidateTxs = [...included, tx];
      const rewardAmount = roundCoins(this.miningReward + nextFees);
      if (rewardAmount > 0) {
        candidateTxs.push(
          ...this._buildRewardTransactions(
            minerAddress,
            rewardAmount,
            blockIndex,
            blockTimestamp,
            activeMiners
          )
        );
      }

      const candidateBlock = new Block({
        index: blockIndex,
        timestamp: blockTimestamp,
        transactions: candidateTxs,
        previousHash: prevBlock.hash,
        nonce: noncePreview,
        difficulty: this.difficulty,
      });

      if (candidateBlock.getSizeBytes() > this.maxBlockSize) {
        continue;
      }

      included.push(tx);
      includedIds.add(tx.id);
      totalFees = nextFees;
      state = trial;
    }

    const finalTransactions = [...included];
    const finalRewardAmount = roundCoins(this.miningReward + totalFees);
    if (finalRewardAmount > 0) {
      finalTransactions.push(
        ...this._buildRewardTransactions(
          minerAddress,
          finalRewardAmount,
          blockIndex,
          blockTimestamp,
          activeMiners
        )
      );
    }

    const block = new Block({
      index: blockIndex,
      timestamp: blockTimestamp,
      transactions: finalTransactions,
      previousHash: prevBlock.hash,
      difficulty: this.difficulty,
    });

    return { prevBlock, block, includedIds };
  }

  minePendingTransactions(minerAddress, options = {}) {
    if (!isValidAddress(minerAddress)) {
      throw new Error(`Invalid miner address: ${minerAddress}`);
    }
    const nextBlockInMs = this.getMsUntilNextBlock(Date.now());
    if (nextBlockInMs > 0) {
      const err = new Error(
        `Cannot mine next block yet; minimum block interval is ${this.minBlockIntervalMs}ms (${nextBlockInMs}ms remaining)`
      );
      err.code = 'BLOCK_TOO_SOON';
      err.nextBlockInMs = nextBlockInMs;
      throw err;
    }

    const activeMiners = Array.isArray(options.activeMiners) ? options.activeMiners : [];
    const { block, includedIds } = this._preparePendingBlock(minerAddress, activeMiners);
    block.mineBlock(this.difficulty);

    if (block.getSizeBytes() > this.maxBlockSize) {
      throw new Error(
        `Mined block (${block.getSizeBytes()} bytes) exceeds maxBlockSize (${this.maxBlockSize} bytes)`
      );
    }

    this.chain.push(block);
    this._syncHeadersAfterBlockAdded(block);
    this.pendingTransactions = this.pendingTransactions.filter(
      (tx) => !includedIds.has(tx.id)
    );
    this._prunePendingTransactions();
    return block;
  }

  async minePendingTransactionsAsync(minerAddress, options = {}) {
    if (!isValidAddress(minerAddress)) {
      throw new Error(`Invalid miner address: ${minerAddress}`);
    }
    const nextBlockInMs = this.getMsUntilNextBlock(Date.now());
    if (nextBlockInMs > 0) {
      return {
        mined: false,
        cancelled: false,
        staleTip: false,
        tooSoon: true,
        nextBlockInMs,
        hashesTried: 0,
        durationMs: 0,
        block: null,
      };
    }

    const activeMiners = Array.isArray(options.activeMiners) ? options.activeMiners : [];
    const { prevBlock, block, includedIds } = this._preparePendingBlock(minerAddress, activeMiners);
    const result = await block.mineBlockAsync(this.difficulty, options);

    if (result.cancelled || !result.mined) {
      return {
        mined: false,
        cancelled: true,
        staleTip: false,
        tooSoon: false,
        nextBlockInMs: 0,
        hashesTried: result.hashesTried,
        durationMs: result.durationMs,
        block: null,
      };
    }

    if (prevBlock.hash !== this.getLatestBlock().hash) {
      return {
        mined: false,
        cancelled: false,
        staleTip: true,
        tooSoon: false,
        nextBlockInMs: 0,
        hashesTried: result.hashesTried,
        durationMs: result.durationMs,
        block: null,
      };
    }

    if (block.getSizeBytes() > this.maxBlockSize) {
      throw new Error(
        `Mined block (${block.getSizeBytes()} bytes) exceeds maxBlockSize (${this.maxBlockSize} bytes)`
      );
    }

    this.chain.push(block);
    this._syncHeadersAfterBlockAdded(block);
    this.pendingTransactions = this.pendingTransactions.filter(
      (tx) => !includedIds.has(tx.id)
    );
    this._prunePendingTransactions();
    return {
      mined: true,
      cancelled: false,
      staleTip: false,
      tooSoon: false,
      nextBlockInMs: 0,
      hashesTried: result.hashesTried,
      durationMs: result.durationMs,
      block,
    };
  }

  validateBlock(blockInput, prevBlock, stateSnapshot, { isGenesis = false } = {}) {
    let block;
    try {
      block =
        blockInput instanceof Block
          ? Block.fromJSON(blockInput.toJSON())
          : Block.fromJSON(blockInput);
    } catch (err) {
      return { valid: false, reason: `Malformed block: ${err.message}`, nextState: null };
    }

    if (!Number.isInteger(block.index) || block.index < 0) {
      return { valid: false, reason: 'Block index must be a non-negative integer', nextState: null };
    }
    if (
      typeof block.timestamp !== 'number' ||
      !Number.isFinite(block.timestamp) ||
      block.timestamp < 0
    ) {
      return { valid: false, reason: 'Block timestamp must be a non-negative finite number', nextState: null };
    }
    if (!Number.isInteger(block.nonce) || block.nonce < 0) {
      return { valid: false, reason: 'Block nonce must be a non-negative integer', nextState: null };
    }
    if (!Number.isInteger(block.difficulty) || block.difficulty < 0) {
      return { valid: false, reason: 'Block difficulty must be a non-negative integer', nextState: null };
    }
    if (!isValidContentHash(block.previousHash)) {
      return { valid: false, reason: 'Block previousHash must be a 64-char hex hash', nextState: null };
    }
    if (!isValidContentHash(block.merkleRoot)) {
      return { valid: false, reason: 'Block merkleRoot must be a 64-char hex hash', nextState: null };
    }
    if (!isValidContentHash(block.hash)) {
      return { valid: false, reason: 'Block hash must be a 64-char hex hash', nextState: null };
    }

    if (block.getSizeBytes() > this.maxBlockSize) {
      return {
        valid: false,
        reason: `Block size (${block.getSizeBytes()}) exceeds maxBlockSize (${this.maxBlockSize})`,
        nextState: null,
      };
    }

    if (isGenesis) {
      if (block.index !== 0) {
        return { valid: false, reason: 'Genesis block index must be 0', nextState: null };
      }
      if (block.previousHash !== '0'.repeat(64)) {
        return { valid: false, reason: 'Genesis block previousHash must be 64 zeros', nextState: null };
      }
    } else {
      if (!prevBlock) {
        return { valid: false, reason: 'Previous block is required for validation', nextState: null };
      }
      if (block.index !== prevBlock.index + 1) {
        return { valid: false, reason: `Block index mismatch (expected ${prevBlock.index + 1}, got ${block.index})`, nextState: null };
      }
      if (block.previousHash !== prevBlock.hash) {
        return { valid: false, reason: 'Block previousHash does not match previous block hash', nextState: null };
      }
      if (block.difficulty < this.difficulty) {
        return { valid: false, reason: `Block difficulty (${block.difficulty}) is below required (${this.difficulty})`, nextState: null };
      }
      if (block.timestamp < prevBlock.timestamp - MAX_BACKWARDS_TIMESTAMP_DRIFT_MS) {
        return { valid: false, reason: 'Block timestamp is too far behind previous block timestamp', nextState: null };
      }
      if (
        this.minBlockIntervalMs > 0 &&
        prevBlock.index >= 1 &&
        block.timestamp < prevBlock.timestamp + this.minBlockIntervalMs
      ) {
        const earliestAllowed = prevBlock.timestamp + this.minBlockIntervalMs;
        return {
          valid: false,
          reason: `Block timestamp violates minimum block interval (${this.minBlockIntervalMs}ms; earliest allowed ${earliestAllowed}, got ${block.timestamp})`,
          nextState: null,
        };
      }
    }

    const target = '0'.repeat(block.difficulty);
    if (!block.hash.startsWith(target)) {
      return { valid: false, reason: 'Block hash does not meet PoW difficulty target', nextState: null };
    }

    const expectedMerkle = calculateMerkleRoot(block.transactions);
    if (block.merkleRoot !== expectedMerkle) {
      return { valid: false, reason: 'Block merkleRoot does not match transactions', nextState: null };
    }

    const expectedHash = block.calculateHash();
    if (block.hash !== expectedHash) {
      return { valid: false, reason: 'Block hash does not match calculated hash', nextState: null };
    }

    const nextState = cloneState(
      stateSnapshot || (isGenesis ? createEmptyState() : this.getConfirmedState())
    );
    const gasOpts = {
      ...this._getGasOptions(),
      requireExpectedGasConfig: true,
    };

    const blockTxIds = new Set();
    const rewardTxs = [];
    const nonRewardTxs = [];

    for (const tx of block.transactions) {
      if (typeof tx.id !== 'string' || tx.id.length === 0) {
        return { valid: false, reason: 'Block contains transaction with missing id', nextState: null };
      }
      if (blockTxIds.has(tx.id)) {
        return { valid: false, reason: `Block contains duplicate transaction id: ${tx.id}`, nextState: null };
      }
      if (nextState.usedTxIds.has(tx.id)) {
        return { valid: false, reason: `Block reuses already confirmed transaction id: ${tx.id}`, nextState: null };
      }
      blockTxIds.add(tx.id);

      if (tx.type === TX_TYPES.REWARD) {
        rewardTxs.push(tx);
      } else {
        nonRewardTxs.push(tx);
      }
    }

    if (isGenesis) {
      if (nonRewardTxs.length > 0) {
        return { valid: false, reason: 'Genesis block may only contain REWARD transactions', nextState: null };
      }
      for (const tx of rewardTxs) {
        const res = tx.validateDetailed(gasOpts);
        if (!res.valid) {
          return { valid: false, reason: `Invalid genesis transaction: ${res.reason}`, nextState: null };
        }
        const applied = applyTransactionToState(tx, nextState, 0);
        if (!applied.ok) {
          return { valid: false, reason: applied.reason, nextState: null };
        }
      }
      return { valid: true, reason: null, nextState };
    }

    if (rewardTxs.length > MAX_REWARD_SPLITS) {
      return {
        valid: false,
        reason: `Block may contain at most ${MAX_REWARD_SPLITS} REWARD transactions`,
        nextState: null,
      };
    }

    let totalFees = 0;
    for (const tx of nonRewardTxs) {
      const txValidation = tx.validateDetailed(gasOpts);
      if (!txValidation.valid) {
        return { valid: false, reason: `Invalid transaction ${tx.id}: ${txValidation.reason}`, nextState: null };
      }
      const applied = applyTransactionToState(tx, nextState, block.index);
      if (!applied.ok) {
        return { valid: false, reason: `State transition failed for ${tx.id}: ${applied.reason}`, nextState: null };
      }
      totalFees = roundCoins(totalFees + tx.fee);
    }

    const expectedReward = roundCoins(this.miningReward + totalFees);
    if (expectedReward > 0) {
      if (rewardTxs.length < 1) {
        return { valid: false, reason: 'Block must contain at least one REWARD transaction', nextState: null };
      }
      const seenRecipients = new Set();
      let rewardUnitsSum = 0;
      for (const rewardTx of rewardTxs) {
        const rewardValidation = rewardTx.validateDetailed(gasOpts);
        if (!rewardValidation.valid) {
          return { valid: false, reason: `Invalid REWARD transaction: ${rewardValidation.reason}`, nextState: null };
        }
        if (seenRecipients.has(rewardTx.to)) {
          return {
            valid: false,
            reason: `Block contains duplicate REWARD recipient: ${rewardTx.to}`,
            nextState: null,
          };
        }
        seenRecipients.add(rewardTx.to);
        rewardUnitsSum += Math.round(rewardTx.amount * COIN_SCALE);
        const applied = applyTransactionToState(rewardTx, nextState, block.index);
        if (!applied.ok) {
          return { valid: false, reason: applied.reason, nextState: null };
        }
      }
      const expectedUnits = Math.round(expectedReward * COIN_SCALE);
      if (rewardUnitsSum !== expectedUnits) {
        return {
          valid: false,
          reason: `REWARD sum (${roundCoins(rewardUnitsSum / COIN_SCALE)}) does not match expected (${expectedReward})`,
          nextState: null,
        };
      }
    } else if (rewardTxs.length !== 0) {
      return { valid: false, reason: 'Block must not contain a REWARD transaction when reward + fees is 0', nextState: null };
    }

    return { valid: true, reason: null, nextState };
  }

  addBlock(blockInput) {
    const prevBlock = this.getLatestBlock();
    const state = this.getConfirmedState();
    const validation = this.validateBlock(blockInput, prevBlock, state);
    if (!validation.valid) {
      return { added: false, reason: validation.reason };
    }

    const block =
      blockInput instanceof Block
        ? Block.fromJSON(blockInput.toJSON())
        : Block.fromJSON(blockInput);

    this.chain.push(block);
    this._syncHeadersAfterBlockAdded(block);
    const includedIds = new Set(block.transactions.map((tx) => tx.id));
    this.pendingTransactions = this.pendingTransactions.filter(
      (tx) => !includedIds.has(tx.id)
    );
    this._prunePendingTransactions();

    return { added: true, block };
  }

  validateChainDetailed(chain = this.chain) {
    if (!Array.isArray(chain) || chain.length === 0) {
      return { valid: false, reason: 'Chain must be a non-empty array', blockIndex: 0 };
    }

    let genesis;
    try {
      genesis =
        chain[0] instanceof Block
          ? Block.fromJSON(chain[0].toJSON())
          : Block.fromJSON(chain[0]);
    } catch (err) {
      return { valid: false, reason: `Malformed genesis block: ${err.message}`, blockIndex: 0 };
    }

    const expectedGenesis = this.createGenesisBlock();
    if (stableStringify(genesis.toJSON()) !== stableStringify(expectedGenesis.toJSON())) {
      return {
        valid: false,
        reason: 'Genesis block does not match expected genesis block',
        blockIndex: 0,
      };
    }

    const genesisValidation = this.validateBlock(genesis, null, createEmptyState(), {
      isGenesis: true,
    });
    if (!genesisValidation.valid) {
      return { valid: false, reason: genesisValidation.reason, blockIndex: 0 };
    }

    let prevBlock = genesis;
    let state = genesisValidation.nextState;

    for (let i = 1; i < chain.length; i += 1) {
      let currentBlock;
      try {
        currentBlock =
          chain[i] instanceof Block
            ? Block.fromJSON(chain[i].toJSON())
            : Block.fromJSON(chain[i]);
      } catch (err) {
        return { valid: false, reason: `Malformed block at index ${i}: ${err.message}`, blockIndex: i };
      }

      const res = this.validateBlock(currentBlock, prevBlock, state);
      if (!res.valid) {
        return { valid: false, reason: res.reason, blockIndex: i };
      }
      prevBlock = currentBlock;
      state = res.nextState;
    }

    return { valid: true, reason: null, blockIndex: null };
  }

  isChainValid(chain = this.chain) {
    return this.validateChainDetailed(chain).valid;
  }

  replaceChain(candidateChain) {
    if (!Array.isArray(candidateChain) || candidateChain.length === 0) {
      return { replaced: false, reason: 'Candidate chain must be a non-empty array', length: this.chain.length };
    }

    let parsed;
    try {
      parsed = candidateChain.map((block) =>
        block instanceof Block
          ? Block.fromJSON(block.toJSON())
          : Block.fromJSON(block)
      );
    } catch (err) {
      return { replaced: false, reason: `Malformed candidate chain: ${err.message}`, length: this.chain.length };
    }

    if (parsed[0].hash !== this.chain[0].hash) {
      return { replaced: false, reason: 'Candidate chain genesis hash does not match local genesis hash', length: this.chain.length };
    }

    const validation = this.validateChainDetailed(parsed);
    if (!validation.valid) {
      return {
        replaced: false,
        reason: `Candidate chain invalid at block ${validation.blockIndex}: ${validation.reason}`,
        length: this.chain.length,
      };
    }

    const candidateWork = this.getCumulativeWork(parsed);
    const localWork = this.getCumulativeWork(this.chain);

    if (
      candidateWork > localWork ||
      (candidateWork === localWork && parsed.length > this.chain.length)
    ) {
      const parsedHeaders = parsed.map(extractBlockHeader);
      const minLen = Math.min(this.headers.length, parsedHeaders.length);
      let forkIndex = minLen;
      for (let i = 0; i < minLen; i += 1) {
        if (this.headers[i].hash !== parsedHeaders[i].hash) {
          forkIndex = i;
          break;
        }
      }
      for (const [domain, record] of this.verifiedNameCache.entries()) {
        if (record.blockIndex >= forkIndex) {
          this.verifiedNameCache.delete(domain);
        }
      }

      const currentHeaderWork = this.getHeaderCumulativeWork(this.headers);
      if (
        candidateWork > currentHeaderWork ||
        (candidateWork === currentHeaderWork && parsedHeaders.length >= this.headers.length)
      ) {
        this.headers = parsedHeaders;
      }

      this.chain = parsed;
      this._prunePendingTransactions();
      return { replaced: true, length: this.chain.length };
    }

    return {
      replaced: false,
      reason: 'Candidate chain does not have greater cumulative work',
      length: this.chain.length,
    };
  }

  getBalance(address) {
    if (!isValidAddress(address)) {
      return 0;
    }
    const state = this.getConfirmedState();
    return state.balances.get(address) || 0;
  }

  resolveName(name) {
    if (!isValidVirtualName(name)) {
      return null;
    }
    const normalized = normalizeVirtualName(name);
    const state = this.getConfirmedState();
    const record = state.names.get(normalized);
    return record ? { ...record } : null;
  }

  resolveNameRecord(name) {
    if (!isValidVirtualName(name)) {
      return null;
    }
    const normalized = normalizeVirtualName(name);
    const chainRecord = this.resolveName(normalized);
    let enrichedChainRecord = null;

    if (chainRecord) {
      let tx = null;
      let txIndex = 0;
      const block = this.chain[chainRecord.blockIndex];
      if (block && Array.isArray(block.transactions)) {
        const idx = block.transactions.findIndex((t) => t && t.id === chainRecord.txId);
        if (idx !== -1) {
          tx = block.transactions[idx];
          txIndex = idx;
        }
      }
      const data =
        tx && tx.data && typeof tx.data === 'object' && !Array.isArray(tx.data)
          ? tx.data
          : {};
      const publicReadKey =
        typeof data.publicReadKey === 'string' && isValidContentHash(data.publicReadKey.toLowerCase())
          ? data.publicReadKey.toLowerCase()
          : null;
      const isPublic = Boolean(data.isPublic && publicReadKey);
      const title = typeof data.title === 'string' ? data.title : null;
      const fileName = typeof data.fileName === 'string' ? data.fileName : null;

      enrichedChainRecord = {
        name: chainRecord.name,
        contentHash: chainRecord.contentHash,
        owner: chainRecord.owner,
        updatedAt: chainRecord.updatedAt,
        blockIndex: chainRecord.blockIndex,
        txIndex,
        txId: chainRecord.txId,
        isPublic,
        publicReadKey,
        title,
        fileName,
      };
    }

    const cached = this.verifiedNameCache.get(normalized) || null;
    if (enrichedChainRecord && cached) {
      if (cached.blockIndex > enrichedChainRecord.blockIndex) {
        return { ...cached };
      }
      return { ...enrichedChainRecord };
    }
    if (enrichedChainRecord) {
      return { ...enrichedChainRecord };
    }
    if (cached) {
      return { ...cached };
    }
    return null;
  }

  getNameRegistry() {
    const state = this.getConfirmedState();
    const registry = {};
    for (const key of Array.from(state.names.keys()).sort()) {
      registry[key] = { ...state.names.get(key) };
    }
    return registry;
  }

  getState() {
    const state = this.getConfirmedState();
    const balances = {};
    for (const addr of Array.from(state.balances.keys()).sort()) {
      balances[addr] = state.balances.get(addr);
    }
    const names = {};
    for (const key of Array.from(state.names.keys()).sort()) {
      names[key] = { ...state.names.get(key) };
    }
    return {
      balances,
      names,
      usedTxCount: state.usedTxIds.size,
      chainHeight: this.chain.length,
      difficulty: this.difficulty,
      minBlockIntervalMs: this.minBlockIntervalMs,
      pendingCount: this.pendingTransactions.length,
    };
  }

  toJSON() {
    return {
      difficulty: this.difficulty,
      maxBlockSize: this.maxBlockSize,
      gasPerByte: this.gasPerByte,
      baseGasMap: { ...this.baseGasMap },
      gasPrice: this.gasPrice,
      miningReward: this.miningReward,
      minBlockIntervalMs: this.minBlockIntervalMs,
      genesisBalances: { ...this.genesisBalances },
      genesisTimestamp: this.genesisTimestamp,
      chain: this.chain.map((block) => block.toJSON()),
      pendingTransactions: this.pendingTransactions.map((tx) => tx.toJSON()),
    };
  }

  static fromJSON(data, options = {}) {
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new TypeError('Blockchain JSON data must be an object');
    }
    if (!Array.isArray(data.chain) || data.chain.length === 0) {
      throw new TypeError('Blockchain JSON chain must be a non-empty array');
    }

    const bc = new Blockchain({
      difficulty: options.difficulty !== undefined ? options.difficulty : data.difficulty,
      maxBlockSize: options.maxBlockSize !== undefined ? options.maxBlockSize : data.maxBlockSize,
      gasPerByte: options.gasPerByte !== undefined ? options.gasPerByte : data.gasPerByte,
      baseGasMap: options.baseGasMap !== undefined ? options.baseGasMap : data.baseGasMap,
      gasPrice: options.gasPrice !== undefined ? options.gasPrice : data.gasPrice,
      miningReward: options.miningReward !== undefined ? options.miningReward : data.miningReward,
      minBlockIntervalMs:
        options.minBlockIntervalMs !== undefined
          ? options.minBlockIntervalMs
          : data.minBlockIntervalMs,
      genesisBalances:
        options.genesisBalances !== undefined ? options.genesisBalances : data.genesisBalances,
      genesisTimestamp:
        options.genesisTimestamp !== undefined ? options.genesisTimestamp : data.genesisTimestamp,
    });

    bc.chain = data.chain.map((block) => Block.fromJSON(block));
    bc.headers = bc.chain.map(extractBlockHeader);
    bc.verifiedNameCache = new Map();
    bc.pendingTransactions = Array.isArray(data.pendingTransactions)
      ? data.pendingTransactions.map((tx) => Transaction.fromJSON(tx))
      : [];

    if (options.validate === true) {
      const check = bc.validateChainDetailed(bc.chain);
      if (!check.valid) {
        throw new Error(`Invalid blockchain at block ${check.blockIndex}: ${check.reason}`);
      }
      bc._prunePendingTransactions();
    }

    return bc;
  }
}

module.exports = {
  Blockchain,
  Block,
  Transaction,
  TX_TYPES,
  DEFAULT_DIFFICULTY,
  DEFAULT_MAX_BLOCK_SIZE,
  DEFAULT_GAS_PER_BYTE,
  DEFAULT_BASE_GAS,
  DEFAULT_GAS_PRICE,
  DEFAULT_MINING_REWARD,
  DEFAULT_BLOCK_INTERVAL_MS,
  roundCoins,
  calculateGas,
  calculateMerkleRoot,
  calculateHeaderHash,
  extractBlockHeader,
  computeMerkleProof,
  verifyMerkleProof,
  isValidVirtualName,
  isValidContentHash,
};
