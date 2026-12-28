'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { hashData } = require('./wallet');

const DEFAULT_CHUNK_SIZE = 65536;
const DEFAULT_CACHE_MAX_BYTES = 32 * 1024 * 1024;
const DEFAULT_CACHE_TTL_MS = 10 * 60 * 1000;
const DEFAULT_CACHE_MAX_ENTRIES = 512;
const VALID_STORAGE_MODES = new Set(['full', 'light']);
const ALGORITHM = 'aes-256-gcm';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const MAX_FILENAME_LENGTH = 255;

const O_NOFOLLOW = fs.constants.O_NOFOLLOW || 0;
const O_RDONLY = fs.constants.O_RDONLY;
const O_WRONLY = fs.constants.O_WRONLY;
const O_CREAT = fs.constants.O_CREAT;

const HASH_REGEX = /^[a-f0-9]{64}$/;
const KEY_HEX_REGEX = /^[a-fA-F0-9]{64}$/;
const IV_HEX_REGEX = /^[a-fA-F0-9]{24}$/;
const IV_HEX_LOWER_REGEX = /^[a-f0-9]{24}$/;
const AUTH_TAG_HEX_REGEX = /^[a-fA-F0-9]{32}$/;
const AUTH_TAG_HEX_LOWER_REGEX = /^[a-f0-9]{32}$/;

const IS_WINDOWS = process.platform === 'win32';

function normalizeForCompare(targetPath) {
  const resolved = path.resolve(targetPath);
  return IS_WINDOWS ? resolved.toLowerCase() : resolved;
}

function isWithinDir(candidatePath, baseDirPath) {
  const candidate = normalizeForCompare(candidatePath);
  const base = normalizeForCompare(baseDirPath);
  const baseWithSep = base.endsWith(path.sep) ? base : base + path.sep;
  return candidate === base || candidate.startsWith(baseWithSep);
}

function assertSafeHash(hash, label = 'hash') {
  if (typeof hash !== 'string' || !HASH_REGEX.test(hash)) {
    throw new Error(`Invalid ${label}: expected 64-character lowercase hex SHA-256 string`);
  }
  return hash;
}

function sanitizeFileName(name) {
  if (typeof name !== 'string') {
    return 'file.bin';
  }
  // Strip null bytes and ASCII control characters
  let cleaned = name.replace(/[\u0000-\u001f\u007f]/g, '');
  // Strip Windows drive prefix such as "C:" or "C:\"
  cleaned = cleaned.replace(/^[a-zA-Z]:[\\/]?/, '');
  // Keep only the basename across both POSIX '/' and Windows '\'
  const segments = cleaned.split(/[\\/]+/);
  cleaned = segments[segments.length - 1] || '';
  // Remove remaining colons (e.g., NTFS alternate data streams) and unsafe chars
  cleaned = cleaned.replace(/[:<>"|?*]/g, '');
  // Collapse any '..' sequences
  while (cleaned.includes('..')) {
    cleaned = cleaned.replace(/\.\./g, '');
  }
  // Trim whitespace and trailing dots (Windows path quirk)
  cleaned = cleaned.trim().replace(/\.+$/, '');

  if (cleaned === '' || cleaned === '.') {
    return 'file.bin';
  }

  if (cleaned.length > MAX_FILENAME_LENGTH) {
    const ext = path.extname(cleaned);
    if (ext && ext.length < 32) {
      cleaned = cleaned.slice(0, MAX_FILENAME_LENGTH - ext.length) + ext;
    } else {
      cleaned = cleaned.slice(0, MAX_FILENAME_LENGTH);
    }
  }

  return cleaned || 'file.bin';
}

function assertNoSymlinkPath(targetPath, allowedRealDir = null, options = {}) {
  if (typeof targetPath !== 'string' || targetPath.length === 0 || targetPath.includes('\0')) {
    throw new Error('Invalid filesystem path');
  }
  const { expectDirectory = false, expectFile = false } = options;
  const resolvedTarget = path.resolve(targetPath);

  let realAllowed = null;
  if (allowedRealDir !== null && allowedRealDir !== undefined) {
    if (typeof allowedRealDir !== 'string' || allowedRealDir.length === 0 || allowedRealDir.includes('\0')) {
      throw new Error('Invalid allowedRealDir path');
    }
    realAllowed = fs.realpathSync(path.resolve(allowedRealDir));
  }

  let stat = null;
  try {
    stat = fs.lstatSync(resolvedTarget);
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw err;
    }
  }

  if (stat) {
    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing symlink or junction path: ${resolvedTarget}`);
    }
    if (expectDirectory && !stat.isDirectory()) {
      throw new Error(`Expected directory path: ${resolvedTarget}`);
    }
    if (expectFile && !stat.isFile()) {
      throw new Error(`Expected regular file path: ${resolvedTarget}`);
    }
    if (!expectDirectory && !expectFile && !stat.isFile() && !stat.isDirectory()) {
      throw new Error(`Refusing non-regular filesystem entry: ${resolvedTarget}`);
    }
    const realTarget = fs.realpathSync(resolvedTarget);
    if (realAllowed !== null && !isWithinDir(realTarget, realAllowed)) {
      throw new Error(`Path escapes allowed directory: ${resolvedTarget}`);
    }
    return realTarget;
  }

  // Target does not exist yet: inspect deepest existing ancestor for symlink/containment safety
  let current = resolvedTarget;
  const tail = [];
  while (true) {
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    tail.unshift(path.basename(current));
    current = parent;

    let parentStat = null;
    try {
      parentStat = fs.lstatSync(current);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw err;
      }
    }

    if (parentStat) {
      if (parentStat.isSymbolicLink()) {
        throw new Error(`Refusing symlink or junction ancestor path: ${current}`);
      }
      const realParent = fs.realpathSync(current);
      const projected = path.join(realParent, ...tail);
      if (realAllowed !== null && !isWithinDir(projected, realAllowed)) {
        throw new Error(`Path escapes allowed directory: ${resolvedTarget}`);
      }
      return projected;
    }
  }

  if (realAllowed !== null && !isWithinDir(resolvedTarget, realAllowed)) {
    throw new Error(`Path escapes allowed directory: ${resolvedTarget}`);
  }
  return resolvedTarget;
}

function assertExistingDirNotSymlink(dirPath) {
  let stat;
  try {
    stat = fs.lstatSync(dirPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return;
    }
    throw err;
  }
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing symlink or junction directory: ${dirPath}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Storage path is not a directory: ${dirPath}`);
  }
}

function assertDirNotSymlink(dirPath) {
  const stat = fs.lstatSync(dirPath);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing symlink or junction directory: ${dirPath}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Storage path is not a directory: ${dirPath}`);
  }
  return stat;
}

function assertPositiveInteger(value, label) {
  if (!Number.isInteger(value) || value <= 0) {
    throw new RangeError(`Invalid ${label}: expected a positive integer`);
  }
  return value;
}

function sha256(bufferOrString) {
  if (!Buffer.isBuffer(bufferOrString) && typeof bufferOrString !== 'string') {
    throw new TypeError('sha256 expects a Buffer or string');
  }
  return crypto.createHash('sha256').update(bufferOrString).digest('hex');
}

function normalizeKey(key) {
  if (Buffer.isBuffer(key)) {
    if (key.length !== KEY_BYTES) {
      throw new Error(`Invalid encryption key length: expected ${KEY_BYTES} bytes, got ${key.length}`);
    }
    return Buffer.from(key);
  }
  if (typeof key === 'string') {
    if (!KEY_HEX_REGEX.test(key)) {
      throw new Error('Invalid encryption key: expected a 32-byte Buffer or 64-character hex string');
    }
    return Buffer.from(key, 'hex');
  }
  throw new TypeError('Invalid encryption key: expected a 32-byte Buffer or 64-character hex string');
}

function generateEncryptionKey() {
  return crypto.randomBytes(KEY_BYTES);
}

function encryptBuffer(plainBuffer, key) {
  if (!Buffer.isBuffer(plainBuffer)) {
    throw new TypeError('encryptBuffer expects a Buffer as plainBuffer');
  }
  const keyBuf = normalizeKey(key);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, keyBuf, iv);
  const ciphertext = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    ciphertext,
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
    algorithm: ALGORITHM
  };
}

function decryptBuffer(ciphertextBuffer, key, ivHex, authTagHex) {
  if (!Buffer.isBuffer(ciphertextBuffer)) {
    throw new TypeError('decryptBuffer expects a Buffer as ciphertextBuffer');
  }
  const keyBuf = normalizeKey(key);
  if (typeof ivHex !== 'string' || !IV_HEX_REGEX.test(ivHex)) {
    throw new Error(`Invalid IV: expected ${IV_BYTES}-byte hex string (${IV_BYTES * 2} hex characters)`);
  }
  if (typeof authTagHex !== 'string' || !AUTH_TAG_HEX_REGEX.test(authTagHex)) {
    throw new Error(`Invalid authTag: expected ${AUTH_TAG_BYTES}-byte hex string (${AUTH_TAG_BYTES * 2} hex characters)`);
  }

  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const decipher = crypto.createDecipheriv(ALGORITHM, keyBuf, iv);
  decipher.setAuthTag(authTag);

  try {
    return Buffer.concat([decipher.update(ciphertextBuffer), decipher.final()]);
  } catch (err) {
    throw new Error('Decryption failed: wrong encryption key, corrupted ciphertext, or invalid authentication tag', {
      cause: err
    });
  }
}

function chunkBuffer(buffer, chunkSize = DEFAULT_CHUNK_SIZE) {
  if (!Buffer.isBuffer(buffer)) {
    throw new TypeError('chunkBuffer expects a Buffer');
  }
  assertPositiveInteger(chunkSize, 'chunkSize');

  if (buffer.length === 0) {
    return [];
  }

  const chunks = [];
  for (let offset = 0; offset < buffer.length; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, buffer.length);
    chunks.push(buffer.subarray(offset, end));
  }
  return chunks;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validateManifest(manifest) {
  if (!isPlainObject(manifest)) {
    throw new Error('Invalid manifest: expected a plain object');
  }

  const forbiddenKeyFields = ['key', 'encryptionKey', 'encryptionKeyHex', 'secretKey', 'privateKey'];
  for (const field of forbiddenKeyFields) {
    if (Object.prototype.hasOwnProperty.call(manifest, field)) {
      throw new Error(`Invalid manifest: forbidden secret field "${field}" must never be stored in a manifest`);
    }
  }

  if (manifest.version !== 1) {
    throw new Error(`Invalid manifest version: expected 1, got ${manifest.version}`);
  }
  if (
    typeof manifest.fileName !== 'string' ||
    manifest.fileName.length === 0 ||
    manifest.fileName.length > MAX_FILENAME_LENGTH ||
    sanitizeFileName(manifest.fileName) !== manifest.fileName
  ) {
    throw new Error('Invalid manifest fileName: expected a sanitized basename without path or control characters');
  }
  if (manifest.algorithm !== ALGORITHM) {
    throw new Error(`Invalid manifest algorithm: expected "${ALGORITHM}", got ${manifest.algorithm}`);
  }
  if (typeof manifest.iv !== 'string' || !IV_HEX_LOWER_REGEX.test(manifest.iv)) {
    throw new Error(`Invalid manifest iv: expected ${IV_BYTES * 2}-character lowercase hex string`);
  }
  if (typeof manifest.authTag !== 'string' || !AUTH_TAG_HEX_LOWER_REGEX.test(manifest.authTag)) {
    throw new Error(`Invalid manifest authTag: expected ${AUTH_TAG_BYTES * 2}-character lowercase hex string`);
  }
  if (!Number.isInteger(manifest.originalSize) || manifest.originalSize < 0) {
    throw new Error('Invalid manifest originalSize: expected a non-negative integer');
  }
  assertSafeHash(manifest.originalHash, 'manifest.originalHash');

  if (!Number.isInteger(manifest.encryptedSize) || manifest.encryptedSize < 0) {
    throw new Error('Invalid manifest encryptedSize: expected a non-negative integer');
  }
  assertSafeHash(manifest.encryptedHash, 'manifest.encryptedHash');

  assertPositiveInteger(manifest.chunkSize, 'manifest.chunkSize');

  if (!Array.isArray(manifest.chunks)) {
    throw new Error('Invalid manifest chunks: expected an array');
  }

  let totalChunkBytes = 0;
  for (let i = 0; i < manifest.chunks.length; i += 1) {
    const entry = manifest.chunks[i];
    if (!isPlainObject(entry)) {
      throw new Error(`Invalid manifest chunk at position ${i}: expected a plain object`);
    }
    if (entry.index !== i) {
      throw new Error(`Invalid manifest chunk index at position ${i}: expected ${i}, got ${entry.index}`);
    }
    assertSafeHash(entry.hash, `manifest.chunks[${i}].hash`);
    if (!Number.isInteger(entry.size) || entry.size <= 0 || entry.size > manifest.chunkSize) {
      throw new Error(
        `Invalid manifest chunk size at index ${i}: expected integer in 1..${manifest.chunkSize}, got ${entry.size}`
      );
    }
    totalChunkBytes += entry.size;
  }

  if (totalChunkBytes !== manifest.encryptedSize) {
    throw new Error(
      `Invalid manifest: sum of chunk sizes (${totalChunkBytes}) does not match encryptedSize (${manifest.encryptedSize})`
    );
  }

  return manifest;
}

class DistributedStorage {
  constructor({
    storageDir,
    chunkSize = DEFAULT_CHUNK_SIZE,
    mode = 'full',
    cacheMaxBytes = DEFAULT_CACHE_MAX_BYTES,
    cacheTtlMs = DEFAULT_CACHE_TTL_MS,
    cacheMaxEntries = DEFAULT_CACHE_MAX_ENTRIES,
  } = {}) {
    if (typeof storageDir !== 'string' || storageDir.trim().length === 0 || storageDir.includes('\0')) {
      throw new Error('DistributedStorage requires a valid non-empty storageDir string');
    }
    assertPositiveInteger(chunkSize, 'chunkSize');
    if (!VALID_STORAGE_MODES.has(mode)) {
      throw new Error(`Invalid storage mode: expected "full" or "light", got ${mode}`);
    }
    assertPositiveInteger(cacheMaxBytes, 'cacheMaxBytes');
    assertPositiveInteger(cacheTtlMs, 'cacheTtlMs');
    assertPositiveInteger(cacheMaxEntries, 'cacheMaxEntries');

    this.storageDir = path.resolve(storageDir);
    this.chunksDir = path.join(this.storageDir, 'chunks');
    this.manifestsDir = path.join(this.storageDir, 'manifests');
    this.chunkSize = chunkSize;
    this.mode = mode;
    this.cacheMaxBytes = cacheMaxBytes;
    this.cacheTtlMs = cacheTtlMs;
    this.cacheMaxEntries = cacheMaxEntries;

    // Reject symlinks/junctions before creating or traversing directories
    assertExistingDirNotSymlink(this.storageDir);
    assertExistingDirNotSymlink(this.chunksDir);
    assertExistingDirNotSymlink(this.manifestsDir);

    fs.mkdirSync(this.storageDir, { recursive: true });
    assertDirNotSymlink(this.storageDir);
    fs.mkdirSync(this.chunksDir, { recursive: true });
    fs.mkdirSync(this.manifestsDir, { recursive: true });

    assertDirNotSymlink(this.storageDir);
    assertDirNotSymlink(this.chunksDir);
    assertDirNotSymlink(this.manifestsDir);

    this._realStorageDir = fs.realpathSync(this.storageDir);
    this._realChunksDir = fs.realpathSync(this.chunksDir);
    this._realManifestsDir = fs.realpathSync(this.manifestsDir);

    if (!isWithinDir(this._realChunksDir, this._realStorageDir)) {
      throw new Error('chunks directory escapes storageDir');
    }
    if (!isWithinDir(this._realManifestsDir, this._realStorageDir)) {
      throw new Error('manifests directory escapes storageDir');
    }

    this._chunkCache = new Map();
    this._manifestCache = new Map();
    this._pinnedManifests = new Map();
    this._cacheBytes = 0;
    this._cacheStats = {
      hits: 0,
      misses: 0,
      evictions: 0,
    };

    this._manifestChunkRefs = new Set();
    this._refreshManifestChunkRefs();
  }

  setMode(mode) {
    if (!VALID_STORAGE_MODES.has(mode)) {
      throw new Error(`Invalid storage mode: expected "full" or "light", got ${mode}`);
    }
    this.mode = mode;
    return this.mode;
  }

  pinManifest(contentHash) {
    assertSafeHash(contentHash, 'contentHash');
    const next = (this._pinnedManifests.get(contentHash) || 0) + 1;
    this._pinnedManifests.set(contentHash, next);
    const cached = this._manifestCache.get(contentHash);
    if (cached) {
      cached.expiresAt = Date.now() + this.cacheTtlMs;
      this._manifestCache.delete(contentHash);
      this._manifestCache.set(contentHash, cached);
    }
    return next;
  }

  unpinManifest(contentHash) {
    assertSafeHash(contentHash, 'contentHash');
    const current = this._pinnedManifests.get(contentHash) || 0;
    if (current <= 1) {
      this._pinnedManifests.delete(contentHash);
      return 0;
    }
    const next = current - 1;
    this._pinnedManifests.set(contentHash, next);
    return next;
  }

  _evictOldestChunk() {
    const oldestKey = this._chunkCache.keys().next().value;
    if (oldestKey === undefined) return false;
    const entry = this._chunkCache.get(oldestKey);
    this._chunkCache.delete(oldestKey);
    this._cacheBytes = Math.max(0, this._cacheBytes - entry.size);
    this._cacheStats.evictions += 1;
    return true;
  }

  _evictOldestUnpinnedManifest() {
    for (const [key, entry] of this._manifestCache.entries()) {
      if (this._pinnedManifests.has(key)) {
        continue;
      }
      this._manifestCache.delete(key);
      this._cacheBytes = Math.max(0, this._cacheBytes - entry.size);
      this._cacheStats.evictions += 1;
      return true;
    }
    return false;
  }

  pruneCache(now = Date.now()) {
    let evictedChunks = 0;
    let evictedManifests = 0;

    for (const [hash, entry] of this._chunkCache.entries()) {
      if (entry.expiresAt <= now) {
        this._chunkCache.delete(hash);
        this._cacheBytes = Math.max(0, this._cacheBytes - entry.size);
        this._cacheStats.evictions += 1;
        evictedChunks += 1;
      }
    }

    for (const [contentHash, entry] of this._manifestCache.entries()) {
      if (this._pinnedManifests.has(contentHash)) {
        continue;
      }
      if (entry.expiresAt <= now) {
        this._manifestCache.delete(contentHash);
        this._cacheBytes = Math.max(0, this._cacheBytes - entry.size);
        this._cacheStats.evictions += 1;
        evictedManifests += 1;
      }
    }

    return { evictedChunks, evictedManifests };
  }

  clearCache() {
    this._chunkCache.clear();
    this._manifestCache.clear();
    this._cacheBytes = 0;
  }

  getCacheStats() {
    this.pruneCache(Date.now());
    return {
      mode: this.mode,
      chunkCount: this._chunkCache.size,
      manifestCount: this._manifestCache.size,
      totalBytes: this._cacheBytes,
      maxBytes: this.cacheMaxBytes,
      ttlMs: this.cacheTtlMs,
      maxEntries: this.cacheMaxEntries,
      hits: this._cacheStats.hits,
      misses: this._cacheStats.misses,
      evictions: this._cacheStats.evictions,
    };
  }

  cacheChunk(hash, dataBuffer) {
    assertSafeHash(hash, 'chunk hash');
    if (!Buffer.isBuffer(dataBuffer)) {
      throw new TypeError('cacheChunk expects a Buffer as dataBuffer');
    }

    const actualHash = sha256(dataBuffer);
    if (actualHash !== hash) {
      throw new Error(`Chunk hash mismatch: expected ${hash}, got ${actualHash}`);
    }

    const bufCopy = Buffer.from(dataBuffer);
    if (bufCopy.length > this.cacheMaxBytes) {
      throw new Error(`Chunk size (${bufCopy.length}) exceeds cacheMaxBytes (${this.cacheMaxBytes})`);
    }

    const now = Date.now();
    this.pruneCache(now);

    const existing = this._chunkCache.get(hash);
    if (existing) {
      this._chunkCache.delete(hash);
      this._cacheBytes = Math.max(0, this._cacheBytes - existing.size);
    }

    while (this._chunkCache.size >= this.cacheMaxEntries) {
      if (!this._evictOldestChunk()) break;
    }

    while (this._cacheBytes + bufCopy.length > this.cacheMaxBytes) {
      if (this._evictOldestChunk()) continue;
      if (this._evictOldestUnpinnedManifest()) continue;
      throw new Error('Cache capacity exceeded by pinned manifests');
    }

    this._chunkCache.set(hash, {
      buffer: bufCopy,
      size: bufCopy.length,
      expiresAt: now + this.cacheTtlMs,
    });
    this._cacheBytes += bufCopy.length;

    return {
      hash,
      size: bufCopy.length,
      deduplicated: Boolean(existing),
      stored: false,
      cached: true,
    };
  }

  cacheManifest(contentHash, manifest) {
    assertSafeHash(contentHash, 'contentHash');
    validateManifest(manifest);
    const actualHash = assertSafeHash(hashData(manifest), 'contentHash');
    if (actualHash !== contentHash) {
      throw new Error(`Manifest contentHash mismatch: expected ${contentHash}, got ${actualHash}`);
    }

    const manifestCopy = JSON.parse(JSON.stringify(manifest));
    const entrySize = Buffer.byteLength(JSON.stringify(manifestCopy), 'utf8');
    if (entrySize > this.cacheMaxBytes) {
      throw new Error(`Manifest size (${entrySize}) exceeds cacheMaxBytes (${this.cacheMaxBytes})`);
    }

    const now = Date.now();
    this.pruneCache(now);

    const existing = this._manifestCache.get(contentHash);
    if (existing) {
      this._manifestCache.delete(contentHash);
      this._cacheBytes = Math.max(0, this._cacheBytes - existing.size);
    }

    while (this._manifestCache.size >= this.cacheMaxEntries) {
      if (!this._evictOldestUnpinnedManifest()) {
        throw new Error('Manifest cache capacity exceeded by pinned manifests');
      }
    }

    while (this._cacheBytes + entrySize > this.cacheMaxBytes) {
      if (this._evictOldestUnpinnedManifest()) continue;
      if (this._evictOldestChunk()) continue;
      throw new Error('Cache capacity exceeded by pinned manifests');
    }

    this._manifestCache.set(contentHash, {
      manifest: manifestCopy,
      size: entrySize,
      expiresAt: now + this.cacheTtlMs,
    });
    this._cacheBytes += entrySize;

    return {
      contentHash,
      manifest: JSON.parse(JSON.stringify(manifestCopy)),
      cached: true,
    };
  }

  _getCachedChunk(hash, { countStats = false } = {}) {
    const now = Date.now();
    this.pruneCache(now);
    const entry = this._chunkCache.get(hash);
    if (!entry) {
      return null;
    }
    const actualHash = sha256(entry.buffer);
    if (actualHash !== hash) {
      this._chunkCache.delete(hash);
      this._cacheBytes = Math.max(0, this._cacheBytes - entry.size);
      throw new Error(`Corrupted cached chunk ${hash}: SHA-256 mismatch (got ${actualHash})`);
    }
    entry.expiresAt = now + this.cacheTtlMs;
    this._chunkCache.delete(hash);
    this._chunkCache.set(hash, entry);
    if (countStats) {
      this._cacheStats.hits += 1;
    }
    return Buffer.from(entry.buffer);
  }

  _getCachedManifest(contentHash, { countStats = false } = {}) {
    const now = Date.now();
    this.pruneCache(now);
    const entry = this._manifestCache.get(contentHash);
    if (!entry) {
      return null;
    }
    entry.expiresAt = now + this.cacheTtlMs;
    this._manifestCache.delete(contentHash);
    this._manifestCache.set(contentHash, entry);
    if (countStats) {
      this._cacheStats.hits += 1;
    }
    return JSON.parse(JSON.stringify(entry.manifest));
  }

  _assertDirsSafe() {
    assertDirNotSymlink(this.storageDir);
    assertDirNotSymlink(this.chunksDir);
    assertDirNotSymlink(this.manifestsDir);

    const currentRealStorage = fs.realpathSync(this.storageDir);
    const currentRealChunks = fs.realpathSync(this.chunksDir);
    const currentRealManifests = fs.realpathSync(this.manifestsDir);

    if (normalizeForCompare(currentRealStorage) !== normalizeForCompare(this._realStorageDir)) {
      throw new Error('Storage root directory changed unexpectedly');
    }
    if (normalizeForCompare(currentRealChunks) !== normalizeForCompare(this._realChunksDir)) {
      throw new Error('Chunks directory changed unexpectedly');
    }
    if (normalizeForCompare(currentRealManifests) !== normalizeForCompare(this._realManifestsDir)) {
      throw new Error('Manifests directory changed unexpectedly');
    }
  }

  _chunkPath(hash) {
    assertSafeHash(hash, 'chunk hash');
    this._assertDirsSafe();
    const candidate = path.join(this._realChunksDir, `${hash}.bin`);
    return assertNoSymlinkPath(candidate, this._realChunksDir, { expectFile: true });
  }

  _manifestPath(contentHash) {
    assertSafeHash(contentHash, 'contentHash');
    this._assertDirsSafe();
    const candidate = path.join(this._realManifestsDir, `${contentHash}.json`);
    return assertNoSymlinkPath(candidate, this._realManifestsDir, { expectFile: true });
  }

  _safeFileExists(targetPath, allowedRealDir) {
    this._assertDirsSafe();
    const safePath = assertNoSymlinkPath(targetPath, allowedRealDir, { expectFile: true });
    try {
      const stat = fs.lstatSync(safePath);
      if (stat.isSymbolicLink()) {
        throw new Error(`Refusing symlink or junction path: ${safePath}`);
      }
      return stat.isFile();
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return false;
      }
      throw err;
    }
  }

  _safeReadFile(targetPath, allowedRealDir) {
    this._assertDirsSafe();
    const safePath = assertNoSymlinkPath(targetPath, allowedRealDir, { expectFile: true });
    let fd;
    try {
      fd = fs.openSync(safePath, O_RDONLY | O_NOFOLLOW);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return null;
      }
      throw err;
    }

    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error(`Refusing non-regular file: ${safePath}`);
      }
      return fs.readFileSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  _safeWriteFile(targetPath, dataBuffer, allowedRealDir) {
    if (!Buffer.isBuffer(dataBuffer)) {
      throw new TypeError('_safeWriteFile expects a Buffer');
    }
    this._assertDirsSafe();
    const safePath = assertNoSymlinkPath(targetPath, allowedRealDir, { expectFile: true });
    const fd = fs.openSync(safePath, O_WRONLY | O_CREAT | O_NOFOLLOW, 0o600);
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile()) {
        throw new Error(`Refusing non-regular file: ${safePath}`);
      }
      fs.ftruncateSync(fd, 0);
      let offset = 0;
      while (offset < dataBuffer.length) {
        offset += fs.writeSync(fd, dataBuffer, offset, dataBuffer.length - offset);
      }
    } finally {
      fs.closeSync(fd);
    }
  }

  _recordManifestChunkRefs(manifest) {
    for (const entry of manifest.chunks) {
      this._manifestChunkRefs.add(entry.hash);
    }
  }

  _readDiskManifest(contentHash) {
    const manifestPath = this._manifestPath(contentHash);
    const rawBuf = this._safeReadFile(manifestPath, this._realManifestsDir);
    if (rawBuf === null) {
      return null;
    }

    let manifest;
    try {
      manifest = JSON.parse(rawBuf.toString('utf8'));
    } catch (err) {
      throw new Error(`Corrupted manifest ${contentHash}: invalid JSON`, { cause: err });
    }

    validateManifest(manifest);
    const actualHash = hashData(manifest);
    if (actualHash !== contentHash) {
      throw new Error(
        `Corrupted manifest ${contentHash}: contentHash mismatch (got ${actualHash})`
      );
    }
    return manifest;
  }

  _refreshManifestChunkRefs() {
    const refs = new Set();
    const hashes = this.listManifests();
    for (const contentHash of hashes) {
      try {
        const manifest = this._readDiskManifest(contentHash);
        if (manifest) {
          for (const entry of manifest.chunks) {
            refs.add(entry.hash);
          }
        }
      } catch {
        // Ignore corrupted manifests during cache hydration; direct reads still throw.
      }
    }
    this._manifestChunkRefs = refs;
    return refs;
  }

  isChunkReferencedByManifest(hash) {
    assertSafeHash(hash, 'chunk hash');
    this.pruneCache(Date.now());
    for (const entry of this._manifestCache.values()) {
      for (const chunk of entry.manifest.chunks) {
        if (chunk.hash === hash) {
          return true;
        }
      }
    }
    if (this._manifestChunkRefs.has(hash)) {
      return true;
    }
    this._refreshManifestChunkRefs();
    return this._manifestChunkRefs.has(hash);
  }

  readNetworkChunk(hash, { requireInManifest = true } = {}) {
    assertSafeHash(hash, 'chunk hash');
    this._assertDirsSafe();
    if (requireInManifest && !this.isChunkReferencedByManifest(hash)) {
      const err = new Error(`Network chunk access denied: ${hash} is not referenced by any known manifest`);
      err.code = 'CHUNK_NOT_IN_MANIFEST';
      throw err;
    }
    return this.getChunk(hash);
  }

  writeNetworkChunk(hash, dataBuffer, { requireInManifest = false, temporary = false } = {}) {
    assertSafeHash(hash, 'chunk hash');
    if (!Buffer.isBuffer(dataBuffer)) {
      throw new TypeError('writeNetworkChunk expects a Buffer as dataBuffer');
    }
    this._assertDirsSafe();
    if (requireInManifest && !this.isChunkReferencedByManifest(hash)) {
      const err = new Error(`Network chunk write denied: ${hash} is not referenced by any known manifest`);
      err.code = 'CHUNK_NOT_IN_MANIFEST';
      throw err;
    }
    if (temporary === true || this.mode === 'light') {
      return this.cacheChunk(hash, dataBuffer);
    }
    return this.saveChunk(hash, dataBuffer);
  }

  storeBuffer(plainBuffer, fileName, key) {
    if (!Buffer.isBuffer(plainBuffer)) {
      throw new TypeError('storeBuffer expects a Buffer as plainBuffer');
    }

    const originalHash = sha256(plainBuffer);
    const originalSize = plainBuffer.length;
    const { ciphertext, iv, authTag, algorithm } = encryptBuffer(plainBuffer, key);
    const encryptedHash = sha256(ciphertext);
    const chunkBuffers = chunkBuffer(ciphertext, this.chunkSize);

    const chunkEntries = [];
    const chunkHashes = [];
    let newChunks = 0;
    let deduplicatedChunks = 0;

    for (let index = 0; index < chunkBuffers.length; index += 1) {
      const data = chunkBuffers[index];
      const hash = sha256(data);
      const saveResult = this.saveChunk(hash, data);
      if (saveResult.deduplicated) {
        deduplicatedChunks += 1;
      } else {
        newChunks += 1;
      }
      chunkHashes.push(hash);
      chunkEntries.push({
        index,
        hash,
        size: data.length
      });
    }

    const safeFileName = sanitizeFileName(fileName);
    const manifest = {
      version: 1,
      fileName: safeFileName,
      originalSize,
      originalHash,
      encryptedSize: ciphertext.length,
      encryptedHash,
      algorithm,
      iv,
      authTag,
      chunkSize: this.chunkSize,
      chunks: chunkEntries
    };

    const { contentHash } = this.saveManifest(manifest);

    return {
      contentHash,
      manifest,
      chunkHashes,
      newChunks,
      deduplicatedChunks,
      storedChunks: newChunks + deduplicatedChunks
    };
  }

  storeFile(filePath, key) {
    if (typeof filePath !== 'string' || filePath.trim().length === 0 || filePath.includes('\0')) {
      throw new Error('storeFile requires a valid non-empty filePath string');
    }
    const plainBuffer = fs.readFileSync(filePath);
    return this.storeBuffer(plainBuffer, path.basename(filePath), key);
  }

  saveChunk(hash, dataBuffer) {
    assertSafeHash(hash, 'chunk hash');
    if (!Buffer.isBuffer(dataBuffer)) {
      throw new TypeError('saveChunk expects a Buffer as dataBuffer');
    }

    const actualHash = sha256(dataBuffer);
    if (actualHash !== hash) {
      throw new Error(`Chunk hash mismatch: expected ${hash}, got ${actualHash}`);
    }

    const chunkPath = this._chunkPath(hash);
    const existing = this._safeReadFile(chunkPath, this._realChunksDir);
    if (existing !== null && sha256(existing) === hash) {
      return {
        hash,
        size: dataBuffer.length,
        deduplicated: true,
        stored: false
      };
    }

    this._safeWriteFile(chunkPath, dataBuffer, this._realChunksDir);
    return {
      hash,
      size: dataBuffer.length,
      deduplicated: false,
      stored: true
    };
  }

  hasChunk(hash) {
    assertSafeHash(hash, 'chunk hash');
    this.pruneCache(Date.now());
    if (this._chunkCache.has(hash)) {
      return true;
    }
    const chunkPath = this._chunkPath(hash);
    return this._safeFileExists(chunkPath, this._realChunksDir);
  }

  getChunk(hash) {
    assertSafeHash(hash, 'chunk hash');
    const cached = this._getCachedChunk(hash, { countStats: true });
    if (cached !== null) {
      return cached;
    }

    const chunkPath = this._chunkPath(hash);
    const data = this._safeReadFile(chunkPath, this._realChunksDir);
    if (data === null) {
      this._cacheStats.misses += 1;
      return null;
    }

    if (this.mode === 'light') {
      this._cacheStats.misses += 1;
    }

    const actualHash = sha256(data);
    if (actualHash !== hash) {
      throw new Error(`Corrupted chunk ${hash}: SHA-256 mismatch (got ${actualHash})`);
    }
    return data;
  }

  listChunks() {
    this._assertDirsSafe();
    const safeDir = assertNoSymlinkPath(this.chunksDir, this._realChunksDir, { expectDirectory: true });
    const entries = fs.readdirSync(safeDir, { withFileTypes: true });
    const hashes = [];
    for (const entry of entries) {
      if (entry.isSymbolicLink() || !entry.isFile() || !entry.name.endsWith('.bin')) {
        continue;
      }
      const hash = entry.name.slice(0, -4);
      if (HASH_REGEX.test(hash)) {
        hashes.push(hash);
      }
    }
    return hashes.sort();
  }

  saveManifest(manifest, expectedContentHash = null) {
    validateManifest(manifest);
    const contentHash = assertSafeHash(hashData(manifest), 'contentHash');

    if (expectedContentHash !== null && expectedContentHash !== undefined) {
      assertSafeHash(expectedContentHash, 'expectedContentHash');
      if (contentHash !== expectedContentHash) {
        throw new Error(
          `Manifest contentHash mismatch: expected ${expectedContentHash}, got ${contentHash}`
        );
      }
    }

    const manifestPath = this._manifestPath(contentHash);
    const serialized = Buffer.from(JSON.stringify(manifest, null, 2), 'utf8');
    this._safeWriteFile(manifestPath, serialized, this._realManifestsDir);
    this._recordManifestChunkRefs(manifest);

    return { contentHash, manifest };
  }

  getManifest(contentHash) {
    assertSafeHash(contentHash, 'contentHash');
    const cached = this._getCachedManifest(contentHash, { countStats: true });
    if (cached !== null) {
      return cached;
    }

    const manifest = this._readDiskManifest(contentHash);
    if (manifest === null) {
      this._cacheStats.misses += 1;
      return null;
    }
    if (this.mode === 'light') {
      this._cacheStats.misses += 1;
    }
    return manifest;
  }

  hasManifest(contentHash) {
    assertSafeHash(contentHash, 'contentHash');
    this.pruneCache(Date.now());
    if (this._manifestCache.has(contentHash)) {
      return true;
    }
    const manifestPath = this._manifestPath(contentHash);
    return this._safeFileExists(manifestPath, this._realManifestsDir);
  }

  listManifests() {
    this._assertDirsSafe();
    const safeDir = assertNoSymlinkPath(this.manifestsDir, this._realManifestsDir, { expectDirectory: true });
    const entries = fs.readdirSync(safeDir, { withFileTypes: true });
    const hashes = [];
    for (const entry of entries) {
      if (entry.isSymbolicLink() || !entry.isFile() || !entry.name.endsWith('.json')) {
        continue;
      }
      const hash = entry.name.slice(0, -5);
      if (HASH_REGEX.test(hash)) {
        hashes.push(hash);
      }
    }
    return hashes.sort();
  }

  getMissingChunks(contentHash) {
    const manifest = this.getManifest(contentHash);
    if (!manifest) {
      throw new Error(`Manifest not found: ${contentHash}`);
    }

    const seen = new Set();
    const missing = [];
    for (const entry of manifest.chunks) {
      if (seen.has(entry.hash)) {
        continue;
      }
      seen.add(entry.hash);
      if (!this.hasChunk(entry.hash)) {
        missing.push(entry.hash);
      }
    }
    return missing;
  }

  verifyManifestAndChunks(contentHash) {
    assertSafeHash(contentHash, 'contentHash');

    const errors = [];
    const missingChunks = [];
    const missingSet = new Set();
    let verifiedChunks = 0;

    let manifest;
    try {
      manifest = this.getManifest(contentHash);
    } catch (err) {
      errors.push(err.message);
      return { valid: false, contentHash, errors, missingChunks, verifiedChunks };
    }

    if (!manifest) {
      errors.push(`Manifest not found: ${contentHash}`);
      return { valid: false, contentHash, errors, missingChunks, verifiedChunks };
    }

    const chunkBuffers = [];
    for (const entry of manifest.chunks) {
      let chunkData;
      try {
        chunkData = this.getChunk(entry.hash);
      } catch (err) {
        errors.push(err.message);
        continue;
      }

      if (chunkData === null) {
        errors.push(`Missing chunk ${entry.hash} (index ${entry.index})`);
        if (!missingSet.has(entry.hash)) {
          missingSet.add(entry.hash);
          missingChunks.push(entry.hash);
        }
        continue;
      }

      if (chunkData.length !== entry.size) {
        errors.push(
          `Chunk size mismatch for ${entry.hash} (index ${entry.index}): expected ${entry.size}, got ${chunkData.length}`
        );
        continue;
      }

      verifiedChunks += 1;
      chunkBuffers.push(chunkData);
    }

    if (missingChunks.length === 0 && errors.length === 0) {
      const ciphertext = Buffer.concat(chunkBuffers);
      if (ciphertext.length !== manifest.encryptedSize) {
        errors.push(
          `Reassembled ciphertext size mismatch: expected ${manifest.encryptedSize}, got ${ciphertext.length}`
        );
      }
      const actualEncryptedHash = sha256(ciphertext);
      if (actualEncryptedHash !== manifest.encryptedHash) {
        errors.push(
          `Reassembled ciphertext SHA-256 mismatch: expected ${manifest.encryptedHash}, got ${actualEncryptedHash}`
        );
      }
    }

    return {
      valid: errors.length === 0,
      contentHash,
      errors,
      missingChunks,
      verifiedChunks
    };
  }

  reconstructFile(contentHash, key, outputPath = null) {
    assertSafeHash(contentHash, 'contentHash');

    const verification = this.verifyManifestAndChunks(contentHash);
    if (!verification.valid) {
      throw new Error(`Cannot reconstruct ${contentHash}: ${verification.errors.join('; ')}`);
    }

    const manifest = this.getManifest(contentHash);
    const ciphertext = Buffer.concat(manifest.chunks.map((entry) => this.getChunk(entry.hash)));
    const plainBuffer = decryptBuffer(ciphertext, key, manifest.iv, manifest.authTag);

    if (plainBuffer.length !== manifest.originalSize) {
      throw new Error(
        `Decrypted size mismatch: expected ${manifest.originalSize}, got ${plainBuffer.length}`
      );
    }
    const actualOriginalHash = sha256(plainBuffer);
    if (actualOriginalHash !== manifest.originalHash) {
      throw new Error(
        `Decrypted SHA-256 mismatch: expected ${manifest.originalHash}, got ${actualOriginalHash}`
      );
    }

    let resolvedOutputPath = null;
    if (outputPath !== null && outputPath !== undefined) {
      if (typeof outputPath !== 'string' || outputPath.trim().length === 0 || outputPath.includes('\0')) {
        throw new Error('reconstructFile outputPath must be a non-empty string when provided');
      }
      resolvedOutputPath = path.resolve(outputPath);
      fs.mkdirSync(path.dirname(resolvedOutputPath), { recursive: true });
      fs.writeFileSync(resolvedOutputPath, plainBuffer);
    }

    return {
      buffer: plainBuffer,
      contentHash,
      originalHash: manifest.originalHash,
      originalSize: manifest.originalSize,
      fileName: manifest.fileName,
      outputPath: resolvedOutputPath,
      verified: true
    };
  }

  getStats() {
    const chunks = this.listChunks();
    let totalBytes = 0;
    for (const hash of chunks) {
      try {
        const chunkPath = this._chunkPath(hash);
        const stat = fs.lstatSync(chunkPath);
        if (!stat.isSymbolicLink() && stat.isFile()) {
          totalBytes += stat.size;
        }
      } catch (err) {
        if (!err || err.code !== 'ENOENT') {
          throw err;
        }
      }
    }
    const manifests = this.listManifests();
    return {
      chunkCount: chunks.length,
      totalBytes,
      manifestCount: manifests.length,
      chunkSize: this.chunkSize
    };
  }
}

module.exports = {
  DistributedStorage,
  DEFAULT_CHUNK_SIZE,
  DEFAULT_CACHE_MAX_BYTES,
  DEFAULT_CACHE_TTL_MS,
  DEFAULT_CACHE_MAX_ENTRIES,
  validateManifest,
  generateEncryptionKey,
  encryptBuffer,
  decryptBuffer,
  sha256,
  chunkBuffer,
  assertSafeHash,
  sanitizeFileName,
  assertNoSymlinkPath
};
